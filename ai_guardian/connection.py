"""Connection management for local-LLM runtime APIs.

Thin httpx wrapper over one local-LLM runtime. The same client serves Ollama's
native API and the OpenAI-compatible runtimes (llama.cpp / LM Studio / vLLM);
only the paths differ (chosen by the ops layer per :mod:`ai_guardian.runtimes`).
Bearer auth is optional (local runtimes usually run open); the token is sent only
when configured. All calls go through ``request`` with central error translation
to ``OllamaApiError`` (name kept for backward compatibility), whose teaching
messages name the target's runtime.

Local runtimes do NOT persist a queryable prompt/response log, so *content*
observation happens by routing a prompt THROUGH ai-guardian — which scans and
records it — rather than by reading a server-side history that doesn't exist.

The httpx client is injectable for tests (``client=``); mock responses expose
``status_code``, ``content``, ``text``, and ``json()``.
"""

from __future__ import annotations

from typing import Any

import httpx

from ai_guardian.config import AppConfig, TargetConfig, load_config
from ai_guardian.runtimes import runtime_for_conn

_TIMEOUT = 120.0  # generate/chat can be slow on a cold model


class OllamaApiError(Exception):
    """A runtime API call failed; carries a teaching message + status code.

    Named ``OllamaApiError`` for backward compatibility — it now covers every
    supported local-LLM runtime, not just Ollama."""

    def __init__(self, message: str, *, status_code: int | None = None, path: str = "") -> None:
        self.status_code = status_code
        self.path = path
        super().__init__(message)


def _teaching_message(status: int, path: str, body: str, label: str) -> str:
    snippet = body[:200].strip()
    if status in (401, 403):
        return (
            f"Authentication failed ({status}) on {path}. If this {label} requires a "
            f"token, set it with 'ai-guardian secret set <target>'. {snippet}"
        )
    if status == 404:
        return (
            f"Not found (404) on {path}. The model may not be loaded — list models "
            f"first. {snippet}"
        )
    if status in (500, 502, 503, 504):
        return (
            f"{label} server error ({status}) on {path}. The runtime may be loading a "
            f"model or out of memory; retry shortly. {snippet}"
        )
    return f"{label} API error ({status}) on {path}. {snippet}"


class OllamaConnection:
    """A session against one local-LLM runtime (Ollama or OpenAI-compatible)."""

    def __init__(self, target: TargetConfig, client: Any | None = None) -> None:
        self._target = target
        headers = {"Content-Type": "application/json"}
        if target.token:
            headers["Authorization"] = f"Bearer {target.token}"
        self._client = client or httpx.Client(
            base_url=target.base_url, verify=target.verify_ssl,
            timeout=_TIMEOUT, headers=headers,
        )

    @property
    def target(self) -> TargetConfig:
        return self._target

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        spec = runtime_for_conn(self)
        label = spec.display_name
        try:
            resp = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise OllamaApiError(
                f"Could not reach {label} at {self._target.base_url} ({method} {path}): "
                f"{exc}. {spec.start_hint}",
                path=path,
            ) from exc
        if not (200 <= resp.status_code < 300):
            raise OllamaApiError(
                _teaching_message(resp.status_code, path, resp.text, label),
                status_code=resp.status_code, path=path,
            )
        read = method.upper() == "GET" or path in (
            "/api/show", "/api/chat", "/api/generate", "/v1/chat/completions",
        )
        if not resp.content and not read:
            return {}
        try:
            data = resp.json() if resp.content else None
        except (ValueError, RecursionError):
            if not read:
                raise httpx.RemoteProtocolError(
                    "Invalid write response. Verify the operation before retrying."
                ) from None
            raise OllamaApiError(
                "Invalid JSON response. Check the API endpoint and any proxy or login page.",
                status_code=resp.status_code, path=path,
            ) from None
        if data is None and read:
            raise OllamaApiError(
                "Expected JSON data, received an empty or null response.",
                status_code=resp.status_code, path=path,
            )
        return data

    def get(self, path: str, **kwargs: Any) -> Any:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, *, json: Any = None, **kwargs: Any) -> Any:
        return self.request("POST", path, json=json, **kwargs)

    def delete(self, path: str, *, json: Any = None, **kwargs: Any) -> Any:
        return self.request("DELETE", path, json=json, **kwargs)

    def close(self) -> None:
        self._client.close()


class ConnectionManager:
    """Manages connections to multiple Ollama targets with session reuse."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._connections: dict[str, OllamaConnection] = {}

    @classmethod
    def from_config(cls, config: AppConfig | None = None) -> ConnectionManager:
        cfg = config or load_config()
        return cls(cfg)

    def connect(self, target_name: str | None = None) -> OllamaConnection:
        target = (
            self._config.get_target(target_name)
            if target_name
            else self._config.default_target
        )
        cached = self._connections.get(target.name)
        if cached is not None:
            return cached
        conn = OllamaConnection(target)
        self._connections[target.name] = conn
        return conn

    def disconnect(self, target_name: str) -> None:
        conn = self._connections.pop(target_name, None)
        if conn is not None:
            conn.close()

    def disconnect_all(self) -> None:
        for name in list(self._connections):
            self.disconnect(name)

    def list_targets(self) -> list[str]:
        return [t.name for t in self._config.targets]

    def list_connected(self) -> list[str]:
        return list(self._connections.keys())
