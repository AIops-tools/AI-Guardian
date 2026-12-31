# Changelog

## v0.14.8 — 2026-12-31

- Explain how to inject the master password at launch and protect process environments, legacy files and backups. Separate token-free loopback from an HTTPS endpoint with a bearer token.
- Documentation and release metadata only. Runtime behavior and governance are unchanged.

## v0.14.7 — 2026-12-29

- Reject empty, null or undecodable JSON reads with an explicit API error. Keep legitimate empty write acknowledgements.
- Route malformed nonempty write responses through the existing uncertain-outcome path.
- Treat show and inference POSTs as data requests. Preserve empty delete acknowledgements.

## v0.14.6 — 2026-12-29

- Add bounded `secret set --stdin` input, retain hidden prompts and legacy `--value` compatibility, and warn about command-line exposure on stderr. Reject invalid or conflicting stdin before unlocking the credential store.
- Default current setup examples to TLS certificate verification and clarify encrypted-store scope and legacy plaintext cleanup.
- Clarify current audit persistence boundaries and retain historical verification evidence.
- Correct stale proxy-roadmap text to describe the existing opt-in capture proxy and its bypass boundary.
- Add bounded `guard scan --stdin` input and declare scan/prompt/chat content sensitive on the existing CLI/MCP audit path, including pending write intents. Existing historical audit rows are not rewritten.
- Normalize terminal formatting before checking the complete missing-input error; verify exit 2, no scanner call, and both color modes. No scanner or governance runtime change.

## v0.14.5 — publication blocked, 2026-12-29

- Both Linux release lanes blocked on a missing-input error-text assertion;
  PyPI upload was skipped and Registry publication was blocked. The tag and
  failed run remain as evidence; no PyPI, skill or bundle was published.
- The corrected candidate is 0.14.6. Runtime and governance source are unchanged
  between these two candidates.

## v0.14.4 — 2026-12-27

- Fix runtime selection in the initialization wizard with newer Typer releases,
  retaining invalid-choice retry and all existing runtime defaults.
- Correct the skill installer distribution to `ai-guardian-aiops`, matching the
  documented CLI installation and the MCP package pin.
- Add layered PR/push CI, weekly full/compatibility runs, and full release checks with verified wheel artifacts.
- Make the truncated-stream test server consume its POST body before closing,
  so Linux preserves the first response chunk while the missing terminator
  still exercises the existing proxy failure contract. No proxy runtime change.

## v0.14.3 — publication blocked, 2026-12-27

- The locked Python 3.11 release lane failed the truncated-stream fixture test;
  PyPI publication was skipped and MCP Registry publication was blocked.
- No PyPI, skill or bundle artifact was published for this version. The tag and
  failed run remain as evidence; the corrected candidate is 0.14.4.

## v0.14.2 — 2026-12-27

- Fixed execution failures and unknown outcomes being returned with a successful MCP envelope. Governance completes on the original result before one SDK conversion; the operation executes once.
- Explicit legacy list/text failure carriers preserve JSON shapes while recording truthful error/unknown audit summaries and avoiding false undo records. Ordinary business lists, nested item errors and literal text remain successful.
- Added direct and actual stdio regressions for outcome flags, audit results, a single durable intent, one execution, success boundaries and raw value compatibility. Authorization, durable-intent enforcement, budgets and undo policy are unchanged.

## v0.14.1 — 2026-11-08

- Clarified the searchable display name to identify the supported products. Install IDs and API behavior are unchanged.
- Bypass environment HTTP proxies for loopback capture-proxy upstreams, preserving proxy behavior for remote upstreams.

## v0.14.0 — 2026-10-30

### Security and observability (BREAKING)
- **BREAKING:** Writes now require a durable audit intent before contacting the upstream platform. If the audit database cannot accept the intent, the write fails closed; a failed final audit update leaves an unresolved `pending` intent.
- Real writes now commit a durable `pending` audit intent before the upstream call. If audit storage is unavailable, the write does not start; a failed final update leaves a visible pending intent and blocks further writes in that process.
- Audit rows retain outcome metadata instead of full business responses. `AIOPS_WORKFLOW_ID` links calls across a workflow; optional `AIOPS_TELEMETRY=1` emits metadata-only JSON events and `AuditEngine.health()` reports audit failures and pending intents.


## v0.13.0 — 2026-10-15

### Fixed
- The MCP server moved from a top-level `mcp_server` package to
  `ai_guardian.mcp_server`. Every AIops tool used to ship its own top-level
  `mcp_server`, so installing two of them into one environment merged the two
  into one package: `ai-guardian-mcp` could start another tool's server, and
  `ai-guardian undo` wrote audit and undo rows into the other tool's home
  directory. Installs through `uvx`, the Claude Code plugin or the OpenClaw
  bundle were isolated and unaffected. The `ai-guardian-mcp` command is
  unchanged; only code that imported `mcp_server` directly must now import
  `ai_guardian.mcp_server`.

## v0.12.0 — 2026-10-15

### Added
- MCP tool annotations derived from each tool's governance `risk_level`, so
  clients can gate approval from `tools/list` alone. `low` tools advertise
  `readOnlyHint: true`; every other tool advertises `readOnlyHint: false` and
  `destructiveHint: true`. The `medium` tier includes deletes and hard
  power-offs, so a tool is never advertised as non-destructive on the strength
  of its tier. `idempotentHint` only repeats an explicit declaration. The exact
  level is published in `_meta` under `io.github.AIops-tools/riskLevel`. These
  are hints for the client; audit and undo are unchanged.

## v0.11.3 — 2026-09-15

### Fixed
- CLI commands that read the engine without calling an MCP tool now write an
  audit row, as every MCP call does: they run through the same `@governed_tool`
  harness, budget and runaway guard included. Before, an operator's CLI reads
  left no trace in `audit.db`, contrary to the documented guarantee that MCP
  and CLI are audited alike. A test fails if any engine command escapes it.

## v0.11.2 — 2026-09-12

### Changed
- **The ClawHub bundle plugin moved from `@aiops-tools/ai-guardian` to
  `@zw008/ai-guardian`**, matching the publisher the skill has always been under.
  ClawHub cannot move a package between scopes — the scope is the publisher
  identity — so this is a republish under the new name; the old name is
  withdrawn. Install with:
  `openclaw plugins install clawhub:@zw008/ai-guardian`. Nothing about the Python
  package, the CLI, the MCP server or the Claude Code plugin changes.

## v0.11.1 — 2026-09-12

### Added
- **The OpenClaw install path is documented.** The ClawHub bundle channel went
  live but neither the README nor this skill said how to install from it:
  `openclaw plugins install clawhub:@aiops-tools/ai-guardian`. States the `uvx`
  prerequisite (without it the skill installs but reports `Visible to model:
  no`) and that the MCP server is pinned to this exact release.
- **Where an exported master password lives** is now stated next to the
  instruction to export it: readable by every process the shell starts, and
  kept in shell history.

## v0.11.0 — 2026-09-12

### Added
- **Installable as a Claude Code plugin.** `.claude-plugin/plugin.json` plus a
  root `.mcp.json` make this repo a plugin, so `/plugin install ai-guardian@aiops-tools`
  delivers the skill and registers the MCP server in one step. The server is
  pinned to the exact package version the manifest declares, so an audit row
  stays traceable to the code that produced it. Nothing about the tool itself
  changed — the CLI and the standalone MCP server work exactly as before.
- **Installable from ClawHub as an OpenClaw bundle plugin** (`@aiops-tools/ai-guardian`): one install delivers the skill *and* its MCP
  server, pinned to this exact release. `clawhub.ai/plugins`.

### Fixed
- **The skill was invisible to the model in OpenClaw.** Its metadata
  declared `requires.config` (OpenClaw reads that as config *keys*, not file
  paths, so it can never be satisfied), `requires.env` and `requires.bins`
  naming our own CLI — which a plugin user never has on PATH — plus a
  `primaryEnv` that turned a config path into an API-key prompt. Measured on
  OpenClaw 2026.6.35: `Visible to model: no`. It now requires
  `anyBins: [ai-guardian, uvx]` — either one suffices — with every variable kept
  in `optional.env` (still declared, no longer a load gate), which the same
  command reports as `Visible to model: yes`.
## v0.10.0 — 2026-08-11

### Added
- **Transparent capture proxy** (`ai-guardian proxy serve`) — the v0.2 roadmap item this tool has advertised since v0.1. `guarded_generate` only governs callers that choose to route through it; the proxy applies the same scan, model policy, and recording to traffic from a client that never opted in. Point the client at the listener instead of the runtime (`OLLAMA_HOST=http://127.0.0.1:11435`) and nothing else changes. Governs `/api/generate`, `/api/chat`, `/v1/chat/completions`, `/v1/completions`; every other path is forwarded untouched. Built on the standard library's threading HTTP server plus the `httpx` already depended on — no new dependency, because a governance tool should not grow a web framework and an undeclared transport dependency is its own bug class.
- **`proxy_guidance`** (read, 21st tool) composes the command and the client-side change, and writes nothing. CLI-only for `serve` itself: it blocks for the lifetime of the listener, so an MCP tool that started it would hang the calling agent — the same line the sibling compliance tool draws with its cron hint.

### Design decisions worth stating plainly
- **It is a chokepoint, not an enforcement boundary.** A client that can still reach the runtime's real port bypasses the proxy completely, and nothing here can detect that. A control assumed to be mandatory while being trivially bypassable is the false-safety failure this line hunts, so it is in the tool's return value, in the docs, and printed by the CLI on **every** start — not buried. Making it enforcing is an operator task (bind the runtime to localhost, expose only the proxy, or firewall the runtime port); until then captured traffic is a sample, not the population.
- **Requests are inspected; responses stream through untouched.** These clients default to `stream: true`, and buffering a response to inspect the completion would turn every streaming caller into a blocking one — breaking the thing the proxy was installed to protect. The guard governs prompts, exactly as the opt-in path already does.
- **An unscannable request on a governed path is refused, not forwarded.** A body that cannot be parsed as JSON, or that exceeds the scan size cap, is rejected: a proxy a malformed body walks straight past is a suggestion rather than a control.
- **Raw prompts are still never stored.** Captured traffic lands in the ordinary usage log with prompt length, risk band, and redacted findings, so `usage_events` and `anomaly_report` surface it with no new read surface.
- A failing recorder logs and continues: recording is bookkeeping, and losing it must not drop a client's request.

### Verified
Driven over **real HTTP** rather than mocks — a stub upstream on a real socket with a real proxy in front of it, plus the actual CLI against a stub runtime:
- a prompt carrying an AWS access key was blocked with `riskBand: critical` and **never reached the upstream** (asserted on what the upstream received, not merely on the client's 403);
- a denied model was refused with the policy reason while an allowed model passed;
- an ungoverned path (`/api/tags`) passed through and recorded nothing;
- a chunked multi-part response relayed through intact and in order, with upstream headers preserved and hop-by-hop headers dropped;
- an unreachable upstream produced a 502 naming the proxy, so it cannot be mistaken for a model failure;
- the usage log contained the lengths, bands, and findings — and a byte search of the database found **no raw prompt text**.

**Also verified against a real Ollama 0.32.5** — the four runtime-specific gaps are closed:
- **Streaming is genuinely incremental, not buffered**: 81 chunks with the first at 0.23s and the last at 4.61s (a 4.38s spread, against 5.41s measured directly from Ollama), framing intact including the terminal `done:true` record.
- **A long generation** relayed 759 chunks over 42.4s with no timeout and no truncation.
- **`/v1/chat/completions` and `/v1/completions`** both returned 200 with real content through the proxy; keep-alive held over six requests on one connection.
- **Containment re-proved with a positive control.** Ollama does not log prompts even with `OLLAMA_DEBUG_LOG_REQUESTS=true` — the *allowed* prompt was equally absent from its log, which is what exposed that instrument as worthless. A recording pass-through inserted between the proxy and the runtime showed the allowed prompt arriving (the control) while the blocked prompt, the denied model's prompt, and the AWS key never did.

**Still unverified:** the other supported runtimes (llama.cpp, LM Studio, vLLM) through the proxy, and any non-loopback or multi-client deployment.

### Fixed
- **A mistyped block threshold silently disabled risk blocking — in the shipped opt-in path as well as the new proxy.** `_band_ge` looked both names up in an ordered tuple and swallowed the `ValueError`, answering "not at or above the threshold". So `--block-threshold HIGH`, differing from `high` only in case, made **every** prompt pass: a critical AWS-key finding sailed through while the CLI's startup banner still announced the threshold. The same helper is used by `guarded_generate` and `observe_chat`, so a caller passing "HIGH" disabled their gate too. There is now one definition in `scanner` (`BANDS`, `normalize_band`, `band_at_or_above`): comparison is case-insensitive, an unknown **threshold** raises — at proxy construction, so it fails to start rather than serving traffic while enforcing nothing — and an unknown **band** fails *closed*, because an unclassifiable risk should block rather than pass.
- **A mid-stream upstream failure spliced a second HTTP response into the body.** The 502 handler ran regardless of whether the status line had already gone out, so a runtime that died part-way through a generation caused a whole second response — status line, headers and JSON error — to be written into a chunked body the client was already reading. A failure after the headers can only be signalled by leaving the stream unterminated, which is what a truncated response actually is; writing the terminator would claim it completed cleanly. **The first version of the regression test passed against the broken code**: the spliced bytes corrupt the chunked framing before any decoder reaches them, so a decoded-body assertion sees nothing. It now asserts on the raw wire and counts status lines.
- HEAD responses no longer receive a chunked terminator, which would desynchronise the connection.
- OpenAI multi-part message content contributed empty strings for non-text parts (an `image_url`), padding the scanned text with blank lines and inflating the recorded `promptChars`. Caught by a unit test on the extractor.
- `proxy serve` crashed on startup with `'AppConfig' object has no attribute 'name'`: `get_connection` returns `(conn, AppConfig)`, and the resolved target has to come from the config. Caught by running the command rather than only its parts.

## v0.9.0 — 2026-08-10

### Fixed
- **An undetermined outcome no longer exits as a plain failure.** A write whose response was lost carries *both* `error` and `outcomeUnknown`, and the harness deliberately judges unknown first when writing the audit row — the change may have taken effect, so a blind retry could apply it twice. The CLI guard judged `error` first, so the audit said "may have taken effect" while the exit status told a script it had not happened. The two layers now agree (exit 2, not 1), and a test pins the ordering so it cannot silently flip back.
- **The CLI reported a refused or failed governed write as a success.** 4 write call sites printed the governed twin's payload and exited **0** whatever it said — and `@tool_errors` flattens every refusal, guard rejection and upstream failure into `{"error": ...}` rather than raising, so nothing downstream of a `&&` chain or a CI step could tell a blocked write from a landed one. The dry-run path already exited non-zero, which made the asymmetry worse: the preview was stricter than the write it previews. Results now route through a `checked()` helper — exit 1 on an error payload, exit 2 on an undetermined outcome, unchanged on success. This defect class had been fixed repo-by-repo several times and kept coming back; an audit across the whole line found it live in **18 of the 24 tools at once (87 call sites)**, so each tool now carries an invariant test that fails if any future CLI command prints a governed result without checking it.

## v0.8.0 — 2026-08-03

### Fixed
- **An unusable digest pin no longer switches the provenance guard off.** A pin that was not a string travelled through and then read as falsy, so `model_provenance` reported the model `unpinned` with `driftCount: 0` — a tamper check answering "nothing to check" instead of "this does not match". YAML is the usual culprit: an unquoted all-digit digest parses as an int. Pins are normalised to strings at the config boundary, so an unusable one simply never matches and surfaces as `DRIFT`. A blank value is still treated as "no pin", which is what it looks like.
- **`undo apply` replays against the target the original write ran on.** It dispatched the inverse against whatever target the *caller* named — in practice the config's first entry — while the write's own target sat unused in the undo record. On a multi-target config the inverse therefore ran against the wrong host; it only looks harmless because the resource usually is not there, but two hosts holding the same name and the inverse **succeeds on the wrong one, silently**. An explicitly named target still wins. Line-wide: all 24 copies had the identical defect. Caught live in container-host-aiops, where a stop recorded against a Podman target replayed against a Portainer one.

## v0.7.0 — 2026-08-02

### Changed (BREAKING)
- **Requires MCP SDK 2.0** (`mcp[cli]>=2.0,<3.0`). `mcp.server.fastmcp` no longer exists in 2.0; the server is now built with `MCPServer` and reports its package version in the stdio handshake.

### Fixed
- **`undo apply` works from the CLI.** Every write tool is imported lazily inside its own CLI command, so a CLI-driven undo ran in a process where the inverse tool was never registered and failed with "inverse tool is not registered" — for every write tool. Only the MCP entry point, which imports the whole server, worked. Found while live-verifying against a real cluster.
- **An undetermined outcome is audited `unknown`, not `ok`.** The harness only classified a result as undetermined when the payload *also* carried an `error` key, so a write that looked successful but had not been confirmed was recorded as a success.


## v0.6.0 — 2026-07-21

### Changed (BREAKING)
- **Removed the authorization layer** — read-only mode, the approver gate, and rules.yaml deny are gone. The skill no longer decides read vs write; that is the agent's judgement or the connecting account's permissions. `<PREFIX>_READ_ONLY` now has no effect (a startup warning is logged); `<PREFIX>_AUDIT_APPROVED_BY`/`_RATIONALE` are optional audit annotations.
- The retained guarantee is **unbypassable audit over MCP and CLI alike** — no unaudited entry point. Harness = audit + runaway safety guard + undo + sanitize; `risk_level` is a descriptive audit label, not a gate.

See RELEASE_NOTES.md for tool-specific changes.


## v0.5.0 — 2026-07-20

### Fixed
- **`remove_model` no longer records an undo it knows will be refused.** Its inverse is `pull_model`, which the tool's own policy engine rejects for a denied model — so the natural sequence (deny a model, then remove it) left a token that looked valid in `undo_list` and failed at `undo_apply`.
- Harness: a write whose response is lost is audited `status=unknown`, not `error` — it may have taken effect. Undo tokens gain `effectVerified` (undo.db migrated in place).
- Harness: a dry-run no longer records an undo token, and no longer requires a named approver. Guards now run on the preview path.
- Truncated strings end in an ellipsis instead of being cut silently; error messages are capped at 800 chars, not 300.

See RELEASE_NOTES.md for the full detail.

## v0.3.0 — 2026-07-17

### Added
- **New:** llama.cpp / LM Studio / local vLLM runtimes via one OpenAI-compatible transport.
- **Undo executor**: `undo list` / `undo apply <id>` (CLI + MCP) — apply a recorded replayable inverse; the dispatched inverse is re-gated by its own risk tier; single-use, dry-run, double-confirm, both wrapper + inverse audited.

## v0.7.0 — 2026-08-02

### Added
- **Multiple local-LLM runtimes** beyond Ollama, via a runtime registry
  (`ai_guardian/runtimes.py`) selected per target by a `runtime` config field:
  - **llama.cpp** (`llama-server`) — OpenAI-compatible `/v1` plus native `/health`
    and `/props` (served model path/size → a pinnable provenance digest).
  - **LM Studio** — OpenAI-compatible local server (default `:1234`).
  - **vLLM** — OpenAI-compatible **LOCAL single-node** endpoint (default `:8000`).
    GPU inference-**cluster** ops remain out of scope (→ inference-aiops).
  All three share ONE `openai_compat` transport (`ai_guardian/ops/openai_compat.py`);
  per-runtime metadata (default port, health path, provenance strength) lives in
  the registry. Allow/deny policy verdicts, the route-through guard
  (`guarded_generate` / `observe_chat`), provenance drift, `doctor`, and the `init`
  wizard now all work across runtimes.
- Provenance is honest per runtime: `digest` (Ollama), `props`-derived (llama.cpp),
  and `id_only` (LM Studio / vLLM) — a pinned id-only model with no digest is
  reported `unverifiable`, never a false `DRIFT`.

### Notes
- Model lifecycle writes (`pull` / `remove` / `unload`) are Ollama-only; the
  OpenAI-compatible servers load a model at startup and refuse those writes with a
  clear message.

## v0.2.1 — 2026-07-16

### Fixed
- **`secrets.enc` now follows `AI_GUARDIAN_AIOPS_HOME`** (secretstore hardcoded the real
  home directory; config/audit/undo already relocated — found in live verification).
- **Audit fidelity**: failures sanitized into `{"error": ...}` results by the MCP error
  layer are now audited as `status=error` (they previously read as `ok`, hiding failed
  attempts from exception reports), and no undo is recorded for a call that failed.

### Tests
- `doctor` and the `init` wizard are now fully covered (previously ~10–20%); plus a
  regression test for the sanitized-failure audit status.

## v0.2.0 — 2026-07-13

Security-hardening release from a line-wide code review.

### Changed (behavior)
- **Secure by default**: with no `rules.yaml`, high/critical operations now require a
  named approver (`AI_GUARDIAN_AUDIT_APPROVED_BY`). A fresh install no longer allows
  destructive writes unattended; `init` seeds a starter `rules.yaml` you can edit,
  and an operator-authored rules file is honoured as-is.
- `__version__` is now single-sourced from package metadata (the previous release
  self-reported a stale version string).
- Sanitize docs no longer overstate scope: it strips control/format characters and
  truncates; semantic prompt-injection resistance must come from the consuming agent.

### Fixed
- (no tool-specific fixes; line-wide items above)

### Tests
- Governance persistence is now tested against REAL `audit.db`/`undo.db` files
  (write → audit row + inverse undo row with captured prior state).
- The CLI confirmed-write path (dry-run / double-confirm / governed execution) is
  covered end-to-end.
- `pytest-cov` added to the dev dependencies.

## v0.1.1

- Fix: `AI_GUARDIAN_AIOPS_HOME` now also relocates `config.yaml` (was hardcoded to `~/.ai-guardian`).
- Fix: **CLI writes are now audited + undo-recorded** via the governance path — previously only the MCP tools recorded audit/undo; CLI `manage`/`remediate`/etc. writes now go through the same `@governed_tool` layer (they keep their dry-run + double-confirm). CLI write output is now the governed JSON result. No API/tool changes.


All notable changes to ai-guardian are documented here. This project adheres
to [Keep a Changelog](https://keepachangelog.com/) and
[Semantic Versioning](https://semver.org/).

## [0.1.0] — preview

Initial preview release: governed observability + governance for on-endpoint
local LLMs (Ollama) — the complement to IGEL AI Armor. Ships with a bundled
governance harness. **Mock-validated only — not yet verified against a
production Ollama fleet.**

### Added

- **18 MCP tools** (10 read, 8 write), every one wrapped with the bundled
  `@governed_tool` harness (audit, policy, token/runaway budget, undo,
  risk-tiers):
  - **Inventory / state (read)** — `list_models` (each model annotated with the
    allow/deny verdict; shadow models show `allowed:false`), `running_models`
    (VRAM + residency), `model_details` (license/params/capabilities),
    `server_status` (reachability + version), `vram_usage` (flag over-budget).
  - **Policy / provenance (read)** — `policy_view` (allow/deny + digest pins),
    `model_provenance` (digest-drift detection).
  - **Content governance (read)** — `scan_prompt` (pure deterministic scan →
    findings + risk band, no model call), `usage_events` (query the observed-usage
    log), `anomaly_report` (rollup: shadow models, digest drift, high-risk +
    blocked prompts).
  - **Model lifecycle (write)** — `pull_model` (medium; refused if it violates
    policy), `remove_model` (high; dry-run + undo → re-pull; approver-gated),
    `unload_model` (medium; `keep_alive:0` VRAM evict).
  - **Policy writes** — `set_model_allowlist` (medium; undo → prior),
    `set_model_denylist` (medium; undo → prior), `pin_model_digest` (medium).
  - **Route-through guard (write)** — `guarded_generate` and `observe_chat`
    (medium): scan the prompt (secrets/PII/code/jailbreak), check the model
    against policy, record it, and only call Ollama if the risk band is below
    `block_threshold` (default `high`) and the model is allowed. The raw prompt is
    never stored — only its length + redacted findings.
- **Deterministic offline scanner** (`ai_guardian.scanner`) — secrets (AWS AKIA,
  private-key blocks, GitHub / Slack / OpenAI / Google tokens, JWTs, assigned
  `api_key=…`, high-entropy fallback), PII (email, US SSN, credit card with a Luhn
  check), source/config-leak heuristics, and jailbreak / prompt-injection
  signatures → a weighted risk band (low / medium / high / critical; any critical
  dominates). Findings are redacted.
- **Model policy + provenance** (`ai_guardian.ops.policy`) — shell-glob
  `allowed_models` / `denied_models` (deny always wins; empty allowlist =
  allow-all) and `pinned_digests` for drift detection.
- **Observed-usage log** (`ai_guardian.usage`) — SQLite at
  `~/.ai-guardian/usage.db`, separate from the governance `audit.db`.
- **Encrypted secret store** — an optional bearer token is stored encrypted in
  `~/.ai-guardian/secrets.enc` (Fernet + scrypt); never plaintext on disk. Legacy
  `AI_GUARDIAN_<TARGET>_TOKEN` env var honoured as a fallback.
- **CLI** (`ai-guardian`) — `init` wizard, `overview`, `model`
  (list/running/details/pull/remove/unload), `guard`
  (policy/provenance/scan/usage/anomalies), `secret`
  (set/list/rm/migrate/rotate-password), `doctor`, `mcp`. Works zero-config
  against the local Ollama.
- **Connection layer** over Ollama's REST API (`/api/*`, default
  `http://localhost:11434`); optional `Authorization: Bearer` token.

### Known limitations

- Preview / mock-only: the Ollama API paths are exercised against mocked
  responses and need live verification against a production fleet.
- v0.1 content governance is **opt-in route-through**; a **transparent capture
  proxy** for other clients' traffic is planned for **v0.2**.
- IGEL AI Armor interop is doc-level positioning, not a wired integration.
- Out of scope by design: GPU inference-cluster ops, model training/fine-tuning,
  and non-Ollama local-LLM runtimes.
