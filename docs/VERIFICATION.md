# Live verification — ai-guardian

## Deployment guidance — v0.14.8 (2026-12-31)

Explain how to inject the master password at launch and protect process environments, legacy files and backups. Separate token-free loopback from an HTTPS endpoint with a bearer token.

Documentation review only. The examples describe deployment choices. They do not change defaults, enforce access controls or establish new live verification. Runtime and governance code are unchanged.

References include [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html), [RFC 6750 §5.3](https://www.rfc-editor.org/rfc/rfc6750.html#section-5.3).

## Response integrity — v0.14.7 (2026-12-29)

Reject empty, null or undecodable JSON reads with an explicit API error. Keep legitimate empty write acknowledgements. Route malformed nonempty write responses through the existing uncertain-outcome path. Treat show and inference POSTs as data requests. Preserve empty delete acknowledgements.

Local regressions in `tests/test_response_integrity.py` exercise HTTPX response decoding with a mock transport. No new live deployment verification is claimed. These checks cover the tested paths and do not validate every upstream response schema.

References include [HTTP 204 semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5), [JSON syntax](https://www.rfc-editor.org/rfc/rfc8259.html#section-2). The decision to require data for a JSON read is a client contract.

## Local proxy regression (2026-11-08)

On a macOS host with a system HTTP proxy, the loopback proxy tests returned
HTTP 502 before reaching their local upstream. An explicit regression test with
`HTTP_PROXY` set and `NO_PROXY` removed failed before the fix and passes now:
`GuardianProxy` bypasses environment proxy discovery only when its upstream is
loopback. Remote upstreams retain their configured proxy behavior. The full
suite passed (358 tests); Ruff and Bandit reported no Medium or High findings.
This tests a real loopback HTTP server, not a newly deployed Ollama runtime.

`ai-guardian` is published on PyPI, the MCP Registry, and ClawHub. Its
verification story splits cleanly in two, and the split matters:

> **The scanner, policy engine, and risk-band are pure deterministic offline
> logic** — no model, no network — and are verified as such by the test suite.
> **The runtime API paths** are partly verified: the core Ollama route-through
> (generate + policy deny) was exercised against a real Ollama 0.24.0 on
> 2026-07-13 — see the section below for exactly which boxes that covered. The
> remaining Ollama surface, and the whole OpenAI-compatible dialect
> (llama.cpp / LM Studio / local vLLM), are still mock-only.

This document defines exactly what a live verification run must cover, and the
criteria for recording this tool as live-verified. It is deliberately
checklist-shaped so the result is reproducible and auditable — not a subjective
"seems fine".

## Already live-verified — partial ✅ (2026-07-13, real Ollama 0.24.0)

A live run against a real Ollama **0.24.0** was completed on 2026-07-13 and
closed the governance loop end-to-end. What it actually covered:

- **Scanner on real content** — a prompt carrying a real-format AWS key, an SSN,
  and a jailbreak phrase: all three categories fired (section 3, box 1).
- **Route-through against a real model** — `guarded_generate` reached Ollama and
  returned a genuine completion from `llama3` (section 4, box 1).
- **Policy deny actually intercepted** — a disallowed model was blocked on policy
  before the runtime call (section 4, box 3).
- **Undo capture** — a governed write recorded its inverse descriptor and the
  audit row landed (section 5, box 1).

Those boxes are ticked below.

## 🟡 Second round (2026-08-03): the remaining gaps, against a real Ollama 0.32.5

Undo **replay**, residency reads, provenance drift and the OpenAI-compatible
surface were all exercised live. One defect, one honest limitation:

- **Undo replay works.** `set_model_allowlist` wrote a two-entry allowlist, and
  `undo apply` restored the prior (empty) list — `applied: true`,
  `effectVerified: true`, confirmed by re-reading the config file.
- 🔴 **An unusable digest pin silently disarmed the guard.** With a pin that YAML
  had parsed as a non-string, `model_provenance` reported the model `unpinned`
  and `driftCount: 0` — a tamper check saying "nothing to check". Pins are now
  normalised to strings at the config boundary, so an unusable pin never matches
  and shows up as `DRIFT`. Drift detection itself is correct: a wrong (realistic,
  hex) pin produced `status: DRIFT`, `driftCount: 1`, and the model appeared in
  the `anomalies` rollup.
- **Residency reads are right, but were unreadable on a CPU-only host** — the
  common case for a local-LLM guardian. `size_vram` is a truthful `0` there and
  was the only size reported, so a resident 484 MB model read as nothing loaded.
  `sizeBytes` (what it actually occupies) is now returned alongside.
- **The OpenAI-compatible surface is no longer mock-only.** Exercised against a
  genuine `/v1` implementation (Ollama's own OpenAI-compatible endpoint):
  `doctor`, `model list`, `model running` and `overview` all behaved, with
  `null` — not `0` or `""` — for the fields the OpenAI schema simply does not
  carry (digest, sizes, quantization).
  > Stated precisely: this verifies the **OpenAI-compatible client path** and
  > the runtimes whose health probe is `/v1/models` (lmstudio, vllm). It does
  > **not** verify llama.cpp's own `/health` probe, LM Studio, or vLLM as
  > products — those still need the real servers.

## What the test suite already guarantees

- Every module imports; the CLI builds; every MCP tool carries the
  `@governed_tool` harness marker (`tests/test_smoke.py`).
- **Scanner determinism**: the same input text always yields the same findings
  and the same weighted risk band. Secret, PII, source-code, and jailbreak
  signatures each fire on positive fixtures and stay quiet on negatives.
- **Redaction**: findings carry only a short masked preview — a detected secret
  is never re-emitted in the finding, the usage log, or the audit row.
- **Policy gating**: allowlist/denylist verdicts are computed correctly,
  including glob patterns, and `pull_model` is refused on a policy violation.
- **Block threshold**: `guarded_generate` / `observe_chat` block before the
  runtime call when the band is `>= block_threshold` or the model is disallowed.
- Write tools carry the correct risk tier and record the correct inverse undo
  descriptor (allowlist/denylist → prior list, `remove_model` → re-pull).
- Governance genuinely persists: audit rows and undo tokens land in a real
  SQLite DB; observed usage lands in a **separate** `usage.db`.

What it does **not** guarantee: that real Ollama `/api/tags`, `/api/ps`,
`/api/show`, `/api/version`, `/api/generate`, `/api/chat` and `/api/pull`
response shapes — and the OpenAI-compatible dialects of llama.cpp / LM Studio /
local vLLM — match what these tools parse.

## Prerequisites for a live run

Cheap and local. You need:

- A real **Ollama** on `http://localhost:11434` with at least two small models
  pulled (one to sanction, one to treat as "shadow"), and one you are willing to
  **remove**. A 1–3B model keeps the pulls fast.
- For the multi-runtime section, one OpenAI-compatible local runtime
  (llama.cpp server, LM Studio, or a local single-node vLLM).
- No GPU is strictly required — Ollama on CPU exercises every API path; only
  `vram_usage` needs a GPU to return interesting numbers.

```bash
uv tool install ai-guardian-aiops
ai-guardian doctor         # works zero-config against a local Ollama
```

## Verification checklist

Tick every box. A box that cannot be ticked is a verification gap — record it,
do not silently pass.

### 1. Connectivity (the fastest live gate)
- [ ] `ai-guardian doctor` → green: real reachability plus the version reported
      by `/api/version`.
- [ ] `server_status` → the actual running version, not a default.

### 2. Reads return real, well-shaped data
- [ ] `ai-guardian model list` → every model you actually pulled, with correct
      digests and a correct allow/deny verdict per the current policy.
- [ ] `ai-guardian model running` / `running_models` → after a generation, the
      loaded model appears with a plausible VRAM footprint and residency expiry;
      after `keep_alive` lapses, it disappears.
- [ ] `model_details` → license / parameters / capabilities populated for a real
      model, and no crash on a model whose modelfile lacks those fields.
- [ ] `vram_usage` → matches `nvidia-smi` (or the platform equivalent) while a
      model is resident.
- [ ] `ai-guardian overview` → model counts and shadow count agree with
      `model list`.

### 3. The scanner and risk band on real content
- [x] `ai-guardian guard scan` on a text containing a **real-format** AWS key,
      an SSN, and a jailbreak phrase → all three categories fire with the
      expected severities and the band is `high`. — **verified 2026-07-13 (Ollama 0.24.0)**.
- [ ] The same scan run twice → **byte-identical** findings and band
      (determinism holds outside the test fixtures too).
- [ ] The findings contain only a **masked preview** — grep the output, the
      usage log, and `~/.ai-guardian/audit.db` to confirm the full secret
      appears **nowhere**. This is a **blocking** check.
- [ ] A benign prompt → band low, zero findings (no false-positive storm on
      ordinary text).

### 4. Route-through governance actually blocks
- [x] `guarded_generate(model, benign_prompt)` → the call reaches Ollama and
      returns a real completion; the event is recorded in `usage.db`. — **verified 2026-07-13 (Ollama 0.24.0)** (llama3).
- [ ] `guarded_generate(model, secret_laden_prompt, block_threshold="high")` →
      **blocked before Ollama**. Confirm the runtime never saw it by checking
      Ollama's own logs, not just this tool's output.
- [x] `guarded_generate(disallowed_model, benign_prompt)` → blocked on policy,
      regardless of band. — **verified 2026-07-13 (Ollama 0.24.0)**.
- [ ] `observe_chat` → same behaviour for `/api/chat`-shaped messages.
- [ ] `ai-guardian guard usage` → blocked and allowed events are both present,
      with prompt **length** recorded but never the prompt itself.

### 5. A reversible write + its undo (governance closes the loop)
- [x] `set_model_allowlist([...])` → the verdicts in `model list` change
      accordingly; the result carries an `_undo_id`; a row lands in
      `~/.ai-guardian/audit.db`. — **verified 2026-07-13 (Ollama 0.24.0)** (capture only — replay below is still open).
- [ ] `ai-guardian undo list` → `undo apply <id>` restores the **prior**
      allowlist exactly (proves undo captured pre-state, not a guess).
- [ ] `set_model_denylist` then `undo apply` → same.
- [ ] `ai-guardian model remove <throwaway> --dry-run` → prints the call, removes
      nothing; then for real → the model is gone and `undo apply` re-pulls it.
      Note the re-pull comes from the registry, so verify the digest afterwards
      rather than assuming bit-identity.
- [ ] `unload_model` → the model leaves `running_models` and VRAM is freed.

### 6. Provenance drift detection
- [ ] `pin_model_digest(model, digest)` → the pin is stored and shown by
      `policy_view`.
- [ ] `model_provenance` immediately after → `status` is clean for that model.
- [ ] Force a drift: `ollama pull` a **different tag** of the same name (or
      re-pull an updated model) → `ai-guardian guard provenance` reports
      `status: DRIFT`.
- [ ] `anomaly_report` → the drift, the shadow model, and the blocked prompts
      from section 4 all appear in the rollup.

### 7. Audit is unbypassable — both entry points
- [ ] Run `remove_model` over MCP and the same op over the CLI; confirm **both**
      land a row in `audit.db`, and that `AI_GUARDIAN_AUDIT_APPROVED_BY` /
      `AI_GUARDIAN_AUDIT_RATIONALE`, when set, appear on the row (recorded, never
      required — the skill authorizes nothing).
- [ ] A failed write is audited with `status=error` and records **no** undo token.
- [ ] `AI_GUARDIAN_AIOPS_HOME` set to a temp dir relocates `audit.db`,
      `usage.db`, and the secret store (no hardcoded real `$HOME`).
- [ ] A tight scan loop trips the runaway budget guard.

### 8. Other local runtimes (separate pass)
- [ ] Repeat sections 1, 2, and 4 against one OpenAI-compatible runtime
      (llama.cpp / LM Studio / local vLLM) with `runtime` set accordingly.
      An Ollama-only run does **not** verify these dialects.

### 9. Cleanup
- [ ] Remove the throwaway model and the test pins; confirm the removals are
      audited and tagged with the right risk tier.

## Criteria to consider this tool live-verified

Record `ai-guardian` as live-verified **only when all of the following hold**:

1. Every box in sections 1–7 and 9 is ticked against a real Ollama, and the
   Ollama version is recorded (e.g. "verified on Ollama 0.24"). Section 8 is
   ticked and recorded **separately per runtime** — an Ollama-only run must be
   recorded as Ollama-only.
2. Section 3's redaction check passed by **grepping the on-disk logs**, not by
   reading the console output.
3. Section 4's block check was confirmed from the **runtime's own logs** — the
   claim is that the prompt never reached the model, and only the model's side
   can prove that.
4. Any response-shape mismatch found during the run is fixed **and covered by a
   test**, so the mock suite cannot regress it.
5. The run is written up in this repo's release notes with the date, the tool
   version, and the runtime version, matching how the line records its other
   live-verified tools.

Note the scope of the claim even when fully green: route-through governance is
**opt-in**. It governs what is routed through it, and nothing else. Any client
calling the runtime directly bypasses it entirely — a transparent capture proxy
is a v0.2 roadmap item. A green checklist must not be described as fleet-wide
coverage.

## Notes for maintainers

- `ai-guardian doctor` is the single fastest live entry point; start there.
- This tool is among the cheapest in the line to verify: a laptop, Ollama, and
  two small models cover sections 1–7.
- The scanner half needs no live run at all — it is pure and deterministic, and
  the suite already covers it. Spend the live time on the API paths and on the
  two claims that can only be proven externally: redaction (section 3) and
  genuine pre-runtime blocking (section 4).
- The verification story for the whole product line is tracked centrally; add
  this tool's result there once green so the verification-debt ledger stays
  accurate.

## Capture proxy ✅ — live-verified against real Ollama 0.32.5 (2026-08-11)

Both halves are now done: the mechanics over real HTTP with a stub upstream, and
the runtime-specific behaviour against a real Ollama **0.32.5** (note: the
handbook's earlier ai-guardian verification used 0.24.0).

**Containment, with a positive control.** Ollama does not log prompts even with
`OLLAMA_DEBUG_LOG_REQUESTS=true`, so a grep of its log proves nothing — the
*allowed* prompt was equally absent, which is what exposed the instrument as
useless. A recording pass-through was inserted instead, giving
`client → proxy:11435 → recorder:11436 → ollama:11434`:

| marker | reached the runtime? |
|---|---|
| `ALLOWEDMARKER` (clean prompt) | **yes** — the positive control that makes the rest meaningful |
| `BLOCKEDMARKER` + an AWS key | no |
| `DENIEDMARKER` (denied model) | no |
| the AWS key itself | no |

**The four previously-unverified runtime behaviours:**

1. **Real streaming NDJSON, genuinely incremental.** A warm-model generation
   relayed 81 chunks with the first at **0.23 s** and the last at **4.61 s** — a
   4.38 s spread, against 5.41 s measured directly from Ollama. Chunks arrive over
   time; the relay does not buffer. Framing is intact, including the terminal
   `done:true` record with `context` and the timing fields.
2. **A long generation.** 759 chunks relayed over **42.4 s** with no timeout and
   no truncation, which exercises the 300 s default far past a single buffer.
3. **The OpenAI-compat paths** `/v1/chat/completions` and `/v1/completions` both
   returned 200 with real `choices` content through the proxy.
4. **Keep-alive**: six requests on one client connection, all 200.

Also confirmed live: `/api/tags` (ungoverned) passed through and returned the four
real installed models; the usage log recorded 18 proxy events with **12 distinct**
`prompt_chars` values, and a byte search of `usage.db` found no prompt text — not
even from the requests that were allowed through.

> ⚠️ One measurement trap worth keeping: grouping the usage rows by band made
> `prompt_chars` look constant. That was SQLite returning an arbitrary row per
> group, not a stuck counter — listing the rows individually showed 12 distinct
> lengths. **A summary query is not a measurement.**

### The earlier stub-based run (kept: it is what found the defects)

### Mechanics over real HTTP with a stub upstream

The proxy is exercised as HTTP, not as mocked calls: a stub upstream on a real
socket with a real `GuardianProxy` in front of it, plus the actual
`ai-guardian proxy serve` CLI pointed at a stub runtime.

Verified:

- a prompt carrying an AWS access key was blocked (`riskBand: critical`) and
  **never reached the upstream** — the assertion is on what the upstream
  received, not on the client's 403, because only the former shows containment;
- a denied model was refused with the policy reason; an allowed model passed;
- `/api/tags` (ungoverned) passed through and recorded nothing;
- a chunked multi-part response relayed intact and in order, upstream headers
  preserved and hop-by-hop headers dropped;
- an unreachable upstream returned 502 **naming the proxy**, so it cannot be
  mistaken for a model failure;
- a malformed body on a governed path was refused rather than forwarded;
- the usage log held prompt lengths, bands and redacted findings, and a byte
  search of the database found **no raw prompt text**.

Two defects were found by doing this rather than reasoning about it: non-text
OpenAI content parts padded the scanned text and inflated `promptChars`, and
`proxy serve` crashed on startup because `get_connection` returns
`(conn, AppConfig)` and the resolved target comes from the config.

**These were the gaps at the time; all four are now closed above:**

1. **The runtime's actual streaming semantics.** The stub emits chunked NDJSON
   because that is what Ollama documents; whether a real streaming generation
   relays with acceptable latency and without the client mis-framing it is
   unmeasured. This is the highest-risk gap: it is exactly the shape that broke
   in other tools of this line only under a live run.
2. **Header and timeout behaviour under a long generation.** The 300s default was
   chosen because a local model answering slowly must not look like a proxy
   timeout — but no real long generation has run through it.
3. **`/v1/*` OpenAI-compat paths against a runtime that actually serves them.**
4. **Behaviour with a client that keeps the connection alive across many
   requests** (HTTP/1.1 keep-alive is enabled; only short-lived curl/httpx
   clients have been used).

All four were subsequently closed against real Ollama 0.32.5 (see the section
above). What remains genuinely unverified: behaviour against the other supported
runtimes (llama.cpp, LM Studio, vLLM) through the proxy, and any
non-loopback/multi-client deployment.

## Governance hardening — local synthetic verification (2026-10-30)

The shared governance tests exercise a durable `pending` row before a write, refusal when the audit DB cannot persist that row, a visible pending row after finalization failure, explicit reconciliation to `unknown`, async/preview parity, result minimization, and metadata-only telemetry with `AIOPS_WORKFLOW_ID`. The tests use a temporary SQLite DB and synthetic tools; they do not claim a new live upstream write was performed. Existing audit rows and rotated archives from earlier releases are not automatically scrubbed. A pending intent from another process is never auto-reconciled. On POSIX the rotation/intent lock spans processes; on Windows it currently protects only threads in this process.


## MCP execution outcome consistency — 2026-12-27

The shared adapter now executes the SDK tool callable once without result
conversion, waits for the original governed value to complete audit/undo,
then uses SDK metadata conversion and projects explicit execution errors or
outcomeUnknown into isError=true. Ordinary business lists or strings are not
classified by searching their content. Legacy list/text failures have internal
carriers; JSON shapes are retained. Unknown list failures add outcomeUnknown
and the existing verify-before-retry note to their error item. Audit keeps
summary-only error/unknown metadata and does not record false failure undo.
This corrects implementation of the existing outcome contract; no authorization
switch, approval gate, audit bypass or automatic retry was introduced.

The new test_mcp_execution_outcomes.py regressions fail against this repository's
pre-fix HEAD. They cover explicit unknown without an error field, null and
nested item-error successes, raw value compatibility and real stdio sessions.
A synthetic mutation checks durable pending intent before its one execution,
final audit status and no undo on failure. Synthetic failures use this tool's
own existing exception classification; no production requests or faults are
involved. Read-only previews have no uncertain-exception handler and skip that
specific case while still testing explicit unknown result projection. These
are local protocol tests, not newly claimed live platform acceptance.

Release validation for 0.14.2: 382 passed in 73.11s (0:01:13). Ruff, Bandit (zero Medium+)
and all five root gates passed. Fresh outside-checkout wheel installation with
site-packages imports and the resolved MCP SDK passed the outcome suite;
additional declared-return-schema regressions passed in source and installed
environments. This is local protocol evidence, not new live platform testing.
## CLI dependency compatibility (2026-12-27)

The latest-allowed-dependency CI lane reproduced nine initialization failures
with Typer 0.30.1 and Click 8.5.1 on Python 3.13. The first runtime prompt passed
an external `click.Choice` into Typer's coercion layer, which raised an assertion.
[Typer's 0.26 release notes](https://typer.tiangolo.com/release-notes/) document
vendored Click and the removal of support for external Click-specific types.

Runtime selection now supplies a standard Python `StrEnum` built from the same
runtime registry. An added end-to-end regression submits an invalid runtime,
then a valid choice, and checks the written target and default port. It failed
before the change in the reproduced dependency environment; all ten wizard
tests passed afterward. Existing defaults, optional encrypted token storage,
model policy fields and doctor behavior remain covered. This is isolated CLI
evidence; it does not add live LLM-platform or production validation.


The full locked and latest-allowed-dependency CI suites, Ruff, Bandit (zero
Medium+), builds and outside-checkout wheel protocol checks also passed after
the correction. Release 0.14.4 includes this initialization compatibility fix
and the layered CI/release checks. After the version bump and installer
correction, both the locked and latest-allowed-dependency full suites passed
422 tests, Ruff and Bandit (zero Medium+). Each built wheel was installed
outside the checkout; all 49 Python source files matched, and all 31 protocol
outcome tests passed. The latest lane used Python 3.13, Typer 0.30.1 and MCP
2.4.1. Channel acceptance is recorded separately from this local CLI evidence.
The vendored governance implementation is unchanged.


## Skill installer distribution (2026-12-27)

Release review found that the skill frontmatter used `ai-guardian` as its
automatic installer package, while this project publishes `ai-guardian-aiops`.
The documented CLI command and MCP manifests already used the latter. A
regression comparing the frontmatter installer with project metadata failed
before the correction. The installer now selects this project's distribution;
the skill ID and CLI names remain `ai-guardian`. This is packaging metadata,
with no change to authorization, audit, budgets, risk labels or undo.


## Linux truncated-stream fixture and blocked candidate (2026-12-27)

The [0.14.3 release workflow](https://github.com/AIops-tools/AI-Guardian/actions/runs/52091570733)
passed the latest-dependency lane but the locked Python 3.11 lane reported
421 passed and one failure: the client received headers without the first
chunk in `test_a_mid_stream_upstream_failure_does_not_splice_a_second_response`.
The proxy logged a connection reset from the test upstream. PyPI upload was
skipped and Registry publication was blocked; the 0.14.3 tag is retained.

The test upstream had closed a connection with an unread POST body. It now
consumes the body and lets the HTTP handler close after flushing its first
chunk, still omitting the chunked terminator. Assertions still require the
first chunk, exactly one status line, no spliced 502 and a truncated stream.
Only the fixture changes; proxy and governance runtime code are unchanged.
The corrected release candidate is 0.14.4.

The corrected candidate passed the locked Python 3.11 full suite (422 tests),
Ruff, Bandit (zero Medium+) and fresh outside-checkout wheel checks. The
truncated-stream test passed 20 consecutive isolated invocations. In throwaway
source copies, reintroducing either a spliced second response or a false clean
terminator caused this test to fail, while the unmodified implementation
passed. These are fixture/protocol checks, not new live Ollama validation.


## CLI input and current documentation — 2026-12-29

The new `test_cli_secure_inputs.py` contract covers encrypted stdin storage,
hidden-prompt compatibility, legacy argv warnings on stderr, whitespace and
line-ending handling, bounded reads, and failure before password resolution
or storage for invalid inputs. These use synthetic credentials and isolated
stores; they add no live platform acceptance or production fault evidence.
The original credential path failed the new regressions before the correction.

`test_scan_input_privacy.py` checks CLI scan input and the existing audit
redactor declarations on `scan_prompt`, `guarded_generate` and `observe_chat`.
Synthetic ok/error/unknown operations verify a single invocation and redacted
pending/final parameters. An actual MCP stdio session exercises the pure
scanner without a model or network call. The pre-fix source failed these
privacy regressions. Older audit rows and archives are not rewritten; their
retention and review remain the operator's responsibility.

Current installation examples and capability claims were reviewed separately
from historical verification records. Vendored governance source, platform
operations, authorization, risk levels, budgets and undo design are unchanged.
Full release validation and actual channel acceptance are recorded separately.

Release-candidate validation after the 0.14.5 bump: the locked full
suite passed (450 collected cases), Ruff passed, and Bandit reported zero
Medium-or-higher findings. A fresh outside-checkout installation of the built
wheel matched all Python source hashes and passed the MCP outcome tests.
All 35 tool suites and all five handbook gates passed for this batch.
A separate Python 3.13 snapshot also passed the full suite and fresh-wheel
checks with newly resolved latest allowed dependencies.


## Linux CLI presentation check and blocked candidate — 2026-12-29

The [0.14.5 release](https://github.com/AIops-tools/AI-Guardian/actions/runs/52520632828)
was blocked in both Linux lanes by the new missing-input error-text assertion
(449 passed, one failed). Output contained terminal formatting. Ruff, Bandit,
build and the outside-checkout wheel checks passed, but the failed full suite
prevented PyPI upload and Registry publication. No skill or bundle was published
for this candidate; the immutable tag and failed run are retained.

The regression now removes terminal formatting before checking the complete
`Provide text or --stdin.` message. It requires exit 2, proves the scanner is
not invoked, and exercises both color modes. Separate full Linux runs on the
[test-fix commit](https://github.com/AIops-tools/AI-Guardian/commit/4810b346a175d02b9bfef8348b283020d1bd89be)
passed with [locked dependencies](https://github.com/AIops-tools/AI-Guardian/actions/runs/52522198034)
and [latest allowed dependencies](https://github.com/AIops-tools/AI-Guardian/actions/runs/52522205631).
The corrected release candidate is 0.14.6; scanner, CLI and vendored governance
runtime source are unchanged from the blocked 0.14.5 candidate.

Corrected candidate 0.14.6 validation after the bump: all 35 locked full
suites, Ruff, Bandit (zero Medium+) and all five root gates passed again.
AI-Guardian passed 451 tests. A separate Python 3.13 latest-allowed-dependency
full snapshot and fresh-wheel check also passed for this exact version.
These are isolated test/protocol checks and add no live LLM-platform evidence.
