# Changelog

## v0.2.0 - 2026-12-27

- **Proxy and ledger fail-closed hardening (50 unit tests).** Serialized
  same-session ledger appends with per-session mutexes (normalized for Windows
  case-insensitive paths); restricted crash-recovery truncation strictly to
  torn or unterminated final lines at EOF while failing closed on interior
  corruption and `sid` mismatches; preserved upstream HTTP status codes and
  `Content-Type` headers; disabled automatic upstream redirects; refused
  multi-choice requests (`n > 1` / `candidateCount > 1`); recorded
  `capture.response` (`status`, `sha256`, `bytes`) and `usage_raw` omission
  digests across profiles; preserved pre-redaction `transparency` flags;
  added OpenAI `message.function_call` fallback and multi-block Anthropic text
  concatenation; and isolated `pointer/hash` payload files per capture.

- **Continuations are retired.** AEP refuses streaming, and each entry holds
  one complete reply released only after it is durable, so the `cont` field,
  open and abandoned entries and continuation gating had no writer. Writers
  must not write `cont`; readers accept and ignore it in older ledgers. This
  retires an optional field nothing produced, so `v` stays 1. Section and test
  numbers are kept so references stay valid. The AAT mapping drops its
  continuation rows.

- **Breaking: one name, AEP.** The protocol keeps no trace of its old name:
  `HARNESS_ROOT`, `HARNESS_LISTEN` and `HARNESS_DEFAULT_SESSION` are now
  `AEP_ROOT`, `AEP_LISTEN` and `AEP_DEFAULT_SESSION`, matching the `AEP_*`
  policy variables; the headers `x-harness-session`, `x-harness-seq` and
  `x-harness-prev` are now `x-aep-*`, and `x-aep-*` request headers are never
  forwarded. Old names fail loudly instead of being ignored: the proxy does
  not start while an old variable is set, and a request with an
  `x-harness-*` header gets HTTP 400 naming its replacement. The Harness
  Protocol is now the AEP Protocol. Clients must update together (AI Steward
  does).
- Require an explicit AEP capture policy at startup.
- Add `metadata-only`, policy-configured `redacted`, protected `pointer/hash`,
  and explicit `raw-opt-in` profiles.
- Record profile, policy revision, retention, scope, observations, omissions and
  content digests in accepted ledger entries.
- Remove raw response, reasoning, action and provider usage detail from
  `metadata-only` entries while preserving independent event evidence.
- Record observed, retained and omitted payload bytes for measurable
  profile-dependent capture cost.

## v0.1.0 - 2026-11-28

First public release of Agent Evidence Proxy (AEP).

- Renamed the product, repository, Rust crate, binary, and CI artifacts from
  LLM Harness Proxy to Agent Evidence Proxy.
- Captures buffered OpenAI-compatible, Anthropic, and Gemini model responses.
- Persists provider-reported usage, tool calls, and exposed reasoning fields.
- Writes an RFC 8785-canonicalized, SHA-256-linked JSONL ledger and fsyncs it
  before releasing the response.
- Refuses streaming requests and event-stream upstream responses so the
  fail-closed write-before-release boundary remains intact.
- Validates session identifiers and keeps the ledger root and upstream endpoints
  outside request control.
- Publishes 36 focused tests and Windows/Linux x86_64 release binaries.

This release does not capture traffic that bypasses the proxy, client-side tool
execution, provider-hidden reasoning, or request bodies. A hash chain detects
partial or accidental edits but cannot prevent an actor with authority to
rewrite the entire ledger and its chain.
