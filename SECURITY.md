# Security Policy

`jev-engineering-kit` is an open-source, zero-dependency Python toolkit of fail-closed System One helpers designed to sit between untrusted or bulk engineering artifacts (CI logs, advisories, issues, PRs, documentation, soak telemetry) and frontier coding agents or `ai-memory`. Security defects in redaction, transport, input handling, or fail-closed invariants are taken seriously.

## Supported Versions

| Version | Supported |
|---------|-----------|
| `main` (current) | Supported |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue for a security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

- **GitHub Security Advisory**: https://github.com/alphaonedev/jev-engineering-kit/security/advisories/new

Please include:
- Affected helper or module (`src/jev_kit/*.py`) and commit SHA
- Minimal reproduction steps or proof-of-concept input
- Impact assessment (secret leak, fail-open bypass, SSRF/redirect, DoS/ReDoS, symlink/FIFO abuse, etc.)
- Whether you plan to disclose publicly and on what timeline

### Response Targets

| Milestone | Target |
|-----------|--------|
| Acknowledgment | Within 48 hours |
| Initial severity triage | Within 5 business days |
| Coordinated patch & disclosure | Within 90 days maximum |

## Fail-Closed Security Architecture

Every helper in `src/jev_kit/` is engineered around defense-in-depth, fail-closed invariants:

1. **Mandatory pre-egress secret scrubbing (`state` AND `questions`)**:
   - `jev.call_jev()` passes **both** `state` and `questions` through `jev.scrub_state()` before serializing any HTTP request body.
   - `jev_ci_class.redact()` removes full PEM private-key blocks across the entire input (including truncated heads/tails without matching `BEGIN`/`END` markers), then runs linear-time secret redaction patterns (Bearer/Authorization headers, generic `key`/`token`/`secret`/`password` assignments, CLI flags, Slack tokens, API keys, JWTs, URL credentials, GitHub PATs, AWS access keys).
   - Every shortened string passes through `redact_then_cut()` (redact the uncut string first, slice second, drop any token straddling the cut boundary).
   - If the redactor itself cannot be loaded or raises an exception, redaction fails closed (`REDACTION_FAILED` or `JevError`) — raw text is never transmitted.
2. **Transport hardening**:
   - **HTTPS-only** endpoint enforcement (`http://` is permitted exclusively for loopback test hosts `127.0.0.1`, `localhost`, `::1`).
   - **No HTTP redirects** (`_NoRedirect` refuses every `3xx` response so the `Authorization: Bearer` API key is never forwarded to another host).
   - **Explicit pinned model versions** (`JEV_MODEL` defaults to a pinned release such as `jev-1.13.0`; unpinned aliases such as `jev-latest` are refused).
   - API keys are read from `TYPESAFE_API_KEY` (or `~/.env` by path) and are never written to stdout, stderr, or `jev-usage.jsonl`.
3. **Filesystem & input defenses**:
   - Local file reads use regular-file checks (`S_ISREG`) and non-blocking, symlink-refusing opens (`O_NOFOLLOW | O_NONBLOCK` where supported by the OS) to prevent symlink traversal and FIFO hangs.
   - Byte and line budgets bound memory and runtime before parsing or egress.
   - All redaction patterns are written to run in **linear time** in input length (no catastrophic backtracking / ReDoS).
4. **Numeric & verdict integrity**:
   - Confidence and probability extractors reject booleans, out-of-range values, `NaN`, and `+/-Inf` via `math.isfinite()`.
   - Opaque question IDs and deterministic code-owned floors (`>= 0.80` confidence floor, security path globs, high/critical/unknown CVE fail-closed rules, untrusted-input `QUARANTINE` airlock) ensure the model can advise or raise risk class, never silently lower a safety boundary.
5. **Zero third-party runtime dependencies**:
   - Every module in `src/jev_kit/` uses the Python 3.11+ standard library only, verified in CI by an AST import audit.

## Untrusted External Issues & Pull Requests: 4-Layer Defense-in-Depth Intake Architecture

Untrusted external GitHub issues, comments, pull requests, and third-party logs are **never auto-executed** by this repository or its CI workflows. **No single classifier or pre-screen (including `jev_airlock.py` alone) is a 100% guarantee against novel prompt injection.** Therefore, untrusted external text MUST be processed through a **4-Layer Defense-in-Depth Untrusted Intake Architecture**:

1. **Layer 1 — Fail-Closed Airlock & Cryptographic Nonce Framing (`jev_airlock.py --structured-envelope`):**
   - Runs $0 deterministic linear-time (`O(N)`) pre-screening BEFORE any network call: quarantines NUL/binary/control bytes, Unicode tags (`U+E0000..U+E007F`), bidi controls, dangerous `Cf` invisibles, zero-width floods, HTML comments (`<!--`), NFKC+Cf-stripped injection/pipe-to-shell markers, LLM chat-template role-spoofing delimiters (`<|im_start|>`, `<|im_end|>`, `<|system|>`, `<|assistant|>`, `<|user|>`, `<|endoftext|>`, `<|start_header_id|>`, `<|end_header_id|>`, `<|eot_id|>`, `<|begin_of_text|>`, `<start_of_turn>`, `<end_of_turn>`, `[INST]`, `[/INST]`, `<<SYS>>`, `<</SYS>>`, line-start `### system:` / `### instruction:`), inline/reference Markdown and HTML `<img>` external query-string image beacons (including HTML `?` entity variants), and suspicious encoded hex (`>= 128` hex chars) / base64 & RFC 4648 §5 base64url (`>= 96` chars; plus any `>= 192`-char non-slash segment inside any URL) blobs (while exempting 40-char git SHAs, 64-char SHA-256 digests, legitimate multi-segment URLs including 128-char SHA-512 release digests, real file paths, and mangled Rust symbols).
   - Fails closed to `QUARANTINE` on truncation (`> 32 KiB` or any line `> 4096` chars), low safety confidence (`< 0.80`), `NaN`/`Inf`/malformed answers, or Jev unavailability.
   - Emits a strict closed-schema `airlock.v1` envelope with a fresh **96-bit cryptographic per-run nonce** (`os.urandom(12).hex()`) wrapping secret-redacted text in `<UNTRUSTED_DATA_<nonce>>...</UNTRUSTED_DATA_<nonce>>` **ONLY when `verdict == "SAFE"`** and redacted text passes fail-closed framability checks. Whenever `verdict != "SAFE"` (`QUARANTINE` or `SECURITY_ESCALATE`), `frame_nonce` and `framed_text` are strictly `null`.
2. **Layer 2 — Zero-Capability Reader Sandbox:**
   - Any downstream reader inspecting a `SAFE` framed envelope executes inside a zero-capability sandbox: **zero file writes, zero shell execution, zero secrets/credentials in environment, and zero network egress**.
3. **Layer 3 — Dual-LLM Data-vs-Control Separation:**
   - The quarantined reader LLM reduces the `SAFE` nonce-framed envelope into a strict closed JSON summary (`{component, symptom, repro_steps}`) without tool access. Only that schema-validated data object crosses into the privileged frontier coding agent — raw untrusted text never enters the control plane.
4. **Layer 4 — Sticky Cryptographic Taint (`ai-memory v1.1.0` `AuthorityOrigin`):**
   - Even when `verdict == "SAFE"`, every airlock envelope permanently stamps `authority_origin: "external_untrusted"`, `tainted: true`, `max_privilege: "read_only_sandbox_only"`, and `allow_direct_execution: false`. This maps 1-to-1 into `ai-memory v1.1.0` `AuthorityOrigin` + sticky taint enforcement so externally derived facts can **never** elevate authority or override signed `OperatorDirective` rules.

CI runs only deterministic unit tests and static audits on pull requests without injecting API secrets.

## Out of Scope

- Vulnerabilities in upstream third-party services or external APIs (report those to their respective vendors)
- Local misconfiguration where an operator explicitly disables checks or commits secrets to their own repository
