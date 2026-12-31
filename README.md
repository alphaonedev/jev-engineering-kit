# jev-engineering-kit

**Universal, zero-dependency Python helpers showing how software engineering teams pair TypeSafe Jev (System One) fast-path classification with frontier coding agents and [`ai-memory`](https://github.com/alphaonedev/ai-memory-mcp).**

> **Thesis:** Frontier reasoning models should spend their 200k-token contexts on architecture, code, and security — not grepping 4 MB CI logs, triaging Dependabot JSON, scanning gigabyte soak logs, or reading untrusted public GitHub comments. Offload repetitive, bounded classification and extraction to ~100 ms System One batch calls guarded by deterministic, fail-closed Python code.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+ Stdlib Only](https://img.shields.io/badge/Python-3.11%2B%20stdlib--only-2f7d5b.svg)](src/jev_kit/)

- **GitHub Pages Guide & Architecture:** https://alphaonedev.github.io/jev-engineering-kit/
- **For AI Agents (`llms.txt`):** [llms.txt](llms.txt) · [Complete Playbook (`llms-full.txt`)](https://alphaonedev.github.io/jev-engineering-kit/llms-full.txt)
- **Detailed Use-Case Playbook:** [docs/use-cases.md](docs/use-cases.md)
- **Security Architecture & Reporting:** [SECURITY.md](SECURITY.md)

---

## Quickstart

Zero `pip install` required — every helper uses the **Python 3.11+ standard library only** (compatible with Python 3.10+ stdlib). AI coding agents can fetch [`llms.txt`](llms.txt) or the full single-fetch playbook at [https://alphaonedev.github.io/jev-engineering-kit/llms-full.txt](https://alphaonedev.github.io/jev-engineering-kit/llms-full.txt) for drop-in `AGENTS.md`/`CLAUDE.md`/`GEMINI.md` wiring.

```bash
git clone https://github.com/alphaonedev/jev-engineering-kit.git
cd jev-engineering-kit

# Required: TypeSafe API key (never printed or logged)
export TYPESAFE_API_KEY="your-typesafe-api-key"

# Optional overrides (pinned model default: jev-1.13.0; never uses unpinned aliases)
export JEV_MODEL="jev-1.13.0"
export REPO="owner/repo"
export JEV_USAGE_LOG="$HOME/.local/share/jev-kit/jev-usage.jsonl"

# Run the full unit test suite (works offline, zero network calls)
python3 -m unittest discover -s tests -v
```

### Immediate Examples

```bash
# Cut a 2 MB failing CI log down to the 3 root-cause windows (<= 150 lines)
python3 src/jev_kit/jev_logcut.py build-fail.log --question "why did integration tests fail"

# Classify a GitHub Actions failed run into 1 line
python3 src/jev_kit/jev_ci_class.py 1234567890

# Check for duplicate open GitHub issues before filing a new one
python3 src/jev_kit/jev_dedup.py "TLS handshake panic on expired peer cert" body.md

# Route a PR to a review class (1/2/3) and coder tier with deterministic security path floors
python3 src/jev_kit/jev_route.py --files "src/auth/tls.rs,tests/tls_test.rs" --title "Tighten peer cert verification"

# Inspect empirical ROI, latency, confidence rates, and estimated token savings
python3 src/jev_kit/jev_usage.py --days 30 --format text
```

---

## The 11 High-ROI Engineering Helpers

All **11 high-ROI engineering helpers** live in `src/jev_kit/`, built on the shared core modules (`jev.py`, `toon.py`) and empirical ROI telemetry (`jev_mark.py`, `jev_usage.py`):

| # | Category | Helper (`src/jev_kit/`) | Problem Solved | Typical ROI / Output | Fail-Closed Invariant |
|---|----------|------------------------|----------------|----------------------|-----------------------|
| 1 | **CI & Build Velocity** | `jev_logcut.py` | Cuts multi-MB CI/build logs to top-k root-cause windows (`<= 150` lines) | **~40×** token ROI | Whole-tail PEM/secret redaction before windowing; deterministic error-regex + tail fallback if Jev is down |
| 2 | **CI & Build Velocity** | `jev_ci_class.py` | Classifies failed CI jobs into 1 line (`compile-error`, `test-red`, `gate-red`, `infra-flake`, `timeout`, `unknown`) | **~42×** token ROI | Pre-egress linear-time redactor; `unknown` on any error or non-finite confidence |
| 3 | **Knowledge & Hygiene** | `jev_dedup.py` | Checks open GitHub issues for duplicates before filing a new issue | **100%** follow rate | Deterministic lexical prefilter + advisory hint only (`unknown` on failure; never auto-closes) |
| 4 | **CI & Build Velocity** | `jev_route.py` | Routes PRs/diffs to review class (`1`–`3`) and coder tier | **100%** follow rate | Deterministic security-glob (`class >= 3`) and logic-home (`class >= 2`) floors; Jev can raise risk, never lower it |
| 5 | **Knowledge & Hygiene** | `jev_recall.py` | Pre-ranks and deduplicates wide `ai-memory` SQLite recall results | **`< 65%`** JSON bytes (TOON) | Read-only SQLite URI (`?mode=ro`); priority-10 directives passed verbatim, never dropped or summarized |
| 6 | **Security & Supply-Chain** | `jev_airlock.py` | Layer 1 untrusted-intake airlock: screens external issues, PR comments, and logs for prompt injection, role spoofing, exfil beacons, and obfuscated blobs | `airlock.v1` envelope + 96-bit nonce framing | Fail-closed `QUARANTINE` (`frame_nonce=null`, `framed_text=null`); sticky `tainted=true` & `authority_origin="external_untrusted"` even on `SAFE` |
| 7 | **Security & Supply-Chain** | `jev_cve_triage.py` | Triages Dependabot / `cargo-audit` / SBOM JSON advisories against repository usage | Compact TOON triage list | Deterministic CVSS v3.0/v3.1 parsing; high, critical, or unknown severities fail closed to escalate |
| 8 | **Reliability & Release** | `jev_soak_triage.py` | Scans GB-scale multi-node soak & fleet logs for anomalies and panics | GB-scale → compact TOON report | Bounded streaming tail/window scan; deterministic error/panic extraction fallback |
| 9 | **Knowledge & Hygiene** | `jev_doc_drift.py` | Screens Markdown/HTML docs against code/CLI surfaces for claim drift | Prioritized drift candidates | Deterministic claim extraction + confidence floor; advisory list verified against source of truth |
| 10 | **Reliability & Release** | `jev_bench_cluster.py` | Clusters benchmark & eval failure traces by shared root cause | Clustered failure groups | Bounded trace excerpts + deterministic unclustered fallback if Jev is unavailable |
| 11 | **Knowledge & Hygiene** | `jev_research_triage.py` | Ranks R&D / competitive discovery notes against current roadmap priorities | Ranked TOON shortlist | Deterministic frontmatter/section parsing + fail-closed `review-manually` fallback |

**Core Library & Telemetry (`src/jev_kit/`):**
- `jev.py` — Shared fail-closed batch client (`call_jev`, `call_with_backoff`, `scrub_state`, `noul_probability`, `answer_confidence`, `confidence`).
- `toon.py` — Stdlib-only lossless **TOON (Token-Oriented Object Notation)** encoder/decoder (`< 65%` of JSON bytes on uniform records; 30–65% typical savings).
- `jev_mark.py` — Records `followed` / `overrode` / `n/a` feedback marks against usage telemetry.
- `jev_usage.py` — Aggregates empirical ROI, latency (`p50`/`p95`), confidence floor rates, follow rates, and estimated token savings across local or remote (`--nodes <ssh-host>`) logs.

---

## Measured Local Performance

Verified stdlib-only local microbenchmarks (zero third-party runtime packages):

- **`import jev`:** **`3.9 ms`** (lazy stdlib imports keep heavy HTTP/TLS/argparse modules off the cold CLI path)
- **`redact(2 MiB)`:** **`38 ms`** (ASCII C-level literal pre-filtering + linear-time ReDoS-free regexes)
- **`jev_airlock.prescreen(32 KiB)`:** **`1.4 ms`** (zero-cost deterministic linear-time injection, role-spoof, Markdown exfil beacon, obfuscated hex/base64 blob, Unicode bidi/tag, and pipe-to-shell pre-screen before any network call)
- **`jev_soak_triage` 30k-line scan:** **`21.8 ms`** (single-pass whole-buffer redaction + literal pre-filter + hard-error/cluster pass)
- **Bounded 4-way concurrent multi-batching:** multi-batch helpers dispatch up to 4 concurrent calls (`ThreadPoolExecutor`) with deterministic output ordering and single-batch `saved_bytes` attribution
- **Compact wire transport:** `Accept-Encoding: gzip` response decompression + compact JSON requests (`separators=(",", ":")`)

---

## Empirical 30-Day Production Telemetry (And What We Cut)

We measure every helper in production with `jev_usage.py` and `jev_mark.py` and **retire anything that does not earn its keep**. Across a real 30-day multi-agent engineering window (**1,154 Jev calls**):

| Helper | Empirical Outcome | Estimated Frontier Tokens Saved | Status |
|--------|-------------------|--------------------------------:|--------|
| `jev_logcut.py` | **40×** token ROI (read ≤ 150 lines instead of multi-MB logs) | **~10.03M** combined with `ci-class` | **Keep & expand** |
| `jev_ci_class.py` | **42×** token ROI (1-line classification vs full log ingestion) | *(included above)* | **Keep & expand** |
| `jev_dedup.py` | **100%** operator/agent follow rate | Prevents duplicate issue & lane churn | **Keep** |
| `jev_route.py` | **100%** operator/agent follow rate (backed by path floors) | Right-sizes review & coder tier | **Keep** |
| `jev_recall.py` | TOON output **`< 65%`** of JSON bytes on uniform records (30–65% typical) | Cuts memory recall context overhead | **Keep** |
| *Retired:* PR review rubric gating | **87.8%** below confidence floor; **0** tokens saved | 0 | **Retired** (ritual theater) |
| *Retired:* Short A2A message triage | **100%** below confidence floor; **0** tokens saved | 0 | **Retired** (already short) |

### What NOT to put on System One (Anti-Patterns Cut)

- **PR review rubric gating (`87.8%` below-floor):** subjective open-ended rubric scoring fails the confidence floor and saves zero frontier tokens.
- **Short A2A message triage (`100%` below-floor):** short inter-agent messages are already shorter than the classification prompt and yield zero net savings.
- **Deep code, security, requirements, and performance audits:** must remain **100% on frontier reasoning models + deterministic tools** — System One helpers compress noise and apply code-floored classification, never replace deep adversarial review.

**Lesson learned:** System One helpers shine when compressing **large, noisy inputs** (logs, advisories, wide recall sets, soak traces, doc sets) or applying **bounded classification backed by deterministic code floors**. They fail when asked to score tiny messages or perform subjective open-ended rubric reviews — which belong to frontier adversarial reviewers instead.

---

## How It Plugs Into `ai-memory` + Frontier Coding Agents

`jev-engineering-kit` is intentionally **decoupled** from your core product repository. Any team running Claude, Gemini, Codex, or custom agent loops alongside [`ai-memory`](https://github.com/alphaonedev/ai-memory-mcp) can drop `src/jev_kit/` onto their PATH or engineering tooling repo:

```
Untrusted / Bulk Engineering Artifacts (CI logs, CVEs, GitHub issues, soak logs, wide recall)
        │
        ▼
┌───────────────────────────────────────────────────────────┐
│  1. Deterministic Pre-Filter & Pre-Egress Secret Redactor │  (Python stdlib, linear-time, O_NOFOLLOW|O_NONBLOCK)
└───────────────────────────────────────────────────────────┘
        │  scrub_state(state) AND scrub_state(questions)
        ▼
┌───────────────────────────────────────────────────────────┐
│  2. TypeSafe Jev System One Batch Call (~100 ms)          │  (HTTPS-only, no redirects, pinned JEV_MODEL)
└───────────────────────────────────────────────────────────┘
        │  structured Noul / Choice / Score probabilities
        ▼
┌───────────────────────────────────────────────────────────┐
│  3. Fail-Closed Confidence Gate (>= 0.80) & Code Floors   │  (NaN-safe, deterministic floors can only escalate)
└───────────────────────────────────────────────────────────┘
        │  compact TOON output (< 65% of JSON bytes on uniform rows)
        ▼
┌───────────────────────────────────────────────────────────┐
│  4. Frontier Coding Agent  +  ai-memory Endpoint Substrate│  (deep reasoning, code edits, attested memory)
└───────────────────────────────────────────────────────────┘
```

---

## Security Architecture

- **Belt-and-suspenders egress scrubbing:** `jev.call_jev()` scrubs **both** `state` and `questions` through `jev_ci_class.redact()` before serialization — PEM private keys (whole-text pass, including truncated blocks), AWS keys, GitHub PATs, JWTs, Slack tokens, Bearer headers, URL credentials, and key/secret/password assignments.
- **Redact-then-cut invariant:** Shortened strings always pass through `redact_then_cut()` so a credential straddling a slice boundary is dropped completely rather than partially exposed.
- **Transport safety:** Strict `https://` enforcement (plain `http://` only for loopback test endpoints `127.0.0.1`, `localhost`, `::1`), `_NoRedirect` handler blocking all `3xx` redirects so bearer keys never leak cross-host, and explicit model pinning (`JEV_MODEL`, refusing unpinned aliases like `jev-latest`).
- **Filesystem & numeric safety:** `O_NOFOLLOW | O_NONBLOCK` + `S_ISREG` regular-file verification, linear-time ReDoS-free regexes, `math.isfinite()` guards against `NaN`/`Inf` confidence injection, and zero third-party runtime dependencies.
- **4-Layer Defense-in-Depth Untrusted Intake Architecture:** No single classifier (including `jev_airlock.py` alone) is a 100% guarantee against prompt injection. Untrusted external text is isolated across four layers:
  1. **Layer 1 (`jev_airlock.py --structured-envelope`):** $0 linear-time pre-screen (role-spoof tokens, Markdown exfil image beacons, obfuscated hex/base64 blobs, Unicode smuggling) + fail-closed `QUARANTINE` + 96-bit per-run cryptographic nonce framing (`<UNTRUSTED_DATA_<nonce>>`) emitted **only** on `SAFE`.
  2. **Layer 2 (Zero-Capability Reader Sandbox):** zero write, zero shell, zero secrets, zero network when reading a `SAFE` envelope.
  3. **Layer 3 (Dual-LLM Data-vs-Control Separation):** reduce the `SAFE` nonce-framed envelope into a strict closed JSON summary (`{component, symptom, repro_steps}`) before a privileged agent sees it.
  4. **Layer 4 (Sticky Cryptographic Taint):** permanent `authority_origin: "external_untrusted"`, `tainted: true`, `max_privilege: "read_only_sandbox_only"`, `allow_direct_execution: false` metadata mapping 1-to-1 into `ai-memory v1.1.0` `AuthorityOrigin` so external text can never override signed `OperatorDirective` rules.

See [SECURITY.md](SECURITY.md) for full details and vulnerability reporting.

---

## License

Copyright 2026 AlphaOne LLC. Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
