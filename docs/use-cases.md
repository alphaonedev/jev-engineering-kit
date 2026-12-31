# Engineering Use-Case Playbook (11 High-ROI Helpers)

This playbook documents all **11 reusable software engineering use cases** in `jev-engineering-kit`, grouped by engineering workflow, plus continuous empirical ROI telemetry (`jev_usage.py` and `jev_mark.py`).

All helpers share the same fail-closed contract:
- Zero third-party Python dependencies (Python 3.11+ standard library only)
- Mandatory pre-egress redaction on both `state` and `questions`
- Explicit model pinning (`JEV_MODEL`, default `jev-1.13.0`)
- Deterministic code floors (`>= 0.80` confidence floor; Jev can escalate risk, never silently downgrade a safety boundary)
- Compact **TOON** output (`< 65%` of JSON bytes on uniform records; 30–65% typical savings) with `--format json` available for machine pipelines

---

## 1. CI & Build Velocity

### 1.1 CI Failure Log Cutter (`jev_logcut.py`)
- **Problem:** Frontier coding agents burn tens of thousands of tokens reading 1–4 MB build and integration-test logs just to locate the 30 lines that actually failed.
- **Typical ROI:** **~40×** token savings (output capped at `<= 150` lines).
- **Fail-Closed Invariant:** Whole-tail private-key and secret redaction runs before windowing; `redact_then_cut` drops any token straddling a line cut; if Jev is unavailable, deterministic error-regex + tail fallback still delivers bounded failing lines.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_logcut.py ci-failure.log --question "why did integration tests fail" --top 3 --context 20
  # Or directly from a GitHub Actions run ID:
  REPO=owner/repo python3 src/jev_kit/jev_logcut.py 1234567890 --question "compilation error"
  ```

### 1.2 CI Failure Root-Cause Classifier (`jev_ci_class.py`)
- **Problem:** Orchestrators and developers need to distinguish real code regressions (`compile-error`, `test-red`, `gate-red`) from transient CI flakes (`infra-flake`, `timeout`) without ingesting full logs into a reasoning model.
- **Typical ROI:** **~42×** token savings (1-line verdict replaces reading full log tail).
- **Fail-Closed Invariant:** Linear-time ReDoS-free secret scrubbing, `O_NOFOLLOW | O_NONBLOCK` regular-file opens, `math.isfinite()` probability check, and `CI-CLASS: unknown (...)` on any failure.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_ci_class.py ci-failure.log
  REPO=owner/repo python3 src/jev_kit/jev_ci_class.py 1234567890 --format json
  ```

### 1.3 Task Complexity & Tier Router (`jev_route.py`)
- **Problem:** Running the heaviest adversarial security review on a typo fix wastes time and compute, while under-reviewing a parser, auth, or crypto change creates production risk.
- **Typical ROI:** **100%** operator/agent follow rate in 30-day field telemetry.
- **Fail-Closed Invariant:** Deterministic `SECURITY_GLOBS` force `class >= 3` and non-prose paths force `class >= 2` regardless of model output; ambiguous or low-confidence (`< 0.80`) answers step up one class; capped (`>= 3000` files) or unreadable path lists fail closed.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_route.py --files "src/auth/tls.rs,tests/tls_test.rs" --title "Tighten peer certificate validation"
  REPO=owner/repo python3 src/jev_kit/jev_route.py --pr 42
  ```

---

## 2. Security & Supply-Chain Defense

### 2.1 Untrusted Input Prompt-Injection Airlock (`jev_airlock.py`)
- **Problem:** Public GitHub issues, external PR comments, webhook payloads, and third-party logs can carry prompt injections, LLM chat-template role-spoofing tokens, Markdown image exfiltration beacons, or obfuscated instruction blobs aimed at hijacking coding agents or exfiltrating credentials.
- **Typical ROI:** Runs a $0 linear-time (`O(N)`) local pre-screen (~1.4 ms per 32 KiB) and screens remaining untrusted text in ~100 ms before a downstream sandbox or agent touches it.
- **4-Layer Defense-in-Depth Architecture:** `jev_airlock.py` alone is never claimed as a 100% guarantee against prompt injection; it serves as **Layer 1** of four coordinated layers:
  1. **Layer 1 — `jev_airlock.py --structured-envelope`:** Fail-closed pre-screen (Unicode smuggling, HTML comments, role-spoof delimiters, Markdown query-string image beacons, obfuscated hex/base64 blobs) + Jev screening + 96-bit cryptographic per-run nonce framing (`<UNTRUSTED_DATA_<nonce>>`) emitted **only** on `SAFE`.
  2. **Layer 2 — Zero-Capability Reader Sandbox:** Zero write, zero shell, zero secret, zero network when reading a `SAFE` framed envelope.
  3. **Layer 3 — Dual-LLM Data-vs-Control Separation:** Reduce the `SAFE` nonce-framed envelope into strict closed JSON (`{component, symptom, repro_steps}`) before any privileged agent acts on it.
  4. **Layer 4 — Sticky Cryptographic Taint:** Every envelope permanently stamps `authority_origin: "external_untrusted"`, `tainted: true`, `max_privilege: "read_only_sandbox_only"`, and `allow_direct_execution: false` — mapping 1-to-1 into `ai-memory v1.1.0` `AuthorityOrigin` so external data can never override signed `OperatorDirective` rules.
- **Fail-Closed Invariant:** Defaults to `QUARANTINE` (`frame_nonce: null`, `framed_text: null`) on any pre-screen hit, truncation (`> 32 KiB` or line `> 4096` chars), confidence `< 0.80`, `SECURITY_ESCALATE`, unreadable input, or Jev outage — untrusted text never silently passes as `SAFE`.
- **CLI Example:**
  ```bash
  # Default 1-line TOON verdict (never echoes untrusted text)
  python3 src/jev_kit/jev_airlock.py untrusted-issue-comment.txt --source "issue#123" --format toon
  # Closed-schema airlock.v1 envelope with 96-bit nonce framing (SAFE only) + sticky taint metadata
  python3 src/jev_kit/jev_airlock.py --stdin --source "pr-comment" --structured-envelope --format json
  # Emit nonce-framed redacted text on SAFE (fail-closed null otherwise) or run offline self-test
  python3 src/jev_kit/jev_airlock.py untrusted-issue-comment.txt --emit-framed --format toon
  python3 src/jev_kit/jev_airlock.py --self-test
  ```

### 2.2 CVE / Supply-Chain Advisory Triage (`jev_cve_triage.py`)
- **Problem:** `cargo-audit`, Dependabot, and SBOM scanners emit verbose JSON advisories where many entries are unreachable dev-only dependencies, yet high/critical findings require immediate escalation.
- **Typical ROI:** Compresses verbose advisory JSON into a compact, actionable TOON triage table.
- **Fail-Closed Invariant:** Deterministic CVSS v3.0/v3.1 parsing in code; `HIGH`, `CRITICAL`, or `UNKNOWN` severities fail closed to escalate regardless of Jev classification.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_cve_triage.py audit-report.json --repo ai-memory-mcp --max-items 25 --format toon
  python3 src/jev_kit/jev_cve_triage.py --self-test
  ```

---

## 3. Reliability & Release Qualification

### 3.1 Multi-Node Soak & Fleet Log Anomaly Triage (`jev_soak_triage.py`)
- **Problem:** Multi-hour soak tests and distributed integration fleets produce gigabytes of logs across nodes; reading them directly overflows frontier context windows.
- **Typical ROI:** Reduces GB-scale multi-node logs into a compact TOON anomaly report.
- **Fail-Closed Invariant:** Bounded regular-file reads (`O_NOFOLLOW | O_NONBLOCK`), whole-window secret scrubbing, and deterministic panic/error/OOM extraction fallback when Jev is unreachable.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_soak_triage.py soak-logs/ --top 8 --max-clusters 20 --format toon
  python3 src/jev_kit/jev_soak_triage.py --self-test
  ```

### 3.2 Benchmark & Eval Failure Clusterer (`jev_bench_cluster.py`)
- **Problem:** When a regression breaks 40 benchmark or eval cases at once, inspecting every trace individually obscures the 2 or 3 underlying root causes.
- **Typical ROI:** Groups failing cases into root-cause clusters with representative traces in compact TOON output.
- **Fail-Closed Invariant:** Bounded trace excerpts scrubbed prior to egress; low-confidence items stay in an explicit unclustered bucket so no failing case is silently dropped.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_bench_cluster.py eval-failures.jsonl --max-cases 30 --exemplars 2 --format toon
  python3 src/jev_kit/jev_bench_cluster.py --self-test
  ```

---

## 4. Knowledge, Issues & Documentation Hygiene

### 4.1 GitHub Issue / PR Deduplication (`jev_dedup.py`)
- **Problem:** Multi-agent engineering swarms and CI bots frequently re-file duplicate issues for the same underlying defect.
- **Typical ROI:** **100%** follow rate in 30-day production telemetry; eliminates duplicate engineering lanes.
- **Fail-Closed Invariant:** Deterministic lexical overlap prefilter (top 12 open issues) + single Jev choice call; strictly advisory (`DEDUP: likely #N` tells the caller to verify before deciding; never auto-closes).
- **CLI Example:**
  ```bash
  REPO=owner/repo python3 src/jev_kit/jev_dedup.py "WAL checkpoint stalls under concurrent reads" finding.md
  ```

### 4.2 Compact Memory / Context Recall Pre-Ranker (`jev_recall.py`)
- **Problem:** Wide keyword recall from an agent memory store (`ai-memory`) returns 20–60 rows containing duplicates and superseded facts that bloat agent prompts.
- **Typical ROI:** **`< 65%`** of JSON byte size on uniform recall rows via TOON output, plus duplicate/superseded pruning.
- **Fail-Closed Invariant:** Opens the live SQLite database read-only (`?mode=ro`, `PRAGMA query_only = ON`, never `immutable=1`); priority-10 operator directives are always emitted verbatim and never dropped, filtered, or summarized; strict hard byte cap (`32 KiB`).
- **CLI Example:**
  ```bash
  AI_MEMORY_DB=~/.local/share/ai-memory/ai-memory.db \
    python3 src/jev_kit/jev_recall.py --query "TLS certificate pinning" --k 5 --wide 30 --measure
  ```

### 4.3 Engineering Documentation Drift Detector (`jev_doc_drift.py`)
- **Problem:** READMEs, CLI references, and HTML documentation silently drift from real code, route counts, and configuration knobs across rapid releases.
- **Typical ROI:** Screens Markdown and HTML docs into a concise TOON shortlist of concrete drift candidates.
- **Fail-Closed Invariant:** Deterministic surface extraction + confidence-gated drift flags; every flagged claim cites its source path and line for human or frontier-agent verification.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_doc_drift.py --facts SHIPPED-FACTS.md docs/ --min-score 0.8 --max-chunks 20 --format toon
  python3 src/jev_kit/jev_doc_drift.py --self-test
  ```

### 4.4 R&D / Competitive Intelligence Ledger Triage (`jev_research_triage.py`)
- **Problem:** Teams accumulate dozens of research notes, RFC digests, and competitive teardowns that must be prioritized against the active roadmap without burning frontier review cycles on every note.
- **Typical ROI:** Ranks Markdown discovery notes into a crisp TOON shortlist aligned to roadmap priorities.
- **Fail-Closed Invariant:** Deterministic Markdown parsing + fail-closed `review-manually` fallback on low confidence or API error so high-signal research is never silently discarded.
- **CLI Example:**
  ```bash
  python3 src/jev_kit/jev_research_triage.py research-ledger.md --min-score 0.8 --max-entries 25 --format toon
  python3 src/jev_kit/jev_research_triage.py --self-test
  ```

---

## 5. Continuous Empirical ROI Telemetry (`jev_mark.py` + `jev_usage.py`)

Measure whether each helper is actually saving frontier tokens and earning operator trust — and cut any helper that falls below the bar:

```bash
# Record whether you followed or overrode a helper hint
python3 src/jev_kit/jev_mark.py route followed --reason "security glob matched tls.rs"

# Generate a 30-day empirical ROI report (local + optional remote hosts over SSH)
python3 src/jev_kit/jev_usage.py --days 30 --format text
JEV_PEER_LOG_PATH="~/.local/share/jev-kit/jev-usage.jsonl" \
  python3 src/jev_kit/jev_usage.py --days 30 --nodes build-runner-1,build-runner-2 --by node,tag --format toon
```
