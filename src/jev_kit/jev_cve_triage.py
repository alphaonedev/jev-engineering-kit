#!/usr/bin/env python3
"""jev_cve_triage.py <advisories-file.json> [--repo ai-memory-mcp|ai-memory-cloud|sdks] [--max-items 25] [--format toon|json] [--self-test]

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Prioritize Dependabot / `cargo audit --json` / `npm audit --json` / generic advisory JSON lists across Rust,
Python/TS SDKs, Docker, and ai-memory-cloud Helm.

Hard security invariants:
  - Refuses symlink, FIFO, and non-regular input files (`lstat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat` dev/ino match).
  - Caps file read at 1 MiB (MAX_INPUT_BYTES).
  - Closed severity allowlist (`critical`, `high`, `medium`, `low`, `info`, `unknown`) + exact stdlib CVSS v3.0/v3.1
    base-score calculator; raw unrecognized severity strings NEVER reach state or stdout.
  - Sorts advisories by SEVERITY_RANK (`critical`, `high`, `unknown`, `medium`, `low`, `info`) BEFORE slicing
    `[:max_items]` and reports `total_found` and `dropped` counts.
  - Uses opaque sequential IDs (`c1..cN`) in BOTH `state` and `questions` keys/instructions (never interpolates
    untrusted advisory IDs into `questions`).
  - Redacts every advisory field via `jev_ci_class.redact_then_cut` and `jev.scrub_state` BEFORE sending or printing.
  - Validates finite `[0, 1]` confidence/probabilities (rejecting NaN/inf/out-of-range).
  - FAIL-CLOSED security rules:
      * ANY `critical`, `high`, or `unknown` severity advisory MUST NEVER be downgraded below `fix_now` when
        confidence < 0.80 or when Jev is unavailable/malformed — it fails closed to `fix_now`.
      * ANY `medium`, `low`, or `info` severity advisory proposed as `false_positive` when confidence < 0.80
        escalates to `batch_wave` (never silently dismissed as `false_positive` below the confidence floor).
      * ANY advisory with `reach_p >= 0.50` or `expl_p >= 0.50` is blocked from `false_positive` and escalated to
        `fix_now` (for critical/high/unknown or both >= 0.50) or `batch_wave`.
  - FAIL-SAFE operational CLI (always exits 0); `--self-test` exits non-zero (1) on assertion failure.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import pathlib
import stat
import sys

_HERE = pathlib.Path(__file__).resolve().parent
for _dir in (str(_HERE), str(_HERE.parent)):
    if _dir not in sys.path:
        sys.path.append(_dir)

import jev  # noqa: E402
import jev_ci_class  # noqa: E402
import toon  # noqa: E402

EXIT_OK = 0
EXIT_SELF_TEST_FAIL = 1
TAG = "cve-triage"
MAX_INPUT_BYTES = 1024 * 1024
DEFAULT_REPO_TARGET = "ai-memory-mcp"
DEFAULT_MAX_ITEMS = 25
MAX_ITEMS_CAP = 25
BATCH_SIZE = 8
MAX_BATCH_WORKERS = 4
CVE_TIMEOUT_SECS = 30.0
CONFIDENCE_FLOOR = jev.CONFIDENCE_FLOOR
FP_BLOCK_PROB_THRESHOLD = 0.50

TITLE_SEND_CHARS = 160
DESC_SEND_CHARS = 1000
TITLE_PRINT_CHARS = 100
EST_ROW_BYTES = 140

REPO_CONTEXTS = {
    "ai-memory-mcp": "Rust MCP/HTTP daemon with SQLite/PostgreSQL+AGE+pgvector, TLS/HMAC/Ed25519 signing, async tokio server",
    "ai-memory-cloud": "Cloud deployment repository: Helm charts, Kubernetes manifests, Docker images, ingress/service mesh",
    "sdks": "Python and TypeScript client SDK packages calling the ai-memory MCP/HTTP API",
}

ALLOWED_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info", "unknown"})
SEVERITY_ALIASES = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "unknown": "unknown",
}
FAIL_CLOSED_SEVERITIES = frozenset({"critical", "high", "unknown"})
SEVERITY_RANK = {"critical": 0, "high": 1, "unknown": 2, "medium": 3, "low": 4, "info": 5}
BUCKET_ORDER = {"fix_now": 0, "batch_wave": 1, "false_positive": 2}
VALID_BUCKETS = frozenset(BUCKET_ORDER)

BUCKET_CRITERIA = {
    "fix_now": "reachable and exploitable or urgent security risk that must be patched immediately",
    "batch_wave": "moderate/low risk or defense-in-depth upgrade suitable for the next batched dependency wave",
    "false_positive": "clearly unreachable, dev/test-only, or inapplicable to our enabled features and runtime context",
}

# FIRST.org CVSS v3.0 / v3.1 Base Metric weights
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}


class _SilentParser(argparse.ArgumentParser):
    """ArgumentParser that raises ArgumentError instead of printing duplicate usage to stderr."""

    def error(self, message):
        raise argparse.ArgumentError(None, message)


def _finite_unit_float(value):
    """Return finite float in [0.0, 1.0], else None (rejects bool, NaN, inf, out-of-range)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    if not math.isfinite(f) or f < 0.0 or f > 1.0:
        return None
    return f


def _safe_noul_prob(answer):
    if not isinstance(answer, dict):
        return None
    return _finite_unit_float(answer.get("noul"))


def _safe_answer_confidence(answer):
    """Extract validated finite confidence in [0.0, 1.0], rejecting NaN/inf/out-of-range."""
    if not isinstance(answer, dict):
        return None
    if "noul" in answer:
        p = _safe_noul_prob(answer)
        return max(p, 1.0 - p) if p is not None else None
    if "confidence" in answer and answer["confidence"] is not None:
        return _finite_unit_float(answer["confidence"])
    probs = answer.get("probabilities")
    if isinstance(probs, dict):
        if "choice" in answer:
            return _finite_unit_float(probs.get(answer["choice"]))
        vals = []
        for v in probs.values():
            fv = _finite_unit_float(v)
            if fv is None:
                return None
            vals.append(fv)
        if vals:
            return max(vals)
    return None


def _cvss_roundup(val):
    """FIRST.org CVSS v3.1 Roundup specification (integer scaled to avoid IEEE-754 drift)."""
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def compute_cvss_v3_base_score(vector):
    """Compute exact CVSS v3.0/v3.1 base score in [0.0, 10.0] from a vector string, or None if invalid."""
    if not isinstance(vector, str):
        return None
    vec = vector.strip()
    if len(vec) > 256 or not (vec.startswith("CVSS:3.0/") or vec.startswith("CVSS:3.1/")):
        return None
    metrics = {}
    for part in vec.split("/")[1:]:
        if ":" not in part:
            return None
        k, v = part.split(":", 1)
        if k in metrics:
            return None
        metrics[k] = v

    scope = metrics.get("S")
    if scope not in ("U", "C"):
        return None
    av = _CVSS_AV.get(metrics.get("AV"))
    ac = _CVSS_AC.get(metrics.get("AC"))
    pr = (_CVSS_PR_C if scope == "C" else _CVSS_PR_U).get(metrics.get("PR"))
    ui = _CVSS_UI.get(metrics.get("UI"))
    c = _CVSS_CIA.get(metrics.get("C"))
    i = _CVSS_CIA.get(metrics.get("I"))
    a = _CVSS_CIA.get(metrics.get("A"))
    if any(x is None for x in (av, ac, pr, ui, c, i, a)):
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0.0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        raw_score = min(impact + exploitability, 10.0)
    else:
        raw_score = min(1.08 * (impact + exploitability), 10.0)
    return _cvss_roundup(raw_score)


def parse_cvss_score(cvss):
    """Parse CVSS base score from float/int, numeric string, CVSS:3.x vector string, dict, or list."""
    if cvss is None or isinstance(cvss, bool):
        return None
    if isinstance(cvss, (int, float)):
        f = float(cvss)
        return round(f, 1) if math.isfinite(f) and 0.0 <= f <= 10.0 else None
    if isinstance(cvss, str):
        s = cvss.strip()
        if not s or len(s) > 256:
            return None
        if s.startswith("CVSS:3.0/") or s.startswith("CVSS:3.1/"):
            return compute_cvss_v3_base_score(s)
        try:
            f = float(s)
        except ValueError:
            return None
        return round(f, 1) if math.isfinite(f) and 0.0 <= f <= 10.0 else None
    if isinstance(cvss, dict):
        for key in ("score", "base_score", "baseScore"):
            if key in cvss:
                parsed = parse_cvss_score(cvss.get(key))
                if parsed is not None:
                    return parsed
        for key in ("vector", "vector_string", "vectorString"):
            if key in cvss:
                parsed = parse_cvss_score(cvss.get(key))
                if parsed is not None:
                    return parsed
        return None
    if isinstance(cvss, list):
        scores = [s for s in (parse_cvss_score(x) for x in cvss[:8]) if s is not None]
        return max(scores) if scores else None
    return None


def severity_from_cvss(score):
    """Map numeric CVSS score to closed severity allowlist."""
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _normalize_severity(raw_sev, cvss=None):
    """Strictly validate severity against closed allowlist; fall back to parsed CVSS score or 'unknown'."""
    if isinstance(raw_sev, str) and 0 < len(raw_sev) <= 32:
        cleaned = raw_sev.strip()
        if cleaned:
            mapped = SEVERITY_ALIASES.get(cleaned.lower())
            if mapped is not None and mapped != "unknown":
                return mapped
    score = parse_cvss_score(cvss)
    if score is not None:
        return severity_from_cvss(score)
    return "unknown"


def read_regular_file_capped(path_str):
    """Read at most MAX_INPUT_BYTES from a regular non-symlink, non-FIFO file without TOCTOU.

    Returns (text, raw_bytes, truncated, err).
    """
    path = pathlib.Path(path_str)
    try:
        lst = os.lstat(path)
    except OSError:
        return "", 0, False, "file_unreadable"
    if stat.S_ISLNK(lst.st_mode):
        return "", 0, False, "symlink_refused"
    if not stat.S_ISREG(lst.st_mode):
        return "", 0, False, "not_regular_file"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return "", 0, False, "open_refused"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return "", 0, False, "not_regular_file"
        if (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
            return "", 0, False, "file_changed"
        chunks = []
        remaining = MAX_INPUT_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        return "", 0, False, "read_error"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    raw = b"".join(chunks)
    truncated = len(raw) > MAX_INPUT_BYTES
    if truncated:
        raw = raw[:MAX_INPUT_BYTES]
    return raw.decode("utf-8", errors="replace"), len(raw), truncated, None


def _parse_cargo_audit(data):
    """Parse `cargo audit --json` format (`vulnerabilities.list`)."""
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, dict) or not isinstance(vulns.get("list"), list):
        return None
    items = []
    for idx, entry in enumerate(vulns["list"], 1):
        if not isinstance(entry, dict):
            continue
        adv = entry.get("advisory") if isinstance(entry.get("advisory"), dict) else entry
        versions = entry.get("versions") if isinstance(entry.get("versions"), dict) else {}
        pkg_info = entry.get("package") if isinstance(entry.get("package"), dict) else {}
        aid = str(adv.get("id") or ("RUSTSEC-%d" % idx))
        pkg = str(adv.get("package") or pkg_info.get("name") or "unknown")
        raw_cvss = adv.get("cvss_score") if adv.get("cvss_score") is not None else adv.get("cvss")
        if raw_cvss is None:
            raw_cvss = entry.get("cvss")
        cvss_score = parse_cvss_score(raw_cvss)
        sev = _normalize_severity(adv.get("severity") or entry.get("severity"), raw_cvss)
        title = str(adv.get("title") or aid)
        desc_parts = [str(adv.get("description") or "")]
        if versions.get("patched"):
            desc_parts.append("patched=" + ",".join(str(v) for v in versions["patched"][:4]))
        if cvss_score is not None:
            desc_parts.append("cvss_score=%.1f" % cvss_score)
        if adv.get("cvss"):
            desc_parts.append("cvss=" + str(adv["cvss"]))
        items.append({
            "id": aid,
            "package": pkg,
            "severity": sev,
            "cvss_score": cvss_score,
            "title": title,
            "description": " | ".join(p for p in desc_parts if p),
        })
    return items


def _parse_npm_audit(data):
    """Parse `npm audit --json` v7+ (`vulnerabilities` dict) or v6 (`advisories` dict)."""
    vulns = data.get("vulnerabilities")
    if isinstance(vulns, dict) and "list" not in vulns:
        items = []
        for pkg_name, entry in vulns.items():
            if not isinstance(entry, dict):
                continue
            via = entry.get("via") if isinstance(entry.get("via"), list) else []
            via_dicts = [v for v in via if isinstance(v, dict)]
            via_strs = [str(v) for v in via if isinstance(v, str)]
            primary = via_dicts[0] if via_dicts else {}
            aid = str(primary.get("source") or primary.get("url") or ("npm-" + str(pkg_name)))
            if aid.startswith("http"):
                aid = aid.rstrip("/").rsplit("/", 1)[-1]
            pkg = str(entry.get("name") or pkg_name)
            raw_cvss = primary.get("cvss") or entry.get("cvss")
            cvss_score = parse_cvss_score(raw_cvss)
            sev = _normalize_severity(entry.get("severity") or primary.get("severity"), raw_cvss)
            title = str(primary.get("title") or ("Vulnerability in " + pkg))
            desc_parts = []
            for vd in via_dicts[:3]:
                if vd.get("title"):
                    desc_parts.append(str(vd["title"]))
                if vd.get("range"):
                    desc_parts.append("range=" + str(vd["range"]))
            if via_strs:
                desc_parts.append("via=" + ",".join(via_strs[:4]))
            fix = entry.get("fixAvailable")
            if isinstance(fix, dict) and fix.get("isSemVerMajor"):
                desc_parts.append("fix_requires_semver_major=true")
            elif isinstance(fix, bool):
                desc_parts.append("fixAvailable=%s" % fix)
            items.append({
                "id": aid,
                "package": pkg,
                "severity": sev,
                "cvss_score": cvss_score,
                "title": title,
                "description": " | ".join(desc_parts) or title,
            })
        return items

    advisories = data.get("advisories")
    if isinstance(advisories, dict):
        items = []
        for key, adv in advisories.items():
            if not isinstance(adv, dict):
                continue
            raw_cvss = adv.get("cvss")
            items.append({
                "id": str(adv.get("github_advisory_id") or adv.get("id") or key),
                "package": str(adv.get("module_name") or "unknown"),
                "severity": _normalize_severity(adv.get("severity"), raw_cvss),
                "cvss_score": parse_cvss_score(raw_cvss),
                "title": str(adv.get("title") or key),
                "description": str(adv.get("overview") or adv.get("recommendation") or ""),
            })
        return items
    return None


def _parse_generic_list(data):
    """Parse generic JSON list or Dependabot alerts JSON list."""
    if not isinstance(data, list):
        return None
    items = []
    for idx, entry in enumerate(data, 1):
        if not isinstance(entry, dict):
            continue
        sec_adv = entry.get("security_advisory") if isinstance(entry.get("security_advisory"), dict) else {}
        dep = entry.get("dependency") if isinstance(entry.get("dependency"), dict) else {}
        dep_pkg = dep.get("package") if isinstance(dep.get("package"), dict) else {}

        aid = str(
            entry.get("id")
            or sec_adv.get("ghsa_id")
            or sec_adv.get("cve_id")
            or entry.get("ghsa_id")
            or entry.get("cve_id")
            or ("ADV-%d" % idx)
        )
        pkg = str(entry.get("package") or dep_pkg.get("name") or entry.get("crate") or "unknown")
        raw_cvss = entry.get("cvss") if entry.get("cvss") is not None else sec_adv.get("cvss")
        cvss_score = parse_cvss_score(raw_cvss)
        sev = _normalize_severity(entry.get("severity") or sec_adv.get("severity"), raw_cvss)
        title = str(entry.get("title") or sec_adv.get("summary") or aid)
        desc = str(entry.get("description") or sec_adv.get("description") or "")
        items.append({
            "id": aid,
            "package": pkg,
            "severity": sev,
            "cvss_score": cvss_score,
            "title": title,
            "description": desc,
        })
    return items


def parse_advisories_with_counts(text, max_items):
    """Parse advisories, sort by SEVERITY_RANK before slicing [:max_items], assign opaque qids c1..cN.

    Returns (items, total_found, dropped, error_reason).
    """
    try:
        data = json.loads(text)
    except ValueError:
        return [], 0, 0, "parse_error"

    parsed = None
    if isinstance(data, dict):
        parsed = _parse_cargo_audit(data)
        if parsed is None:
            parsed = _parse_npm_audit(data)
        if parsed is None and isinstance(data.get("advisories"), list):
            parsed = _parse_generic_list(data["advisories"])
        if parsed is None and isinstance(data.get("items"), list):
            parsed = _parse_generic_list(data["items"])
    elif isinstance(data, list):
        parsed = _parse_generic_list(data)

    if parsed is None:
        return [], 0, 0, "unsupported_schema"

    total_found = len(parsed)
    # M2-L2: Sort by SEVERITY_RANK (critical, high, unknown, medium, low, info) BEFORE slicing [:max_items].
    parsed.sort(key=lambda it: SEVERITY_RANK.get(it["severity"], SEVERITY_RANK["unknown"]))
    bounded = parsed[:max_items]
    dropped = max(0, total_found - len(bounded))

    # C2: Always use opaque sequential IDs c1..cN (never untrusted advisory IDs in questions).
    for idx, item in enumerate(bounded, 1):
        item["qid"] = "c%d" % idx
    return bounded, total_found, dropped, None


def parse_advisories(text, max_items):
    """Backward-compatible wrapper returning (items, error_reason)."""
    items, _, _, err = parse_advisories_with_counts(text, max_items)
    return items, err


def build_batch_payload(batch, repo):
    """Build redacted state and 4 typed questions using opaque c1..cN IDs (max 8 per batch)."""
    adv_state = {}
    questions = {}
    batch_bytes = 0
    for item in batch:
        qid = item["qid"]
        sev = item["severity"] if item["severity"] in ALLOWED_SEVERITIES else "unknown"
        batch_bytes += len(
            (item["id"] + item["package"] + sev + item["title"] + item["description"]).encode("utf-8", errors="replace")
        )
        adv_state[qid] = {
            "id": qid,
            "advisory_id": jev_ci_class.redact_then_cut(item["id"], 64),
            "package": jev_ci_class.redact_then_cut(item["package"], 64),
            "severity": sev,
            "title": jev_ci_class.redact_then_cut(item["title"], TITLE_SEND_CHARS),
            "description": jev_ci_class.redact_then_cut(item["description"], DESC_SEND_CHARS),
        }
        questions["reach_" + qid] = {
            "type": "noul",
            "instructions": (
                "Is advisory `advisories.%s` likely reachable in our enabled features and runtime code paths for `repo`?"
                % qid
            ),
        }
        questions["expl_" + qid] = {
            "type": "noul",
            "instructions": (
                "Is advisory `advisories.%s` exploitable in a daemon, server, or SDK runtime context for `repo`?"
                % qid
            ),
        }
        questions["brk_" + qid] = {
            "type": "noul",
            "instructions": (
                "Does fixing advisory `advisories.%s` likely require a breaking major version upgrade?" % qid
            ),
        }
        questions["bkt_" + qid] = {
            "type": "choice",
            "instructions": "Triage advisory `advisories.%s` into the appropriate action bucket for `repo`." % qid,
            "criteria": dict(BUCKET_CRITERIA),
        }
    state = {
        "repo": repo,
        "repo_context": REPO_CONTEXTS.get(repo, repo),
        "advisories": adv_state,
    }
    return state, questions, batch_bytes


def _fail_closed_row(item, reason):
    """Build fail-closed row when Jev is unavailable or an answer is malformed."""
    sev = item["severity"] if item["severity"] in ALLOWED_SEVERITIES else "unknown"
    is_fail_closed_sev = sev in FAIL_CLOSED_SEVERITIES
    bucket = "fix_now" if is_fail_closed_sev else "batch_wave"
    return {
        "id": jev_ci_class.redact_then_cut(item["id"], 48).replace("\n", " "),
        "package": jev_ci_class.redact_then_cut(item["package"], 48).replace("\n", " "),
        "severity": sev,
        "bucket": bucket,
        "reach_p": 1.0 if is_fail_closed_sev else 0.5,
        "expl_p": 1.0 if is_fail_closed_sev else 0.5,
        "brk_p": 0.0,
        "conf": 0.0,
        "fail_closed": True,
        "reason": reason,
        "title": jev_ci_class.redact_then_cut(item["title"], TITLE_PRINT_CHARS).replace("\n", " "),
    }


def decide_item(item, answers):
    """Apply fail-closed security triage rules to one advisory's Jev answers."""
    qid = item["qid"]
    sev = item["severity"] if item["severity"] in ALLOWED_SEVERITIES else "unknown"
    reach_ans = answers.get("reach_" + qid)
    expl_ans = answers.get("expl_" + qid)
    brk_ans = answers.get("brk_" + qid)
    bkt_ans = answers.get("bkt_" + qid)

    reach_p = _safe_noul_prob(reach_ans)
    expl_p = _safe_noul_prob(expl_ans)
    brk_p = _safe_noul_prob(brk_ans)
    reach_c = _safe_answer_confidence(reach_ans)
    expl_c = _safe_answer_confidence(expl_ans)
    brk_c = _safe_answer_confidence(brk_ans)
    bkt_choice = bkt_ans.get("choice") if isinstance(bkt_ans, dict) else None
    bkt_c = _safe_answer_confidence(bkt_ans)

    if any(x is None for x in (reach_p, expl_p, brk_p, reach_c, expl_c, brk_c, bkt_c)) or bkt_choice not in VALID_BUCKETS:
        return _fail_closed_row(item, "malformed_fail_closed")

    min_conf = min(reach_c, expl_c, brk_c, bkt_c)
    is_fail_closed_sev = sev in FAIL_CLOSED_SEVERITIES
    fail_closed = False
    reason = "jev"
    final_bucket = bkt_choice

    # FAIL-CLOSED security invariant (H4/HIGH-1): critical, high, and unknown MUST NEVER be downgraded
    # below fix_now when confidence < 0.80.
    if is_fail_closed_sev and final_bucket != "fix_now" and min_conf < CONFIDENCE_FLOOR:
        final_bucket = "fix_now"
        fail_closed = True
        reason = "low_conf_fail_closed"

    # M1-L2: Block false_positive when reach_p >= 0.50 or expl_p >= 0.50 (escalate to fix_now or batch_wave).
    if final_bucket == "false_positive" and (reach_p >= FP_BLOCK_PROB_THRESHOLD or expl_p >= FP_BLOCK_PROB_THRESHOLD):
        if is_fail_closed_sev or (reach_p >= FP_BLOCK_PROB_THRESHOLD and expl_p >= FP_BLOCK_PROB_THRESHOLD):
            final_bucket = "fix_now"
        else:
            final_bucket = "batch_wave"
        fail_closed = True
        reason = "reach_or_expl_fail_closed"

    # Lens 3 A2: NEVER silently dismiss ANY severity (including medium/low/info) as false_positive
    # when confidence < CONFIDENCE_FLOOR (0.80) — escalate to batch_wave.
    if final_bucket == "false_positive" and min_conf < CONFIDENCE_FLOOR:
        final_bucket = "batch_wave"
        fail_closed = True
        reason = "low_conf_fail_closed"

    return {
        "id": jev_ci_class.redact_then_cut(item["id"], 48).replace("\n", " "),
        "package": jev_ci_class.redact_then_cut(item["package"], 48).replace("\n", " "),
        "severity": sev,
        "bucket": final_bucket,
        "reach_p": round(reach_p, 2),
        "expl_p": round(expl_p, 2),
        "brk_p": round(brk_p, 2),
        "conf": round(min_conf, 2),
        "fail_closed": fail_closed,
        "reason": reason,
        "title": jev_ci_class.redact_then_cut(item["title"], TITLE_PRINT_CHARS).replace("\n", " "),
    }


def _format_triage_header(scanned, total_found, dropped, counts, saved_bytes):
    return (
        "CVE-TRIAGE: scanned=%d total_found=%d dropped=%d fix_now=%d batch_wave=%d false_positive=%d saved_bytes=%d"
        % (scanned, total_found, dropped, counts["fix_now"], counts["batch_wave"], counts["false_positive"], saved_bytes)
    )


def triage_advisories(items, repo, raw_input_bytes, total_found=None, dropped=0):
    """Batch advisories (max 8/call), apply fail-closed rules, prioritize, and summarize."""
    scanned = len(items)
    if total_found is None:
        total_found = scanned
    dropped = max(0, int(dropped))
    if scanned == 0:
        zero_counts = {"fix_now": 0, "batch_wave": 0, "false_positive": 0}
        est_hdr = len(_format_triage_header(0, total_found, dropped, zero_counts, 0).encode("utf-8"))
        saved_bytes = max(0, raw_input_bytes - est_hdr)
        exact_hdr = len(_format_triage_header(0, total_found, dropped, zero_counts, saved_bytes).encode("utf-8"))
        saved_bytes = max(0, raw_input_bytes - exact_hdr)
        header = _format_triage_header(0, total_found, dropped, zero_counts, saved_bytes)
        return {
            "status": "ok",
            "repo": repo,
            "header": header,
            "scanned": 0,
            "total_found": total_found,
            "dropped": dropped,
            "fix_now": 0,
            "batch_wave": 0,
            "false_positive": 0,
            "saved_bytes": saved_bytes,
            "items": [],
        }

    batches = [
        (batch_idx, items[start:start + BATCH_SIZE])
        for batch_idx, start in enumerate(range(0, scanned, BATCH_SIZE))
    ]
    total_est_saved = max(0, raw_input_bytes - min(raw_input_bytes, scanned * EST_ROW_BYTES))

    def _eval_batch(batch_idx, batch):
        state, questions, _ = build_batch_payload(batch, repo)
        batch_saved = total_est_saved if (batch_idx == 0 and total_est_saved > 0) else None
        try:
            answers = jev.call_with_backoff(
                state,
                questions,
                timeout=CVE_TIMEOUT_SECS,
                tag=TAG,
                saved_bytes=batch_saved,
            )
        except jev.JevError:
            return True, [_fail_closed_row(it, "jev_unavailable_fail_closed") for it in batch]

        if not isinstance(answers, dict):
            return True, [_fail_closed_row(it, "malformed_fail_closed") for it in batch]

        return False, [decide_item(it, answers) for it in batch]

    if len(batches) == 1:
        batch_results = [_eval_batch(*batches[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(len(batches), MAX_BATCH_WORKERS)) as pool:
            futures = [pool.submit(_eval_batch, b_idx, batch) for b_idx, batch in batches]
            batch_results = [fut.result() for fut in futures]

    rows = []
    any_unavailable = False
    for batch_unavail, batch_rows in batch_results:
        if batch_unavail:
            any_unavailable = True
        rows.extend(batch_rows)

    rows.sort(
        key=lambda r: (
            BUCKET_ORDER.get(r["bucket"], 9),
            SEVERITY_RANK.get(r["severity"], SEVERITY_RANK["unknown"]),
            -r["expl_p"],
            -r["reach_p"],
            r["id"],
        )
    )

    counts = {"fix_now": 0, "batch_wave": 0, "false_positive": 0}
    for r in rows:
        counts[r["bucket"]] += 1

    rows_text = toon.render({"items": rows}, toon.DEFAULT_FORMAT) if rows else ""
    rows_bytes = (len(rows_text.encode("utf-8")) + 1) if rows_text else 0
    if any_unavailable:
        saved_bytes = 0
    else:
        est_hdr = len(_format_triage_header(scanned, total_found, dropped, counts, 0).encode("utf-8"))
        saved_bytes = max(0, raw_input_bytes - (est_hdr + rows_bytes))
        exact_hdr = len(_format_triage_header(scanned, total_found, dropped, counts, saved_bytes).encode("utf-8"))
        saved_bytes = max(0, raw_input_bytes - (exact_hdr + rows_bytes))
    header = _format_triage_header(scanned, total_found, dropped, counts, saved_bytes)
    return {
        "status": "degraded_fail_closed" if any_unavailable else "ok",
        "repo": repo,
        "header": header,
        "scanned": scanned,
        "total_found": total_found,
        "dropped": dropped,
        "fix_now": counts["fix_now"],
        "batch_wave": counts["batch_wave"],
        "false_positive": counts["false_positive"],
        "saved_bytes": saved_bytes,
        "items": rows,
    }


def render_output(result, fmt):
    if fmt == toon.FORMAT_JSON:
        return toon.render(result, fmt)
    if result.get("status") == "unavailable" or not result["items"]:
        return result["header"]
    return result["header"] + "\n" + toon.render({"items": result["items"]}, toon.DEFAULT_FORMAT)


def self_test():
    """Offline deterministic self-test verifying CVSS v3.1, allowlist, opaque qids, fail-closed rules, and redaction."""
    assertions = 0
    # H4/HIGH-1: Exact FIRST.org CVSS v3.1 base-score calculator
    assert compute_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assertions += 1
    assert compute_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N") == 6.4
    assertions += 1

    cargo_sample = json.dumps({
        "vulnerabilities": {
            "list": [{
                "advisory": {
                    "id": "RUSTSEC-2026-0001",
                    "package": "foo",
                    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "title": "RCE in foo",
                    "description": "Remote code exec",
                },
                "versions": {"patched": [">=2.0.0"]},
            }]
        }
    })
    c_items, total_found, dropped, err = parse_advisories_with_counts(cargo_sample, 25)
    assert err is None and len(c_items) == 1 and c_items[0]["severity"] == "critical" and c_items[0]["qid"] == "c1"
    assertions += 1
    assert total_found == 1 and dropped == 0
    assertions += 1

    # C3: Strict closed severity allowlist rejects bogus/secret severity
    assert _normalize_severity("CRITICAL_SECRET_github_pat_1234567890") == "unknown"
    assertions += 1

    npm_sample = json.dumps({
        "vulnerabilities": {
            "lodash": {
                "name": "lodash",
                "severity": "high",
                "via": [{"source": 1234, "title": "Prototype Pollution", "range": "<4.17.21"}],
                "fixAvailable": {"isSemVerMajor": True},
            }
        }
    })
    n_items, err = parse_advisories(npm_sample, 25)
    assert err is None and len(n_items) == 1 and n_items[0]["severity"] == "high"
    assertions += 1

    # High/critical/unknown with low confidence attempting false_positive MUST fail closed to fix_now
    fc = decide_item(c_items[0], {
        "reach_c1": {"noul": 0.1},
        "expl_c1": {"noul": 0.1},
        "brk_c1": {"noul": 0.2},
        "bkt_c1": {"choice": "false_positive", "confidence": 0.65},
    })
    assert fc["bucket"] == "fix_now" and fc["fail_closed"] is True
    assertions += 1

    # Unknown severity fails closed on outage and low confidence
    unk_item = {"id": "CVE-UNK-1", "qid": "c1", "package": "bar", "severity": "unknown", "title": "Unknown", "description": ""}
    assert _fail_closed_row(unk_item, "jev_unavailable")["bucket"] == "fix_now"
    assertions += 1

    # M1-L2: reach_p >= 0.50 blocks false_positive even with high confidence
    blocked_fp = decide_item(c_items[0], {
        "reach_c1": {"noul": 0.85},
        "expl_c1": {"noul": 0.10},
        "brk_c1": {"noul": 0.10},
        "bkt_c1": {"choice": "false_positive", "confidence": 0.95},
    })
    assert blocked_fp["bucket"] == "fix_now" and blocked_fp["fail_closed"] is True
    assertions += 1

    # Lens 3 A2: medium/low/info proposed as false_positive with conf < 0.80 MUST escalate to batch_wave
    med_item = {"id": "CVE-MED-1", "qid": "c1", "package": "baz", "severity": "medium", "title": "Medium bug", "description": ""}
    med_fc = decide_item(med_item, {
        "reach_c1": {"noul": 0.10},
        "expl_c1": {"noul": 0.10},
        "brk_c1": {"noul": 0.10},
        "bkt_c1": {"choice": "false_positive", "confidence": 0.55},
    })
    assert med_fc["bucket"] == "batch_wave" and med_fc["fail_closed"] is True and med_fc["reason"] == "low_conf_fail_closed"
    assertions += 1

    # High severity with high confidence (>=0.80) and low reach/expl CAN be marked false_positive
    fp = decide_item(c_items[0], {
        "reach_c1": {"noul": 0.05},
        "expl_c1": {"noul": 0.05},
        "brk_c1": {"noul": 0.10},
        "bkt_c1": {"choice": "false_positive", "confidence": 0.92},
    })
    assert fp["bucket"] == "false_positive" and fp["fail_closed"] is False
    assertions += 1

    # H5: NaN confidence fails closed
    nan_fc = decide_item(c_items[0], {
        "reach_c1": {"noul": 0.05},
        "expl_c1": {"noul": 0.05},
        "brk_c1": {"noul": 0.10},
        "bkt_c1": {"choice": "false_positive", "confidence": float("nan")},
    })
    assert nan_fc["bucket"] == "fix_now" and nan_fc["fail_closed"] is True
    assertions += 1

    red = jev_ci_class.redact_then_cut("key sk-proj-abcdefghijklmnopqrstuvwxyz1234", DESC_SEND_CHARS)
    assert "abcdefghijklmnopqrstuvwxyz1234" not in red
    assertions += 1

    return {
        "status": "ok",
        "assertions": assertions,
        "checks": assertions,
        "line": "SELF-TEST: PASS (%d assertions)" % assertions,
        "header": "SELF-TEST: PASS (%d assertions)" % assertions,
    }


def _unavailable_result(reason, header):
    return {
        "status": "unavailable",
        "reason": reason,
        "header": header,
        "scanned": 0,
        "total_found": 0,
        "dropped": 0,
        "fix_now": 0,
        "batch_wave": 0,
        "false_positive": 0,
        "saved_bytes": 0,
        "items": [],
    }


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        fmt, args = toon.pop_format_flag(raw)
    except toon.ToonError:
        print("CVE-TRIAGE: unavailable (bad --format)")
        return EXIT_OK

    parser = _SilentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file", nargs="?", help="Input advisories JSON file (symlinks/FIFOs refused)")
    parser.add_argument("--repo", choices=tuple(REPO_CONTEXTS), default=DEFAULT_REPO_TARGET, help="Target repository context")
    parser.add_argument("--max-items", type=int, default=DEFAULT_MAX_ITEMS, help="Maximum advisories to scan (<=25)")
    parser.add_argument("--self-test", action="store_true", help="Run offline deterministic self-tests")

    usage_res = _unavailable_result("usage", "CVE-TRIAGE: unavailable (usage: jev_cve_triage.py <advisories-file.json>)")

    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        if exc.code in (0, None):
            return EXIT_OK
        print(render_output(usage_res, fmt))
        return EXIT_OK
    except argparse.ArgumentError:
        print(render_output(usage_res, fmt))
        return EXIT_OK

    # HIGH-4: Dispatch --self-test OUTSIDE the operational fail-safe wrapper so failures exit non-zero (1).
    if opts.self_test:
        try:
            res = self_test()
        except Exception as exc:
            sys.stderr.write("SELF-TEST: FAIL (%s: %s)\n" % (type(exc).__name__, exc))
            return EXIT_SELF_TEST_FAIL
        print(res["line"] if fmt == toon.DEFAULT_FORMAT else toon.render(res, fmt))
        return EXIT_OK

    try:
        if not opts.file:
            print(render_output(usage_res, fmt))
            return EXIT_OK

        max_items = min(max(int(opts.max_items), 1), MAX_ITEMS_CAP)
        text, raw_bytes, truncated, err = read_regular_file_capped(opts.file)
        if err:
            print(render_output(_unavailable_result(err, "CVE-TRIAGE: unavailable (%s)" % err), fmt))
            return EXIT_OK
        if truncated:
            print(render_output(_unavailable_result("input_too_large", "CVE-TRIAGE: unavailable (input_too_large)"), fmt))
            return EXIT_OK

        items, total_found, dropped, parse_err = parse_advisories_with_counts(text, max_items)
        if parse_err:
            print(render_output(_unavailable_result(parse_err, "CVE-TRIAGE: unavailable (%s)" % parse_err), fmt))
            return EXIT_OK

        res = triage_advisories(items, opts.repo, raw_bytes, total_found=total_found, dropped=dropped)
        print(render_output(res, fmt))
    except Exception:
        print(render_output(_unavailable_result("error", "CVE-TRIAGE: unavailable (error)"), fmt))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
