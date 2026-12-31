#!/usr/bin/env python3
"""jev_research_triage.py <entries-file.md|json> [--min-score 0.8] [--max-entries 25] [--format toon|json] [--self-test]

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Pre-filter accumulated R&D / discovery Markdown or JSON ledger entries so frontier coding agents only deep-dive
high-value (>=0.8) items aligned with target architecture priorities (signed memory, multi-agent coordination,
PQC, continuity, graph/temporal memory, Rust/PG).

Safety & conventions:
  - Refuses symlink, FIFO, and non-regular input files (`lstat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat` dev/ino match).
  - Caps file read at 512 KiB (MAX_INPUT_BYTES), redacting bounded Markdown via `jev_ci_class.redact_then_cut` with
    `cut_at_end=truncated` BEFORE parsing so straddling secrets at truncation boundaries are never leaked.
  - Linear O(n) Markdown parser (zero ReDoS) supporting structured R&D ledger format (`## ` section containers dropped
    before `### ` sub-entries, metadata bullets kept attached to active headings) and JSON entry arrays.
  - Uses opaque sequential IDs (`e1..eN`) in BOTH `state` and `questions` keys/instructions (never interpolates
    untrusted entry IDs/titles into `questions`).
  - Redacts every entry via `jev_ci_class.redact_then_cut` and `jev.scrub_state` BEFORE sending or printing.
  - Validates finite `[0, 1]` confidence/probabilities (rejecting NaN/inf/out-of-range), enforces `CONFIDENCE_FLOOR`
    (0.80) and surfaces low-confidence or partial-malformed entries explicitly in `uncertain` (`reason=low_confidence`
    or `reason=malformed`), and fails with `unavailable (parse)` if zero entries yield valid answers.
  - Batches up to 8 entries per Jev call (`tag="research-triage"`, accurate `saved_bytes`).
  - FAIL-SAFE operational CLI (always exits 0); `--self-test` exits non-zero (1) on assertion failure.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import pathlib
import re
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
TAG = "research-triage"
MAX_INPUT_BYTES = 512 * 1024
DEFAULT_MIN_SCORE = 0.8
DEFAULT_MAX_ENTRIES = 25
MAX_ENTRIES_CAP = 25
BATCH_SIZE = 8
MAX_BATCH_WORKERS = 4
RESEARCH_TRIAGE_TIMEOUT_SECS = 30.0
SCORE_MAX = 4.0
CONFIDENCE_FLOOR = jev.CONFIDENCE_FLOOR

TITLE_SEND_CHARS = 160
TEXT_SEND_CHARS = 1200
URL_SEND_CHARS = 240
TITLE_PRINT_CHARS = 120
URL_PRINT_CHARS = 200
EST_KEPT_ROW_BYTES = 140

VALID_BUCKETS = frozenset({"v1.2", "v1.4", "skip"})
SCORE_CRITERIA = [
    "0: unrelated to ai-memory or generic hype with no transferable architecture",
    "1: tangential mention of AI agents or storage with minimal relevance",
    "2: moderately related concept but weak fit for signed Rust/PG memory or multi-agent continuity",
    "3: strong alignment with one core ai-memory pillar (signed memory, multi-agent coord, PQC, continuity, graph/temporal, Rust/PG)",
    "4: high-value moonshot directly advancing multiple ai-memory pillars with concrete design or empirical payoff",
]
BUCKET_CRITERIA = {
    "v1.2": "near-term high-leverage fit for v1.2 (practical Rust/PG, continuity, multi-agent, or signing improvement)",
    "v1.4": "ambitious moonshot or deeper research bet suited for v1.4 (PQC, advanced graph/temporal, novel coordination)",
    "skip": "low value, off-mission, redundant, or unusable license — skip deep-dive",
}

METADATA_KEYS = frozenset({
    "source",
    "summary",
    "relevance",
    "prior art",
    "related",
    "recommendation",
    "verified",
    "fit",
    "next",
    "caveat",
    "growth",
    "verdict",
    "claims",
})

URL_RE = re.compile(r"https?://[^\s)\]>\"']+")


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
            chunk = os.read(fd, min(remaining, 32768))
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


def _first_url(text):
    m = URL_RE.search(text or "")
    return m.group(0).rstrip(".,;:") if m else ""


def _match_heading(line):
    """Linear O(n) Markdown heading parser for `## ` and `### ` (zero regex backtracking)."""
    if line.startswith("###") and len(line) > 3 and line[3] in (" ", "\t"):
        level, rest = 3, line[4:]
    elif line.startswith("##") and len(line) > 2 and line[2] in (" ", "\t"):
        level, rest = 2, line[3:]
    else:
        return None
    title = rest.strip(" \t").rstrip("#").rstrip(" \t")
    return (level, title) if title else None


def _match_bullet_bold(line):
    """Linear O(n) parser for `- **Title** ...` or `* **Title** ...` (zero regex backtracking)."""
    stripped = line.lstrip(" \t")
    if len(stripped) < 6 or stripped[0] not in ("-", "*") or stripped[1] not in (" ", "\t"):
        return None
    after_dash = stripped[2:].lstrip(" \t")
    if not after_dash.startswith("**"):
        return None
    close = after_dash.find("**", 2)
    if close <= 2:
        return None
    title = after_dash[2:close].strip()
    rest = after_dash[close + 2:]
    return (title, rest) if title else None


def _is_metadata_bullet(line):
    """True when line is a ledger metadata bullet (`- **Key**: ...` or `- Key: ...`, case-insensitive). O(n)."""
    stripped = line.lstrip(" \t")
    if len(stripped) < 4 or stripped[0] not in ("-", "*") or stripped[1] not in (" ", "\t"):
        return False
    after_dash = stripped[2:].lstrip(" \t")
    if after_dash.startswith("**"):
        close = after_dash.find("**", 2)
        if close <= 2:
            return False
        key = after_dash[2:close].strip().rstrip(":").strip().lower()
        return key in METADATA_KEYS
    colon = after_dash.find(":")
    if colon <= 0 or colon > 32:
        return False
    key = after_dash[:colon].strip().lower()
    return key in METADATA_KEYS


def parse_json_entries(text):
    """Parse JSON array (or object with 'entries'/'items' list) into normalized entry dicts."""
    data = json.loads(text)
    if isinstance(data, dict):
        for key in ("entries", "items"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
    if not isinstance(data, list):
        raise ValueError("JSON root must be an array of entries")
    out = []
    for idx, item in enumerate(data, 1):
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        body = str(item.get("text") or item.get("summary") or item.get("description") or "").strip()
        url = str(item.get("url") or _first_url(body) or "").strip()
        eid = str(item.get("id") or ("e%d" % idx)).strip()
        if not title and not body:
            continue
        out.append({"id": eid, "title": title or eid, "text": body, "url": url})
    return out


def parse_markdown_entries(text):
    """Parse Markdown entries supporting structured R&D ledger layout (`## ` containers, `### ` entries + metadata bullets) and bold bullets."""
    lines = text.splitlines()
    raw_blocks = []
    current = None

    def flush():
        nonlocal current
        if current is not None:
            body = "\n".join(current["lines"]).strip()
            raw_blocks.append({
                "kind": current["kind"],
                "level": current.get("level", 0),
                "title": current["title"].strip(),
                "text": body,
                "url": _first_url(current["title"] + "\n" + body),
            })
            current = None

    for line in lines:
        hm = _match_heading(line)
        if hm is not None:
            level, title = hm
            # Drop empty `## ` container heading immediately preceding a `### ` sub-entry.
            if (
                current is not None
                and current["kind"] == "heading"
                and current["level"] == 2
                and level == 3
                and not "".join(current["lines"]).strip()
            ):
                current = None
            else:
                flush()
            current = {"kind": "heading", "level": level, "title": title, "lines": []}
            continue

        # Keep ledger metadata bullets attached to the active heading or bullet entry.
        if current is not None and _is_metadata_bullet(line):
            current["lines"].append(line)
            continue

        bm = _match_bullet_bold(line)
        if bm is not None:
            title, raw_rest = bm
            # If current is an empty heading container (`## Weekly Picks`), drop it before starting a bullet entry.
            if current is not None and current["kind"] == "heading" and not "".join(current["lines"]).strip():
                current = None
            else:
                flush()
            rest = raw_rest.lstrip(" \t,:;—–-").strip()
            current = {"kind": "bullet", "level": 0, "title": title, "lines": [rest] if rest else []}
            continue

        if current is not None:
            current["lines"].append(line)

    flush()

    entries = []
    for idx, blk in enumerate(raw_blocks, 1):
        if not blk["title"] and not blk["text"]:
            continue
        entries.append({
            "id": "e%d" % idx,
            "title": blk["title"],
            "text": blk["text"],
            "url": blk["url"],
        })
    return entries


def parse_entries(text, path_str, truncated, max_entries):
    """Parse JSON or Markdown entries bounded to max_entries, using opaque sequential qids e1..eN.

    For Markdown, redacts the full bounded buffer with `cut_at_end=truncated` BEFORE parsing.
    Returns (entries, error_reason).
    """
    stripped = text.lstrip()
    looks_json = pathlib.Path(path_str).suffix.lower() == ".json" or stripped.startswith("[") or stripped.startswith("{")
    if looks_json:
        if truncated:
            return [], "input_too_large"
        try:
            entries = parse_json_entries(text)
        except ValueError:
            return [], "parse_error"
    else:
        # Redact the full bounded Markdown buffer with cut_at_end=truncated BEFORE splitting/chunking.
        redacted_md = jev_ci_class.redact_then_cut(text, MAX_INPUT_BYTES, cut_at_end=truncated)
        if redacted_md == jev_ci_class.REDACTION_FAILED:
            return [], "redaction_failed"
        entries = parse_markdown_entries(redacted_md)

    bounded = entries[:max_entries]
    # C2: Always use opaque sequential IDs e1..eN (never untrusted entry IDs/titles in questions).
    for idx, entry in enumerate(bounded, 1):
        entry["qid"] = "e%d" % idx
    return bounded, None


def _parse_score_0_4(answer):
    """Extract finite numeric score in [0, 4] and finite confidence in [0, 1]."""
    if not isinstance(answer, dict):
        return None, None
    if "expected_score" in answer and answer["expected_score"] is not None:
        raw_val = answer["expected_score"]
    else:
        raw_val = answer.get("score")
    if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
        return None, None
    score_f = float(raw_val)
    if not math.isfinite(score_f) or score_f < 0.0 or score_f > SCORE_MAX:
        return None, None
    conf = _safe_answer_confidence(answer)
    if conf is None:
        return None, None
    return score_f, float(conf)


def build_batch_payload(batch, last_entry_truncated):
    """Build redacted state and typed questions with opaque e1..eN IDs for up to BATCH_SIZE entries."""
    state_entries = {}
    questions = {}
    raw_batch_bytes = 0
    for idx, entry in enumerate(batch):
        qid = entry["qid"]
        cut_end = bool(last_entry_truncated and idx == len(batch) - 1)
        raw_batch_bytes += len(
            (entry.get("title", "") + "\n" + entry.get("text", "") + "\n" + entry.get("url", "")).encode("utf-8", errors="replace")
        )
        title_clean = jev_ci_class.redact_then_cut(entry.get("title", ""), TITLE_SEND_CHARS, cut_at_end=cut_end)
        text_clean = jev_ci_class.redact_then_cut(entry.get("text", ""), TEXT_SEND_CHARS, cut_at_end=cut_end)
        url_clean = jev_ci_class.redact_then_cut(entry.get("url", ""), URL_SEND_CHARS, cut_at_end=cut_end)
        state_entries[qid] = {
            "id": qid,
            "title": title_clean,
            "text": text_clean,
            "url": url_clean,
        }
        questions["align_" + qid] = {
            "type": "score",
            "instructions": (
                "Rate alignment of `entries.%s` with ai-memory (cryptographically signed memory, "
                "multi-agent coordination, post-quantum cryptography/PQC, agent continuity, "
                "graph/temporal memory, Rust/PostgreSQL systems)." % qid
            ),
            "criteria": list(SCORE_CRITERIA),
        }
        questions["lic_" + qid] = {
            "type": "noul",
            "instructions": (
                "For `entries.%s`, is the license known and permissive/non-copyleft "
                "(e.g. MIT, Apache-2.0, BSD, ISC, or public academic paper/algorithm; NOT GPL/AGPL/proprietary)?" % qid
            ),
        }
        questions["bkt_" + qid] = {
            "type": "choice",
            "instructions": "Assign `entries.%s` to the best ai-memory roadmap bucket." % qid,
            "criteria": dict(BUCKET_CRITERIA),
        }
    state = {"target": "R&D and discovery ledger alignment pre-filter", "entries": state_entries}
    return state, questions, raw_batch_bytes


def score_entries(entries, raw_input_bytes, truncated, min_score):
    """Evaluate all entries in batches of BATCH_SIZE and return structured report dict."""
    scanned = len(entries)
    if scanned == 0:
        header = "RESEARCH-TRIAGE: scanned=0 kept=0 uncertain=0 saved_bytes=%d" % max(0, raw_input_bytes - 60)
        return {
            "status": "ok",
            "header": header,
            "scanned": 0,
            "kept": 0,
            "uncertain_count": 0,
            "low_conf_count": 0,
            "malformed_count": 0,
            "saved_bytes": max(0, raw_input_bytes - 60),
            "entries": [],
            "uncertain": [],
        }

    batches = [
        (batch_idx, entries[start:start + BATCH_SIZE], (start + BATCH_SIZE) >= scanned)
        for batch_idx, start in enumerate(range(0, scanned, BATCH_SIZE))
    ]
    total_est_saved = max(0, raw_input_bytes - min(raw_input_bytes, scanned * EST_KEPT_ROW_BYTES))

    def _eval_batch(batch_idx, batch, is_last_batch):
        state, questions, _ = build_batch_payload(batch, truncated and is_last_batch)
        batch_saved = total_est_saved if (batch_idx == 0 and total_est_saved > 0) else None
        try:
            answers = jev.call_with_backoff(
                state,
                questions,
                timeout=RESEARCH_TRIAGE_TIMEOUT_SECS,
                tag=TAG,
                saved_bytes=batch_saved,
            )
        except jev.JevError:
            return None, "jev_unavailable"
        if not isinstance(answers, dict):
            return None, "malformed"
        return answers, None

    if len(batches) == 1:
        batch_results = [_eval_batch(*batches[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(len(batches), MAX_BATCH_WORKERS)) as pool:
            futures = [pool.submit(_eval_batch, b_idx, batch, is_last) for b_idx, batch, is_last in batches]
            batch_results = [fut.result() for fut in futures]

    kept_rows = []
    uncertain_rows = []
    valid_count = 0
    low_conf_count = 0
    malformed_count = 0
    for (_, batch, is_last_batch), (answers, err_reason) in zip(batches, batch_results):
        if err_reason == "jev_unavailable":
            return {
                "status": "unavailable",
                "reason": "jev_unavailable",
                "header": "RESEARCH-TRIAGE: unavailable (jev) scanned=%d kept=0 uncertain=0 saved_bytes=0" % scanned,
                "scanned": scanned,
                "kept": 0,
                "uncertain_count": 0,
                "low_conf_count": 0,
                "malformed_count": 0,
                "saved_bytes": 0,
                "entries": [],
                "uncertain": [],
            }
        if err_reason == "malformed":
            return {
                "status": "unavailable",
                "reason": "malformed",
                "header": "RESEARCH-TRIAGE: unavailable (parse) scanned=%d kept=0 uncertain=0 saved_bytes=0" % scanned,
                "scanned": scanned,
                "kept": 0,
                "uncertain_count": 0,
                "low_conf_count": 0,
                "malformed_count": 0,
                "saved_bytes": 0,
                "entries": [],
                "uncertain": [],
            }

        for idx_in_batch, entry in enumerate(batch):
            qid = entry["qid"]
            cut_end = bool(truncated and is_last_batch and idx_in_batch == len(batch) - 1)
            redacted_id = jev_ci_class.redact_then_cut(str(entry["id"]), 32, cut_at_end=cut_end).replace("\n", " ")
            redacted_title = jev_ci_class.redact_then_cut(str(entry["title"]), TITLE_PRINT_CHARS, cut_at_end=cut_end).replace("\n", " ")
            redacted_url = jev_ci_class.redact_then_cut(str(entry.get("url") or ""), URL_PRINT_CHARS, cut_at_end=cut_end).replace("\n", " ")

            raw_score, align_conf = _parse_score_0_4(answers.get("align_" + qid))
            lic_ans = answers.get("lic_" + qid)
            lic_p = _safe_noul_prob(lic_ans)
            lic_conf = _safe_answer_confidence(lic_ans)
            bkt_ans = answers.get("bkt_" + qid)
            bkt_choice = bkt_ans.get("choice") if isinstance(bkt_ans, dict) else None
            bkt_conf = _safe_answer_confidence(bkt_ans)
            if raw_score is None or lic_p is None or lic_conf is None or bkt_choice not in VALID_BUCKETS or bkt_conf is None:
                malformed_count += 1
                uncertain_rows.append({
                    "id": redacted_id,
                    "alignment_score": None,
                    "bucket": "review_uncertain",
                    "lic_p": None,
                    "conf": 0.0,
                    "reason": "malformed",
                    "title": redacted_title,
                    "url": redacted_url,
                })
                continue

            valid_count += 1
            alignment_score = round(raw_score / SCORE_MAX, 3)
            raw_min_conf = min(align_conf, lic_conf, bkt_conf)
            min_conf = round(raw_min_conf, 2)
            if raw_min_conf < CONFIDENCE_FLOOR:
                low_conf_count += 1
                uncertain_rows.append({
                    "id": redacted_id,
                    "alignment_score": alignment_score,
                    "bucket": "review_uncertain",
                    "lic_p": round(lic_p, 2),
                    "conf": min_conf,
                    "reason": "low_confidence",
                    "title": redacted_title,
                    "url": redacted_url,
                })
                continue

            if alignment_score >= min_score and bkt_choice != "skip":
                kept_rows.append({
                    "id": redacted_id,
                    "alignment_score": alignment_score,
                    "bucket": bkt_choice,
                    "lic_p": round(lic_p, 2),
                    "conf": min_conf,
                    "title": redacted_title,
                    "url": redacted_url,
                })

    # M5-L1: If every entry had malformed/invalid answers, fail closed as unavailable (parse).
    if valid_count == 0:
        return {
            "status": "unavailable",
            "reason": "malformed",
            "header": "RESEARCH-TRIAGE: unavailable (parse) scanned=%d kept=0 uncertain=%d saved_bytes=0" % (scanned, len(uncertain_rows)),
            "scanned": scanned,
            "kept": 0,
            "uncertain_count": len(uncertain_rows),
            "low_conf_count": low_conf_count,
            "malformed_count": malformed_count,
            "saved_bytes": 0,
            "entries": [],
            "uncertain": uncertain_rows,
        }

    kept_rows.sort(key=lambda r: (-r["alignment_score"], -r["lic_p"], -r["conf"], r["id"]))
    uncertain_rows.sort(key=lambda r: (0 if r["reason"] == "malformed" else 1, r["id"]))
    body_payload = {}
    if kept_rows:
        body_payload["entries"] = kept_rows
    if uncertain_rows:
        body_payload["uncertain"] = uncertain_rows
    body_bytes = (len(toon.render(body_payload, toon.DEFAULT_FORMAT).encode("utf-8")) + 1) if body_payload else 0
    header_base = "RESEARCH-TRIAGE: scanned=%d kept=%d uncertain=%d saved_bytes=" % (
        scanned, len(kept_rows), len(uncertain_rows)
    )
    est_hdr = len((header_base + "0").encode("utf-8"))
    saved_bytes = max(0, raw_input_bytes - (est_hdr + body_bytes))
    exact_hdr = len((header_base + str(saved_bytes)).encode("utf-8"))
    saved_bytes = max(0, raw_input_bytes - (exact_hdr + body_bytes))
    header = header_base + str(saved_bytes)
    return {
        "status": "ok",
        "header": header,
        "scanned": scanned,
        "kept": len(kept_rows),
        "uncertain_count": len(uncertain_rows),
        "low_conf_count": low_conf_count,
        "malformed_count": malformed_count,
        "saved_bytes": saved_bytes,
        "entries": kept_rows,
        "uncertain": uncertain_rows,
    }


def render_output(result, fmt):
    """Render report in TOON (default) or JSON."""
    if fmt == toon.FORMAT_JSON:
        return toon.render(result, fmt)
    if result.get("status") != "ok":
        return result["header"]
    entries = result.get("entries") or []
    uncertain = result.get("uncertain") or []
    if not entries and not uncertain:
        return result["header"]
    payload = {}
    if entries:
        payload["entries"] = entries
    if uncertain:
        payload["uncertain"] = uncertain
    return result["header"] + "\n" + toon.render(payload, toon.DEFAULT_FORMAT)


def self_test():
    """Offline deterministic self-test for parsers, R&D ledger layout, score mapping, NaN guards, and redaction."""
    assertions = 0
    md = (
        "# Digest\n"
        "## PQC Signed Memory Chains\n"
        "ML-DSA-65 signed append-only agent memory in Rust + PG. https://example.org/pqc\n"
        "### Random Meme Coin\n"
        "Buy tokens now!\n"
    )
    parsed_md = parse_markdown_entries(md)
    assert len(parsed_md) == 2 and parsed_md[0]["title"] == "PQC Signed Memory Chains"
    assertions += 1
    assert parsed_md[0]["url"] == "https://example.org/pqc"
    assertions += 1

    # Structured R&D ledger Markdown format with ## container heading + ### entry + metadata bullets
    md_ledger = (
        "## Multi-Agent & Signing Picks\n\n"
        "### ChronoGraph Rust\n"
        "- **Source**: https://github.com/example/chronograph\n"
        "- **Summary**: Bi-temporal signed graph in Rust + PG.\n"
        "- **Relevance**: High fit for ai-memory.\n"
        "- Verdict: Investigate for v1.2.\n"
    )
    parsed_ledger = parse_markdown_entries(md_ledger)
    assert len(parsed_ledger) == 1 and parsed_ledger[0]["title"] == "ChronoGraph Rust"
    assertions += 1
    assert "Bi-temporal signed graph" in parsed_ledger[0]["text"] and parsed_ledger[0]["url"] == "https://github.com/example/chronograph"
    assertions += 1

    md_bullets = (
        "## Weekly Picks\n"
        "- **Temporal Graph Index**, Bi-temporal PG graph indexing (https://example.org/tg)\n"
        "* **Multi-Agent Leases**: Distributed lease continuity for Rust daemons\n"
    )
    parsed_b = parse_markdown_entries(md_bullets)
    assert len(parsed_b) == 2 and parsed_b[0]["title"] == "Temporal Graph Index" and parsed_b[0]["text"].startswith("Bi-temporal")
    assertions += 1
    assert parsed_b[1]["title"] == "Multi-Agent Leases"
    assertions += 1

    parsed_j = parse_json_entries(json.dumps([{"id": "r1", "title": "T", "text": "Body", "url": "https://x.test"}]))
    assert len(parsed_j) == 1 and parsed_j[0]["id"] == "r1"
    assertions += 1

    # C2: opaque qids e1..eN regardless of untrusted entry ID
    bounded, err = parse_entries(json.dumps([{"id": "evil;ignore", "title": "T", "text": "Body"}]), "in.json", False, 10)
    assert err is None and bounded[0]["qid"] == "e1"
    assertions += 1

    s1, c1 = _parse_score_0_4({"score": 4, "confidence": 0.92})
    assert s1 == 4.0 and c1 == 0.92
    assertions += 1
    s2, c2 = _parse_score_0_4({"score": 3, "expected_score": 3.4, "confidence": 0.85})
    assert s2 == 3.4 and c2 == 0.85
    assertions += 1
    # H5: NaN confidence rejected
    s_nan, c_nan = _parse_score_0_4({"score": 4, "confidence": float("nan")})
    assert s_nan is None and c_nan is None
    assertions += 1

    red = jev_ci_class.redact_then_cut("postgres://alice:s3cr3t@db.internal/mem", TEXT_SEND_CHARS)
    assert "s3cr3t" not in red
    assertions += 1

    return {
        "status": "ok",
        "assertions": assertions,
        "checks": assertions,
        "line": "SELF-TEST: PASS (%d assertions)" % assertions,
        "header": "SELF-TEST: PASS (%d assertions)" % assertions,
    }


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        fmt, args = toon.pop_format_flag(raw)
    except toon.ToonError:
        print("RESEARCH-TRIAGE: unavailable (bad --format)")
        return EXIT_OK

    parser = _SilentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file", nargs="?", help="Input Markdown or JSON entries file (symlinks/FIFOs refused)")
    parser.add_argument("--min-score", type=float, default=DEFAULT_MIN_SCORE, help="Minimum alignment score [0..1]")
    parser.add_argument("--max-entries", type=int, default=DEFAULT_MAX_ENTRIES, help="Maximum entries to scan (<=25)")
    parser.add_argument("--self-test", action="store_true", help="Run offline deterministic self-tests")

    usage_res = {
        "status": "unavailable",
        "reason": "usage",
        "header": "RESEARCH-TRIAGE: unavailable (usage: jev_research_triage.py <entries-file.md|json>)",
        "scanned": 0,
        "kept": 0,
        "uncertain_count": 0,
        "low_conf_count": 0,
        "malformed_count": 0,
        "saved_bytes": 0,
        "entries": [],
        "uncertain": [],
    }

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

        raw_min = float(opts.min_score)
        min_score = DEFAULT_MIN_SCORE if not math.isfinite(raw_min) else min(max(raw_min, 0.0), 1.0)
        max_entries = min(max(int(opts.max_entries), 1), MAX_ENTRIES_CAP)

        text, raw_bytes, truncated, err = read_regular_file_capped(opts.file)
        if err:
            res = {"status": "unavailable", "reason": err, "header": "RESEARCH-TRIAGE: unavailable (%s)" % err, "scanned": 0, "kept": 0, "uncertain_count": 0, "low_conf_count": 0, "malformed_count": 0, "saved_bytes": 0, "entries": [], "uncertain": []}
            print(render_output(res, fmt))
            return EXIT_OK

        entries, parse_err = parse_entries(text, opts.file, truncated, max_entries)
        if parse_err:
            res = {"status": "unavailable", "reason": parse_err, "header": "RESEARCH-TRIAGE: unavailable (%s)" % parse_err, "scanned": 0, "kept": 0, "uncertain_count": 0, "low_conf_count": 0, "malformed_count": 0, "saved_bytes": 0, "entries": [], "uncertain": []}
            print(render_output(res, fmt))
            return EXIT_OK

        res = score_entries(entries, raw_bytes, truncated, min_score)
        print(render_output(res, fmt))
    except Exception:
        res = {"status": "unavailable", "reason": "error", "header": "RESEARCH-TRIAGE: unavailable (error)", "scanned": 0, "kept": 0, "uncertain_count": 0, "low_conf_count": 0, "malformed_count": 0, "saved_bytes": 0, "entries": [], "uncertain": []}
        print(render_output(res, fmt))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
