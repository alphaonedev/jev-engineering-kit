#!/usr/bin/env python3
"""jev_bench_cluster.py <results.json|jsonl|dir> [--max-cases 30] [--exemplars 2] [--format toon|json] [--self-test]

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Cluster failed evaluation / adversarial recall benchmark test transcripts into a compact failure-mode
histogram + worst exemplars so big models do not ingest hundreds of raw failure transcripts.
1. Refuses symlinks and FIFOs (lstat + O_NOFOLLOW | O_NONBLOCK + fstat dev/ino), supports directory
   walks safely via dir_fd (O_DIRECTORY | O_NOFOLLOW), and caps input read at 4 MiB.
2. Parses JSON ({"cases":[...]}, {"results":[...]}, bare list, or single-case 1-line JSONL object)
   or JSONL lines; selects only failed cases (passed == False or ok == False or status in
   ("fail", "failed", "error")).
3. Caps classified cases to --max-cases (max 30), batches up to 8 per Jev call (tag="bench-cluster",
   passing accurate saved_bytes) asking per failed case with opaque sequential IDs (f<n>):
   mode_<id> (choice: contradiction_missed | stale_record_ranked_high | falsifier_ignored |
                      scope_leak | chunk_truncation | other).
4. Low confidence (<0.8), NaN/invalid confidence, bogus choice, or Jev failure buckets into
   `uncertain` (never fabricates a root cause; bogus/invalid answers are not counted as classified).
5. Outputs: BENCH-CLUSTER: total=<T> failed=<F> classified=<K> saved_bytes=<B> + histogram sorted
   descending + at most --exemplars redacted short exemplars per bucket. Exit 0 always in operational mode.
"""
import argparse
import collections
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
EXIT_FAIL = 1
TAG = "bench-cluster"
TIMEOUT_SECS = 25.0
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_FILES = 64
MAX_DIR_DEPTH = 32
DEFAULT_MAX_CASES = 30
HARD_MAX_CASES = 30
DEFAULT_EXEMPLARS = 2
MAX_EXEMPLARS = 10
BATCH_SIZE = 8
MAX_BATCH_WORKERS = 4
FIELD_CHARS = 220
CASE_SUMMARY_CHARS = 700
EXEMPLAR_CHARS = 220
TOKENS_EXCEEDED_SPLIT = 2

RESULT_SUFFIXES = frozenset({".json", ".jsonl"})
SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", "target"})
FAILED_STATUSES = frozenset({"fail", "failed", "error"})
UNCERTAIN_BUCKET = "uncertain"
FAILURE_MODES = (
    "contradiction_missed",
    "stale_record_ranked_high",
    "falsifier_ignored",
    "scope_leak",
    "chunk_truncation",
    "other",
)
MODE_CRITERIA = {
    "contradiction_missed": "failed to detect, surface, or resolve a contradiction between conflicting facts or memories",
    "stale_record_ranked_high": "ranked an outdated or superseded record above a newer authoritative record",
    "falsifier_ignored": "ignored an explicit falsifier, negation, exclusion, or disqualifying constraint in the prompt/context",
    "scope_leak": "leaked or mixed records across namespaces, tenants, agents, projects, or session scopes",
    "chunk_truncation": "failed because the relevant fact or context was cut off, truncated, or omitted by a length window",
    "other": "another clear failure mode not matching any of the five categories above",
}

USAGE_LINE = (
    "BENCH-CLUSTER: total=0 failed=0 classified=0 saved_bytes=0 "
    "(usage: jev_bench_cluster.py <results.json|jsonl|dir> [--max-cases 30] [--exemplars 2] [--format toon|json] [--self-test])"
)


def _safe_unit_float(value):
    """Return float in [0.0, 1.0] if finite numeric (non-bool), else None."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and 0.0 <= value <= 1.0:
        return float(value)
    return None


def _safe_answer_confidence(answer, choice=None):
    """Strict finite [0.0, 1.0] confidence extraction; fail-closed (None) on NaN/inf/out-of-range."""
    if not isinstance(answer, dict):
        return None
    if "confidence" in answer and answer["confidence"] is not None:
        return _safe_unit_float(answer["confidence"])
    probabilities = answer.get("probabilities")
    if isinstance(probabilities, dict):
        key = choice if choice is not None else answer.get("choice")
        if key is not None:
            return _safe_unit_float(probabilities.get(key))
        if probabilities:
            vals = [_safe_unit_float(v) for v in probabilities.values()]
            if all(v is not None for v in vals):
                return max(vals)
            return None
    return None


def _listdir_fd(dfd, fallback_path):
    if os.listdir in os.supports_fd:
        return sorted(os.listdir(dfd))
    return sorted(os.listdir(fallback_path))


def _safe_open_reg(path, dir_fd=None):
    """Open regular non-symlink file safely (lstat + O_NOFOLLOW | O_NONBLOCK + fstat dev/ino)."""
    try:
        if dir_fd is None:
            lst = os.lstat(path)
        else:
            lst = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return None, None, "path unreadable"
    if stat.S_ISLNK(lst.st_mode):
        return None, None, "symlink refused"
    if not stat.S_ISREG(lst.st_mode):
        return None, None, "not a regular file"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags) if dir_fd is None else os.open(path, flags, dir_fd=dir_fd)
    except OSError:
        return None, None, "open refused"
    try:
        fst = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None, None, "stat failed"
    if not stat.S_ISREG(fst.st_mode) or (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
        os.close(fd)
        return None, None, "file changed or not regular"
    return fd, fst, ""


def _safe_open_dir(path, dir_fd=None):
    """Open non-symlink directory safely (lstat + O_DIRECTORY | O_NOFOLLOW + fstat dev/ino)."""
    try:
        if dir_fd is None:
            lst = os.lstat(path)
        else:
            lst = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return None, None, "path unreadable"
    if stat.S_ISLNK(lst.st_mode):
        return None, None, "symlink refused"
    if not stat.S_ISDIR(lst.st_mode):
        return None, None, "not a directory"
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dfd = os.open(path, flags) if dir_fd is None else os.open(path, flags, dir_fd=dir_fd)
    except OSError:
        return None, None, "open refused"
    try:
        fst = os.fstat(dfd)
    except OSError:
        os.close(dfd)
        return None, None, "stat failed"
    if not stat.S_ISDIR(fst.st_mode) or (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
        os.close(dfd)
        return None, None, "directory changed"
    return dfd, fst, ""


def read_bounded_bytes(path, max_bytes=MAX_INPUT_BYTES, dir_fd=None):
    """Open a regular non-symlink file safely and read at most max_bytes (reads +1 to detect truncation).

    Returns (raw_bytes, file_size, truncated, refused_reason).
    """
    fd, info, err = _safe_open_reg(path, dir_fd=dir_fd)
    if err or fd is None:
        return None, 0, False, err or "open refused"
    try:
        file_size = info.st_size
        to_read = max_bytes + 1
        got = 0
        chunks = []
        while got < to_read:
            chunk = os.read(fd, min(to_read - got, 1 << 18))
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
    except OSError:
        return None, 0, False, "read error"
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
    return raw, file_size, truncated, ""


def _load_source_inputs(source_path):
    """Load one file or a directory of .json/.jsonl files safely via dir_fd.

    Returns (blobs, total_file_size, any_truncated, refused_reason, skipped_symlinks)
    where blobs is a list of (raw_bytes, truncated).
    """
    path = pathlib.Path(source_path)
    try:
        st = os.lstat(path)
    except OSError:
        return [], 0, False, "path unreadable", 0
    if stat.S_ISLNK(st.st_mode):
        return [], 0, False, "symlink refused", 1
    if stat.S_ISREG(st.st_mode):
        raw, fsize, trunc, err = read_bounded_bytes(path, MAX_INPUT_BYTES)
        if err or raw is None:
            return [], 0, False, err or "open refused", 0
        return [(raw, trunc)], fsize, trunc, "", 0
    if not stat.S_ISDIR(st.st_mode):
        return [], 0, False, "not a regular file", 0

    root_dfd, _, err = _safe_open_dir(path)
    if err or root_dfd is None:
        return [], 0, False, err or "open refused", 1 if "symlink" in err else 0

    blobs = []
    total_size = 0
    total_read = 0
    any_truncated = False
    skipped_symlinks = 0

    def _walk(dfd, current_path, depth):
        nonlocal total_size, total_read, any_truncated, skipped_symlinks
        if depth > MAX_DIR_DEPTH or len(blobs) >= MAX_FILES or total_read >= MAX_INPUT_BYTES:
            return
        try:
            names = _listdir_fd(dfd, current_path)
        except OSError:
            return
        subdirs = []
        for name in names:
            try:
                est = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(est.st_mode):
                skipped_symlinks += 1
                continue
            if stat.S_ISDIR(est.st_mode):
                if name not in SKIP_DIRS:
                    subdirs.append(name)
            elif stat.S_ISREG(est.st_mode):
                if pathlib.Path(name).suffix.lower() not in RESULT_SUFFIXES:
                    continue
                if len(blobs) >= MAX_FILES or total_read >= MAX_INPUT_BYTES:
                    any_truncated = True
                    continue
                budget = MAX_INPUT_BYTES - total_read
                raw, fsize, trunc, ferr = read_bounded_bytes(name, budget, dir_fd=dfd)
                if ferr or raw is None:
                    if "symlink" in ferr:
                        skipped_symlinks += 1
                    continue
                total_size += fsize
                total_read += len(raw)
                if trunc:
                    any_truncated = True
                blobs.append((raw, trunc))
        for name in subdirs:
            child_dfd, _, derr = _safe_open_dir(name, dir_fd=dfd)
            if derr or child_dfd is None:
                if "symlink" in derr:
                    skipped_symlinks += 1
                continue
            try:
                _walk(child_dfd, current_path / name, depth + 1)
            finally:
                os.close(child_dfd)

    try:
        _walk(root_dfd, path, 0)
    finally:
        os.close(root_dfd)
    return blobs, total_size, any_truncated, "", skipped_symlinks


def parse_cases(text, truncated=False):
    """Parse JSON ({"cases":[...]}, {"results":[...]}, bare list, or single-case 1-line JSONL)
    or multi-line JSONL into a list of dicts.

    Returns (cases, error_reason).
    """
    stripped = text.strip()
    if not stripped:
        return [], "empty input"

    # Attempt standard JSON first.
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [c for c in parsed if isinstance(c, dict)], ""
        if isinstance(parsed, dict):
            for key in ("cases", "results"):
                if key in parsed:
                    val = parsed.get(key)
                    if isinstance(val, list):
                        return [c for c in val if isinstance(c, dict)], ""
                    return [], "json missing cases/results list"
            if not parsed:
                return [], "no cases found"
            # Support 1-line JSONL file: a single JSON object representing one benchmark case.
            return [parsed], ""
    except ValueError:
        pass

    # Fall back to JSONL line-by-line parsing.
    lines = text.splitlines()
    if truncated and lines:
        lines = lines[:-1]  # drop potentially truncated trailing line
    cases = []
    bad_lines = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            bad_lines += 1
            continue
        if isinstance(obj, dict):
            cases.append(obj)
    if cases:
        return cases, ""
    if truncated:
        return [], "input truncated at 4 MiB cap"
    return [], "unparseable json/jsonl" if bad_lines else "no cases found"


def is_failed_case(case):
    """True when a benchmark case indicates failure."""
    if case.get("passed") is False:
        return True
    if case.get("ok") is False:
        return True
    status = case.get("status")
    if isinstance(status, str) and status.strip().lower() in FAILED_STATUSES:
        return True
    return False


def _stringify_field(value, limit):
    if value is None:
        return ""
    if isinstance(value, str):
        raw = value
    else:
        try:
            raw = json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            raw = str(value)
    return jev_ci_class.redact_then_cut(raw, limit)


def summarize_case(case, index):
    """Build a compact, fully redacted summary of one failed benchmark case."""
    raw_id = case.get("id") or case.get("case_id") or case.get("name") or case.get("test_id") or ("case-%d" % (index + 1))
    case_id = _stringify_field(str(raw_id), 80)

    parts = []
    field_groups = (
        ("query", ("query", "question", "prompt", "input")),
        ("expected", ("expected", "ground_truth", "target")),
        ("actual", ("actual", "answer", "response", "output", "predicted")),
        ("error", ("error", "reason", "failure", "message", "assertion")),
        ("transcript", ("transcript", "retrieved", "context", "trace", "notes")),
    )
    for label, keys in field_groups:
        for k in keys:
            if k in case and case[k] not in (None, "", [], {}):
                val = _stringify_field(case[k], FIELD_CHARS)
                if val:
                    parts.append("%s=%s" % (label, val))
                break

    if not parts:
        parts.append(_stringify_field(case, CASE_SUMMARY_CHARS))

    summary = jev_ci_class.redact_then_cut(" | ".join(parts), CASE_SUMMARY_CHARS)
    short = jev_ci_class.redact_then_cut(" | ".join(parts), EXEMPLAR_CHARS)
    return {
        "case_id": case_id,
        "summary": summary,
        "short": short,
    }


def _build_batch_payload(batch):
    cases_state = {}
    questions = {}
    for cid, item in batch:
        cases_state[cid] = {
            "case_id": item["case_id"],
            "summary": item["summary"],
        }
        # Strictly opaque sequential IDs (f<n>) in questions (never interpolate untrusted case names/IDs).
        questions["mode_" + cid] = {
            "type": "choice",
            "instructions": (
                "Classify the primary failure mode of failed benchmark transcript `cases.%s`." % cid
            ),
            "criteria": dict(MODE_CRITERIA),
        }
    return {"cases": cases_state}, questions


def classify_failures(summaries, saved_bytes_hint):
    """Classify failed case summaries via batched Jev calls.

    Low confidence (<0.8), NaN/invalid confidence, or unrecognized choices bucket into `uncertain`.
    Unrecognized choices and invalid confidences are NOT counted in `classified`.
    """
    if not summaries:
        return [], "deterministic", 0

    tagged = [("f%d" % (i + 1), item) for i, item in enumerate(summaries)]
    batches = [tagged[i:i + BATCH_SIZE] for i in range(0, len(tagged), BATCH_SIZE)]

    def _eval_batch(batch_idx, batch):
        pending_saved = saved_bytes_hint if (batch_idx == 0 and saved_bytes_hint > 0) else None
        per_call = len(batch)
        halved = False
        sub_idx = 0
        local_answers = {}
        while sub_idx < len(batch):
            sub_batch = batch[sub_idx:sub_idx + per_call]
            try:
                state, questions = _build_batch_payload(sub_batch)
                answers = jev.call_with_backoff(
                    state,
                    questions,
                    timeout=TIMEOUT_SECS,
                    tag=TAG,
                    saved_bytes=pending_saved,
                )
                pending_saved = None
                if not isinstance(answers, dict):
                    return None
                local_answers.update(answers)
                sub_idx += len(sub_batch)
            except jev.JevError as exc:
                if not halved and jev.tokens_exceeded(exc) and len(sub_batch) > 1:
                    halved = True
                    per_call = max(1, len(sub_batch) // TOKENS_EXCEEDED_SPLIT)
                    continue
                return None
        return local_answers

    if len(batches) == 1:
        batch_results = [_eval_batch(0, batches[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(len(batches), MAX_BATCH_WORKERS)) as pool:
            futures = [pool.submit(_eval_batch, b_idx, batch) for b_idx, batch in enumerate(batches)]
            batch_results = [fut.result() for fut in futures]

    answers_all = {}
    jev_failed = False
    for res in batch_results:
        if res is None:
            jev_failed = True
            break
        answers_all.update(res)

    classified_items = []
    classified_count = 0
    for cid, item in tagged:
        ans = answers_all.get("mode_" + cid)
        if not jev_failed and isinstance(ans, dict):
            choice = ans.get("choice")
            conf = _safe_answer_confidence(ans, choice=choice)
            if choice in FAILURE_MODES and conf is not None:
                classified_count += 1
                conf_rounded = round(conf, jev.CONFIDENCE_DIGITS)
                bucket = choice if conf >= jev.CONFIDENCE_FLOOR else UNCERTAIN_BUCKET
            else:
                # Bogus/unrecognized choice or invalid/NaN confidence: NOT counted as classified.
                bucket = UNCERTAIN_BUCKET
                conf_rounded = 0.0
        else:
            bucket = UNCERTAIN_BUCKET
            conf_rounded = 0.0
        classified_items.append({
            "case_id": item["case_id"],
            "bucket": bucket,
            "confidence": conf_rounded,
            "summary": item["short"],
        })

    source = "fallback" if (jev_failed or classified_count == 0) else "jev"
    return classified_items, source, classified_count


def _make_header(total, failed, classified, saved_bytes):
    return "BENCH-CLUSTER: total=%d failed=%d classified=%d saved_bytes=%d" % (
        total, failed, classified, saved_bytes,
    )


def run_cluster(source_path, max_cases=DEFAULT_MAX_CASES, exemplars=DEFAULT_EXEMPLARS):
    """Run full benchmark failure clustering and return structured dict. Never raises."""
    max_cases = min(max(int(max_cases), 1), HARD_MAX_CASES)
    exemplars = min(max(int(exemplars), 0), MAX_EXEMPLARS)

    blobs, file_size, truncated, err, skipped_symlinks = _load_source_inputs(source_path)
    if err:
        res = {
            "header": _make_header(0, 0, 0, 0),
            "total": 0,
            "failed": 0,
            "classified": 0,
            "saved_bytes": 0,
            "source": "refused",
            "reason": err,
            "histogram": [],
            "buckets": {},
        }
        if skipped_symlinks:
            res["skipped_symlinks"] = skipped_symlinks
        return res

    all_cases = []
    last_err = ""
    for raw_bytes, blob_trunc in blobs:
        text = raw_bytes.decode("utf-8", errors="replace")
        parsed, parse_err = parse_cases(text, truncated=blob_trunc)
        if parse_err:
            last_err = parse_err
        else:
            all_cases.extend(parsed)

    if not all_cases and last_err:
        return {
            "header": _make_header(0, 0, 0, 0),
            "total": 0,
            "failed": 0,
            "classified": 0,
            "saved_bytes": 0,
            "source": "error",
            "reason": last_err,
            "truncated": truncated,
            "histogram": [],
            "buckets": {},
        }

    failed = [c for c in all_cases if is_failed_case(c)]
    selected = failed[:max_cases]
    summaries = [summarize_case(c, i) for i, c in enumerate(selected)]

    est_kept = 120 + len(FAILURE_MODES) * exemplars * (EXEMPLAR_CHARS + 50)
    est_saved = max(0, file_size - est_kept)

    items, source, classified_count = classify_failures(summaries, est_saved)

    grouped = collections.defaultdict(list)
    for item in items:
        grouped[item["bucket"]].append(item)

    sorted_buckets = sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    histogram = [{"mode": mode, "count": len(entries)} for mode, entries in sorted_buckets]
    buckets = {}
    for mode, entries in sorted_buckets:
        if mode == UNCERTAIN_BUCKET:
            ordered = sorted(entries, key=lambda e: (e["confidence"], e["case_id"]))
        else:
            ordered = sorted(entries, key=lambda e: (-e["confidence"], e["case_id"]))
        buckets[mode] = [
            {
                "case_id": e["case_id"],
                "confidence": e["confidence"],
                "summary": e["summary"],
            }
            for e in ordered[:exemplars]
        ]

    payload_bytes = len(json.dumps({"histogram": histogram, "buckets": buckets}).encode("utf-8"))
    hdr0 = _make_header(len(all_cases), len(failed), classified_count, 0)
    saved = max(0, file_size - (payload_bytes + len(hdr0.encode("utf-8"))))
    hdr = _make_header(len(all_cases), len(failed), classified_count, saved)
    saved = max(0, file_size - (payload_bytes + len(hdr.encode("utf-8"))))
    header = _make_header(len(all_cases), len(failed), classified_count, saved)

    result = {
        "header": header,
        "total": len(all_cases),
        "failed": len(failed),
        "classified": classified_count,
        "saved_bytes": saved,
        "source": source,
        "truncated": truncated,
        "histogram": histogram,
        "buckets": buckets,
    }
    if skipped_symlinks:
        result["skipped_symlinks"] = skipped_symlinks
    return result


def format_output(result, fmt):
    if fmt == toon.FORMAT_JSON:
        return json.dumps(result)
    body = {"source": result["source"]}
    if result.get("reason"):
        body["reason"] = result["reason"]
    if result.get("skipped_symlinks"):
        body["skipped_symlinks"] = result["skipped_symlinks"]
    if result.get("truncated"):
        body["truncated"] = True
    if result["histogram"]:
        body["histogram"] = result["histogram"]
    if result["buckets"]:
        body["buckets"] = result["buckets"]
    encoded = toon.encode(body)
    return result["header"] + ("\n" + encoded if encoded else "")


def run_self_test(fmt):
    """Offline deterministic self-test (no network, no /tmp). Exits non-zero on failure."""
    assertions = 0
    checks = []

    def check(cond, msg=""):
        nonlocal assertions
        if not cond:
            raise AssertionError(msg or "self-test assertion failed")
        assertions += 1

    # 1. Parsing JSON shapes, multi-line JSONL, and 1-line JSONL
    c1, e1 = parse_cases('{"cases": [{"id": "a", "passed": true}, {"id": "b", "passed": false}]}')
    check(not e1 and len(c1) == 2 and sum(is_failed_case(c) for c in c1) == 1)
    c2, e2 = parse_cases('{"id": "1", "ok": false}\n{"id": "2", "status": "ERROR"}\n{"id": "3", "status": "pass"}\n')
    check(not e2 and len(c2) == 3 and sum(is_failed_case(c) for c in c2) == 2)
    c3, e3 = parse_cases('{"id": "single-1", "passed": false, "error": "stale"}\n')
    check(not e3 and len(c3) == 1 and is_failed_case(c3[0]))
    checks.append("parse_and_filter")

    # 2. Secret redaction in summaries
    s = summarize_case({
        "id": "leak-1",
        "query": "check token",
        "actual": "sk-ant-1234567890abcdefghij postgres://usr:MySecretPass@db/mem",
        "transcript": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----",
    }, 0)
    check("sk-ant-" not in s["summary"] and "MySecretPass" not in s["summary"])
    check("MIIEvQIBADAN" not in s["summary"])
    checks.append("redaction")

    # 3. Confidence guards (NaN/inf/out-of-range)
    check(_safe_answer_confidence({"choice": "other", "confidence": float("nan")}, "other") is None)
    check(_safe_answer_confidence({"choice": "other", "confidence": 1.5}, "other") is None)
    check(_safe_answer_confidence({"choice": "other", "probabilities": {"other": 0.9}}, "other") == 0.9)
    checks.append("confidence_guards")

    msg = "SELF-TEST: PASS (%d assertions)" % assertions
    payload = {"script": "jev_bench_cluster.py", "ok": True, "assertions": assertions, "checks": checks, "message": msg}
    if fmt == toon.FORMAT_JSON:
        print(json.dumps(payload))
    else:
        print(msg)
    return EXIT_OK


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def build_parser():
    parser = _Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, add_help=False)
    parser.add_argument("source", nargs="?")
    parser.add_argument("--max-cases", type=int, default=DEFAULT_MAX_CASES)
    parser.add_argument("--exemplars", type=int, default=DEFAULT_EXEMPLARS)
    parser.add_argument("--self-test", action="store_true")
    return parser


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        fmt, args = toon.pop_format_flag(raw)
    except toon.ToonError:
        fmt, args = toon.DEFAULT_FORMAT, []

    if "-h" in args or "--help" in args:
        print(USAGE_LINE if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": USAGE_LINE, "help": True}))
        return EXIT_OK

    try:
        opts = build_parser().parse_args(args)
    except (ValueError, argparse.ArgumentError, SystemExit):
        print(USAGE_LINE if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": USAGE_LINE, "error": "usage"}))
        return EXIT_OK

    # Dispatch --self-test OUTSIDE the operational fail-safe wrapper so failures exit non-zero.
    if opts.self_test:
        try:
            return run_self_test(fmt)
        except Exception as exc:
            msg = "SELF-TEST: FAIL (%s: %s)" % (type(exc).__name__, exc)
            if fmt == toon.FORMAT_JSON:
                print(json.dumps({"script": "jev_bench_cluster.py", "ok": False, "error": msg}))
            else:
                print(msg)
            return EXIT_FAIL

    try:
        if not opts.source:
            print(USAGE_LINE if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": USAGE_LINE, "error": "usage"}))
            return EXIT_OK
        result = run_cluster(opts.source, max_cases=opts.max_cases, exemplars=opts.exemplars)
        print(format_output(result, fmt))
    except Exception:
        line = _make_header(0, 0, 0, 0)
        print(line if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": line, "error": "internal"}))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
