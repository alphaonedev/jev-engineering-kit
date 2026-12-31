#!/usr/bin/env python3
"""jev_soak_triage.py <log-file-or-dir> [--top 8] [--max-clusters 20] [--format toon|json] [--self-test]

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Triage multi-node soak (>=12h) daemon/federation/A2A/PG logs across 1..N log files:
1. Deterministic $0 hard-error pass: flags panic / panicked at / FATAL / OOM / Killed / HTTP 5xx /
   status=5xx / doctor...FAIL / verify-audit-trail...FAIL with exact counts and redacted samples.
   Hard errors are NEVER dropped, even when Jev is unavailable.
2. Deterministic normalization & clustering of WARN/ERROR/retry/timeout/lag/slow/backoff lines:
   strips ISO timestamps, UUIDs, hex hashes, IPs, ports, durations, and numeric IDs to build
   deduplicated signatures with (count, node_count, redacted_sample).
3. Batched Jev ranking (tag="soak-triage", up to 8 clusters/call, max 20 clusters) asking per cluster:
   - sev_<id>  (choice: critical_drift | degraded | benign_noise)
   - anom_<id> (score 0..4 mapped to 0.0..1.0)
4. Fail-safe: on Jev unavailable or <0.8 confidence, falls back to deterministic top clusters by
   (node_count, count) and still reports all hard errors. Exit 0 always in operational mode.

Security & bounds:
- Refuses symlinks and FIFOs (lstat + O_NOFOLLOW | O_NONBLOCK + fstat dev/ino) on target and every
  directory entry walked via dir_fd (O_DIRECTORY | O_NOFOLLOW).
- Bounds per-file read to 2 MiB and max 64 files.
- Whole-buffer redact_then_cut (with cut_at_end when no trailing newline, and leading partial
  line/token drop on mid-file seek) + jev.scrub_state before sending or printing.
"""
import argparse
import bisect
import collections
from concurrent.futures import ThreadPoolExecutor
import itertools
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
EXIT_FAIL = 1
TAG = "soak-triage"
TIMEOUT_SECS = 25.0
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 64
MAX_DIR_DEPTH = 32
DEFAULT_TOP = 8
MAX_TOP = 20
DEFAULT_MAX_CLUSTERS = 20
HARD_MAX_CLUSTERS = 20
BATCH_SIZE = 8
MAX_BATCH_WORKERS = 4
SAMPLE_CHARS = 240
SIGNATURE_CHARS = 180
MAX_HARD_ERROR_SAMPLES = 12
SCORE_MAX = 4
TOKENS_EXCEEDED_SPLIT = 2

SEVERITIES = ("critical_drift", "degraded", "benign_noise")
SEVERITY_CRITERIA = {
    "critical_drift": "sustained cross-node failure, corruption, auth/consensus/PG breakdown, or escalating outage",
    "degraded": "recurring warnings, retries, timeouts, lag, or slowdowns impacting stability or throughput",
    "benign_noise": "harmless routine retries, expected startup/shutdown chatter, or isolated transient noise",
}
ANOMALY_CRITERIA = [
    "0: routine benign noise with no operational impact",
    "1: minor isolated transient warning or single retry",
    "2: noticeable recurring warning, timeout, or lag needing monitoring",
    "3: significant degradation, elevated retry/backoff storm, or multi-node issue",
    "4: severe systemic drift, cascading failure, or imminent soak failure",
]
SEVERITY_RANK = {
    "critical_drift": 3,
    "degraded": 2,
    "fallback": 1,
    "benign_noise": 0,
}

BINARY_SUFFIXES = frozenset({
    ".gz", ".zip", ".tar", ".tgz", ".bz2", ".xz", ".zst",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf",
    ".db", ".sqlite", ".sqlite3", ".bin", ".so", ".o", ".pyc", ".whl",
})
SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules"})

# All regexes audited for strictly linear O(N) time (no nested/overlapping quantifiers).
HARD_ERROR_PATTERNS = (
    ("panic", re.compile(r"\b(?:panicked[ \t]+at|panic)\b", re.I)),
    ("fatal", re.compile(r"\bFATAL\b", re.I)),
    ("oom", re.compile(r"\bOOM\b|\bout[ \t]+of[ \t]+memory\b", re.I)),
    ("killed", re.compile(r"\bKilled\b")),
    ("deadlock", re.compile(r"\bdeadlock(?:ed|s)?\b", re.I)),
    (
        "http_5xx",
        re.compile(
            r"\bHTTP(?:/\d(?:\.\d)?)?[ \t]{1,8}5\d\d\b"
            r"|\b(?:http_)?status(?:_code)?[\"']?[ \t]{0,4}[:=][ \t]{0,4}[\"']?5\d\d\b",
            re.I,
        ),
    ),
)
# Linear two-step search patterns for doctor/audit FAIL (prevents O(N^2) backtracking).
DOCTOR_RE = re.compile(r"\bdoctor\b", re.I)
AUDIT_RE = re.compile(r"\bverify-audit-trail\b", re.I)
FAIL_RE = re.compile(r"\bFAIL\b", re.I)

CLUSTER_CANDIDATE_RE = re.compile(
    r"\b(?:WARN(?:ING)?|ERROR|ERR|retry(?:ing|ed|s)?|retries|timeout|timed[ \t]+out|lag(?:ging|ged)?|slow(?:down)?|backoff|back-off)\b",
    re.I,
)

# Exact ASCII pre-filter literals: every match of HARD_ERROR_PATTERNS / DOCTOR_RE / AUDIT_RE
# must contain at least one literal in HARD_LOW_LITERALS (lowercased) or "Killed" (case-sensitive);
# every match of CLUSTER_CANDIDATE_RE must contain at least one literal in CANDIDATE_LOW_LITERALS.
HARD_LOW_LITERALS = (
    "panic",
    "fatal",
    "oom",
    "out ",
    "out\t",
    "deadlock",
    "http",
    "status",
    "doctor",
    "verify-audit-trail",
)
HARD_CASE_LITERALS = ("Killed",)
CANDIDATE_LOW_LITERALS = (
    "warn",
    "err",
    "retr",
    "timeout",
    "timed",
    "lag",
    "slow",
    "backoff",
    "back-off",
)

# Linear normalization patterns for building cluster signature keys.
ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?\b")
TIME_ONLY_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?\b")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IPV6_RE = re.compile(r"\[[0-9a-fA-F:]{2,45}\](?::\d{1,5})?")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
DURATION_RE = re.compile(r"\b\d{1,12}(?:\.\d{1,6})?[ \t]{0,2}(?:ns|us|µs|ms|secs?|mins?|hrs?|s|m|h)\b", re.I)
HEX_HASH_RE = re.compile(r"\b(?:0x[0-9a-fA-F]+|(?=[0-9a-fA-F]{0,64}\d)[0-9a-fA-F]{8,})\b")
PORT_COLON_RE = re.compile(r":\d{2,5}\b")
PORT_WORD_RE = re.compile(r"\b(port[=: \t]{1,4})\d+\b", re.I)
NUMBER_RE = re.compile(r"\b\d+\b")
WS_RE = re.compile(r"\s+")

USAGE_LINE = (
    "SOAK-TRIAGE: files=0 lines=0 hard_errors=0 clusters=0 flagged=0 saved_bytes=0 "
    "(usage: jev_soak_triage.py <log-file-or-dir> [--top 8] [--max-clusters 20] [--format toon|json] [--self-test])"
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
        return None, None, "unsupported file type"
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
        return None, None, "unsupported file type"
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


def _drop_leading_token(text):
    """Drop a leading partial non-whitespace token after a mid-file seek with no newline."""
    i = 0
    n = len(text)
    while i < n and not text[i].isspace():
        i += 1
    if i >= n:
        return ""
    return jev_ci_class.REDACTED + text[i:]


def _read_bounded_fd(fd, info):
    """Read tail up to MAX_FILE_BYTES from an already-verified regular file fd and redact once."""
    try:
        file_size = info.st_size
        start = max(0, file_size - MAX_FILE_BYTES)
        if start:
            os.lseek(fd, start, os.SEEK_SET)
        chunks = []
        to_read = MAX_FILE_BYTES + 1
        got = 0
        while got < to_read:
            chunk = os.read(fd, min(to_read - got, 1 << 18))
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
    except OSError:
        return None
    raw_bytes = b"".join(chunks)
    grew_past_cap = len(raw_bytes) > MAX_FILE_BYTES
    if grew_past_cap:
        raw_bytes = raw_bytes[:MAX_FILE_BYTES]
    bytes_read = len(raw_bytes)
    if not raw_bytes:
        return [], file_size, 0

    ends_with_newline = (not grew_past_cap) and raw_bytes.endswith(b"\n")
    had_newline = b"\n" in raw_bytes
    if start > 0 and had_newline:
        raw_bytes = raw_bytes.split(b"\n", 1)[1]
    if not raw_bytes:
        return [], file_size, bytes_read

    text = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    if start > 0 and not had_newline:
        text = _drop_leading_token(text)
        if not text:
            return [], file_size, bytes_read

    # Redact ONCE for the entire file buffer; drop trailing partial token when no trailing newline.
    limit = max(len(text) * 5 + 1024, MAX_FILE_BYTES * 2)
    redacted_text = jev_ci_class.redact_then_cut(text, limit, cut_at_end=not ends_with_newline)
    if redacted_text == jev_ci_class.REDACTION_FAILED:
        return [jev_ci_class.REDACTION_FAILED], file_size, bytes_read
    lines = redacted_text.split("\n")
    if ends_with_newline and lines and lines[-1] == "":
        lines.pop()
    return lines, file_size, bytes_read


def read_bounded_file(path, dir_fd=None):
    """Open regular non-symlink file safely and read/redact at most MAX_FILE_BYTES (tail).

    Returns (redacted_lines, file_size_bytes, bytes_read) or None if refused/unreadable.
    """
    fd, fst, err = _safe_open_reg(path, dir_fd=dir_fd)
    if err or fd is None:
        return None
    try:
        return _read_bounded_fd(fd, fst)
    finally:
        os.close(fd)


def collect_files(target):
    """Collect up to MAX_FILES regular non-symlink files using safe dir_fd traversal.

    Returns (paths, refused_reason, skipped_symlinks, capped).
    """
    path = pathlib.Path(target)
    try:
        st = os.lstat(path)
    except OSError:
        return [], "path unreadable", 0, False
    if stat.S_ISLNK(st.st_mode):
        return [], "symlink refused", 1, False
    if stat.S_ISREG(st.st_mode):
        fd, _, err = _safe_open_reg(path)
        if err or fd is None:
            return [], err or "open refused", 0, False
        os.close(fd)
        return [path], "", 0, False
    if not stat.S_ISDIR(st.st_mode):
        return [], "unsupported file type", 0, False

    root_dfd, _, err = _safe_open_dir(path)
    if err or root_dfd is None:
        return [], err or "open refused", 1 if "symlink" in err else 0, False

    files = []
    skipped_symlinks = 0
    capped = False

    def _walk(dfd, current_path, depth):
        nonlocal skipped_symlinks, capped
        if depth > MAX_DIR_DEPTH:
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
                if pathlib.Path(name).suffix.lower() in BINARY_SUFFIXES:
                    continue
                if len(files) >= MAX_FILES:
                    capped = True
                    continue
                fd, _, ferr = _safe_open_reg(name, dir_fd=dfd)
                if ferr or fd is None:
                    if "symlink" in ferr:
                        skipped_symlinks += 1
                    continue
                os.close(fd)
                files.append(current_path / name)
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
    return files, "", skipped_symlinks, capped


def _load_target_files(target):
    """Safely open and read up to MAX_FILES log files directly via dir_fd (zero TOCTOU).

    Returns (loaded_entries, refused_reason, skipped_symlinks, capped) where each entry is
    (rel_name, lines, file_size).
    """
    path = pathlib.Path(target)
    try:
        st = os.lstat(path)
    except OSError:
        return [], "path unreadable", 0, False
    if stat.S_ISLNK(st.st_mode):
        return [], "symlink refused", 1, False
    if stat.S_ISREG(st.st_mode):
        loaded = read_bounded_file(path)
        if loaded is None:
            return [], "open refused", 0, False
        lines, file_size, _ = loaded
        return [(path.name, lines, file_size)], "", 0, False
    if not stat.S_ISDIR(st.st_mode):
        return [], "unsupported file type", 0, False

    root_dfd, _, err = _safe_open_dir(path)
    if err or root_dfd is None:
        return [], err or "open refused", 1 if "symlink" in err else 0, False

    entries = []
    skipped_symlinks = 0
    capped = False

    def _walk(dfd, current_path, rel_prefix, depth):
        nonlocal skipped_symlinks, capped
        if depth > MAX_DIR_DEPTH:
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
                if pathlib.Path(name).suffix.lower() in BINARY_SUFFIXES:
                    continue
                if len(entries) >= MAX_FILES:
                    capped = True
                    continue
                loaded = read_bounded_file(name, dir_fd=dfd)
                if loaded is None:
                    continue
                lines, file_size, _ = loaded
                rel_name = (rel_prefix + "/" + name) if rel_prefix else name
                entries.append((rel_name, lines, file_size))
        for name in subdirs:
            child_dfd, _, derr = _safe_open_dir(name, dir_fd=dfd)
            if derr or child_dfd is None:
                if "symlink" in derr:
                    skipped_symlinks += 1
                continue
            try:
                next_rel = (rel_prefix + "/" + name) if rel_prefix else name
                _walk(child_dfd, current_path / name, next_rel, depth + 1)
            finally:
                os.close(child_dfd)

    try:
        _walk(root_dfd, path, "", 0)
    finally:
        os.close(root_dfd)
    return entries, "", skipped_symlinks, capped


def normalize_line(redacted_line):
    """Build a normalized cluster signature from an already-redacted log line."""
    text = redacted_line
    if ":" in text:
        if "-" in text:
            text = ISO_TS_RE.sub("<TS>", text)
        if ":" in text:
            text = TIME_ONLY_RE.sub("<TIME>", text)
    if "-" in text:
        text = UUID_RE.sub("<UUID>", text)
    if "[" in text:
        text = IPV6_RE.sub("<IP>", text)
    if "." in text:
        text = IPV4_RE.sub("<IP>", text)
    text = DURATION_RE.sub("<DUR>", text)
    text = HEX_HASH_RE.sub("<HEX>", text)
    if "port" in text.lower():
        text = PORT_WORD_RE.sub(r"\1<PORT>", text)
    if ":" in text:
        text = PORT_COLON_RE.sub(":<PORT>", text)
    text = NUMBER_RE.sub("<N>", text)
    text = " ".join(text.split())
    return jev_ci_class.cut_redacted(text, SIGNATURE_CHARS)


def detect_hard_error(line):
    """Return hard-error kind name if line matches a deterministic hard error (strictly O(N)), else None."""
    for kind, pattern in HARD_ERROR_PATTERNS:
        if pattern.search(line):
            return kind
    m_doc = DOCTOR_RE.search(line)
    if m_doc is not None and FAIL_RE.search(line, m_doc.end()) is not None:
        return "doctor_fail"
    m_aud = AUDIT_RE.search(line)
    if m_aud is not None and FAIL_RE.search(line, m_aud.end()) is not None:
        return "audit_fail"
    return None


def parse_score(answer, max_level=SCORE_MAX):
    """Return (score_float, confidence_or_None) for a TypeSafe score answer, or (None, None) if malformed."""
    if not isinstance(answer, dict):
        return None, None
    raw = answer.get("expected_score")
    if raw is None:
        raw = answer.get("score")
    if (
        isinstance(raw, bool)
        or not isinstance(raw, (int, float))
        or not math.isfinite(raw)
        or not (0.0 <= raw <= max_level)
    ):
        return None, None
    conf = _safe_answer_confidence(answer)
    if "confidence" in answer and answer["confidence"] is not None and conf is None:
        return None, None
    probs = answer.get("probabilities")
    if isinstance(probs, dict) and probs and conf is None:
        return None, None
    return float(raw), conf


def _find_hit_lines(haystack, literals, starts):
    """Return set of line indices containing at least one literal via C-level str.find."""
    hits = set()
    for lit in literals:
        pos = haystack.find(lit)
        while pos != -1:
            idx = bisect.bisect_right(starts, pos) - 1
            hits.add(idx)
            pos = haystack.find(lit, starts[idx + 1])
    return hits


def _scan_loaded_entries(loaded_entries):
    """Run deterministic hard-error pass and clustering on already-redacted file entries."""
    total_files = 0
    total_lines = 0
    total_raw_bytes = 0
    hard_error_total = 0
    hard_error_counts = collections.Counter()
    hard_error_samples = []
    seen_hard_kinds = set()
    cluster_map = {}

    for rel_name, safe_lines, file_size in loaded_entries:
        total_files += 1
        total_raw_bytes += file_size
        total_lines += len(safe_lines)
        if not safe_lines:
            continue
        node_label = jev_ci_class.redact_then_cut(rel_name, 80)

        joined = "\n".join(safe_lines)
        if joined.isascii() and joined.count("\n") == len(safe_lines) - 1:
            starts = [0]
            starts.extend(itertools.accumulate(len(ln) + 1 for ln in safe_lines))
            low = joined.lower()
            hard_indices = sorted(
                _find_hit_lines(low, HARD_LOW_LITERALS, starts)
                | _find_hit_lines(joined, HARD_CASE_LITERALS, starts)
            )
            cand_indices = sorted(_find_hit_lines(low, CANDIDATE_LOW_LITERALS, starts))
        else:
            all_idx = range(len(safe_lines))
            hard_indices = all_idx
            cand_indices = all_idx

        for idx in hard_indices:
            redacted = safe_lines[idx]
            if not redacted.strip():
                continue
            hard_kind = detect_hard_error(redacted)
            if hard_kind is not None:
                hard_error_total += 1
                hard_error_counts[hard_kind] += 1
                sample = jev_ci_class.cut_redacted(redacted, SAMPLE_CHARS)
                if hard_kind not in seen_hard_kinds:
                    seen_hard_kinds.add(hard_kind)
                    if len(hard_error_samples) < MAX_HARD_ERROR_SAMPLES:
                        hard_error_samples.append({"kind": hard_kind, "file": node_label, "sample": sample})
                    else:
                        kind_tally = collections.Counter(s["kind"] for s in hard_error_samples)
                        for ridx in range(len(hard_error_samples) - 1, -1, -1):
                            if kind_tally[hard_error_samples[ridx]["kind"]] > 1:
                                hard_error_samples[ridx] = {"kind": hard_kind, "file": node_label, "sample": sample}
                                break
                elif len(hard_error_samples) < MAX_HARD_ERROR_SAMPLES:
                    hard_error_samples.append({"kind": hard_kind, "file": node_label, "sample": sample})

        for idx in cand_indices:
            redacted = safe_lines[idx]
            if not redacted.strip():
                continue
            if CLUSTER_CANDIDATE_RE.search(redacted):
                sig = normalize_line(redacted)
                entry = cluster_map.get(sig)
                if entry is None:
                    cluster_map[sig] = {
                        "signature": sig,
                        "count": 1,
                        "nodes": {node_label},
                        "sample": jev_ci_class.cut_redacted(redacted, SAMPLE_CHARS),
                    }
                else:
                    entry["count"] += 1
                    entry["nodes"].add(node_label)

    clusters = []
    for entry in cluster_map.values():
        nodes = sorted(entry["nodes"])
        clusters.append({
            "signature": entry["signature"],
            "count": entry["count"],
            "node_count": len(nodes),
            "files": nodes[:5],
            "sample": entry["sample"],
        })
    clusters.sort(key=lambda c: (-c["node_count"], -c["count"], c["signature"]))
    return {
        "files": total_files,
        "lines": total_lines,
        "total_raw_bytes": total_raw_bytes,
        "hard_error_total": hard_error_total,
        "hard_error_counts": dict(hard_error_counts.most_common()),
        "hard_error_samples": hard_error_samples,
        "clusters": clusters,
    }


def scan_logs(files, base_path):
    """Scan log files, run whole-buffer redaction, deterministic hard-error pass, and clustering."""
    base = pathlib.Path(base_path)
    loaded_entries = []
    for path in files:
        loaded = read_bounded_file(path)
        if loaded is None:
            continue
        lines, file_size, _ = loaded
        try:
            rel_name = str(path.relative_to(base)) if base.is_dir() else path.name
        except ValueError:
            rel_name = path.name
        loaded_entries.append((rel_name, lines, file_size))
    return _scan_loaded_entries(loaded_entries)


def _build_batch_payload(batch):
    state_clusters = {}
    questions = {}
    for cid, item in batch:
        state_clusters[cid] = {
            "count": item["count"],
            "node_count": item["node_count"],
            "signature": item["signature"],
            "sample": item["sample"],
        }
        questions["sev_" + cid] = {
            "type": "choice",
            "instructions": (
                "Classify the operational severity of log cluster `clusters.%s` from a multi-node soak test "
                "(considering its message, count, and node_count)." % cid
            ),
            "criteria": dict(SEVERITY_CRITERIA),
        }
        questions["anom_" + cid] = {
            "type": "score",
            "instructions": (
                "Score how anomalous and concerning log cluster `clusters.%s` is in a long-running soak test." % cid
            ),
            "criteria": list(ANOMALY_CRITERIA),
        }
    return {"clusters": state_clusters}, questions


def classify_clusters(selected, saved_bytes_hint):
    """Run batched Jev classification on selected clusters. Never raises; falls back safely."""
    if not selected:
        return [], "deterministic", 0

    tagged = [("c%d" % (i + 1), dict(c)) for i, c in enumerate(selected)]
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

    enriched = []
    confident_count = 0
    below_floor_count = 0
    for cid, item in tagged:
        sev_ans = answers_all.get("sev_" + cid)
        anom_ans = answers_all.get("anom_" + cid)
        sev_choice = sev_ans.get("choice") if isinstance(sev_ans, dict) else None
        sev_conf = _safe_answer_confidence(sev_ans, choice=sev_choice)
        anom_raw, anom_conf = parse_score(anom_ans, SCORE_MAX)

        if (
            not jev_failed
            and sev_choice in SEVERITIES
            and sev_conf is not None
            and sev_conf >= jev.CONFIDENCE_FLOOR
            and anom_raw is not None
        ):
            confident_count += 1
            anomaly = round(anom_raw / SCORE_MAX, jev.CONFIDENCE_DIGITS)
            conf_rounded = round(sev_conf, jev.CONFIDENCE_DIGITS)
            flagged = (
                sev_choice in ("critical_drift", "degraded")
                or (anom_conf is not None and anom_conf >= jev.CONFIDENCE_FLOOR and anomaly >= 0.5)
            )
            enriched.append({
                "id": cid,
                "severity": sev_choice,
                "anomaly": anomaly,
                "confidence": conf_rounded,
                "count": item["count"],
                "node_count": item["node_count"],
                "flagged": flagged,
                "signature": item["signature"],
                "sample": item["sample"],
            })
        else:
            below_floor_count += 1
            anomaly = round(anom_raw / SCORE_MAX, jev.CONFIDENCE_DIGITS) if anom_raw is not None else None
            enriched.append({
                "id": cid,
                "severity": "fallback",
                "anomaly": anomaly,
                "confidence": round(sev_conf, jev.CONFIDENCE_DIGITS) if sev_conf is not None else 0.0,
                "count": item["count"],
                "node_count": item["node_count"],
                "flagged": True,
                "signature": item["signature"],
                "sample": item["sample"],
            })

    if jev_failed or confident_count == 0:
        source = "fallback"
        enriched.sort(key=lambda c: (-c["node_count"], -c["count"], c["signature"]))
    else:
        source = "jev" if below_floor_count == 0 else "jev+fallback"
        enriched.sort(
            key=lambda c: (
                -SEVERITY_RANK.get(c["severity"], 0),
                -(c["anomaly"] if c["anomaly"] is not None else 0.0),
                -c["node_count"],
                -c["count"],
                c["signature"],
            )
        )
    return enriched, source, below_floor_count


def _estimate_kept_bytes(scan, top):
    hard_bytes = sum(len(s["sample"].encode("utf-8")) + 40 for s in scan["hard_error_samples"])
    cluster_bytes = sum(
        len(c["signature"].encode("utf-8")) + len(c["sample"].encode("utf-8")) + 60
        for c in scan["clusters"][:top]
    )
    return 120 + hard_bytes + cluster_bytes


def _make_header(files, lines, hard_errors, clusters_total, flagged, saved_bytes):
    return (
        "SOAK-TRIAGE: files=%d lines=%d hard_errors=%d clusters=%d flagged=%d saved_bytes=%d"
        % (files, lines, hard_errors, clusters_total, flagged, saved_bytes)
    )


def run_triage(target, top=DEFAULT_TOP, max_clusters=DEFAULT_MAX_CLUSTERS):
    """Run full soak triage and return a structured result dict. Never raises."""
    top = min(max(int(top), 1), MAX_TOP)
    max_clusters = min(max(int(max_clusters), 1), HARD_MAX_CLUSTERS)

    loaded_entries, refused_reason, skipped_symlinks, files_capped = _load_target_files(target)
    if refused_reason:
        header = _make_header(0, 0, 0, 0, 0, 0)
        return {
            "header": header,
            "files": 0,
            "lines": 0,
            "hard_errors_count": 0,
            "hard_error_counts": {},
            "hard_errors": [],
            "clusters_total": 0,
            "flagged": 0,
            "saved_bytes": 0,
            "source": "refused",
            "reason": refused_reason,
            "skipped_symlinks": skipped_symlinks,
            "clusters": [],
        }

    scan = _scan_loaded_entries(loaded_entries)
    selected = scan["clusters"][:max_clusters]
    est_kept = _estimate_kept_bytes(scan, top)
    est_saved = max(0, scan["total_raw_bytes"] - est_kept)

    ranked, source, below_floor = classify_clusters(selected, est_saved)
    shown_clusters = ranked[:top]
    if source == "fallback":
        flagged_count = len(shown_clusters)
    else:
        flagged_count = sum(1 for c in ranked if c["flagged"])

    result = {
        "header": "",
        "files": scan["files"],
        "lines": scan["lines"],
        "hard_errors_count": scan["hard_error_total"],
        "hard_error_counts": scan["hard_error_counts"],
        "hard_errors": scan["hard_error_samples"],
        "clusters_total": len(scan["clusters"]),
        "flagged": flagged_count,
        "saved_bytes": 0,
        "source": source,
        "below_floor": below_floor,
        "skipped_symlinks": skipped_symlinks,
        "files_capped": files_capped,
        "clusters": shown_clusters,
    }
    payload_bytes = len(json.dumps({
        "hard_errors": result["hard_errors"],
        "clusters": result["clusters"],
    }).encode("utf-8"))
    hdr0 = _make_header(
        result["files"], result["lines"], result["hard_errors_count"],
        result["clusters_total"], result["flagged"], 0,
    )
    saved = max(0, scan["total_raw_bytes"] - (payload_bytes + len(hdr0.encode("utf-8"))))
    hdr = _make_header(
        result["files"], result["lines"], result["hard_errors_count"],
        result["clusters_total"], result["flagged"], saved,
    )
    saved = max(0, scan["total_raw_bytes"] - (payload_bytes + len(hdr.encode("utf-8"))))
    result["saved_bytes"] = saved
    result["header"] = _make_header(
        result["files"], result["lines"], result["hard_errors_count"],
        result["clusters_total"], result["flagged"], saved,
    )
    return result


def format_output(result, fmt):
    if fmt == toon.FORMAT_JSON:
        return json.dumps(result)
    body = {
        "source": result["source"],
    }
    if result.get("reason"):
        body["reason"] = result["reason"]
    if result.get("skipped_symlinks"):
        body["skipped_symlinks"] = result["skipped_symlinks"]
    if result["hard_error_counts"]:
        body["hard_error_counts"] = result["hard_error_counts"]
    if result["hard_errors"]:
        body["hard_errors"] = result["hard_errors"]
    if result["clusters"]:
        body["clusters"] = [
            {
                "id": c["id"],
                "severity": c["severity"],
                "anomaly": c["anomaly"],
                "confidence": c["confidence"],
                "count": c["count"],
                "node_count": c["node_count"],
                "flagged": c["flagged"],
                "sample": c["sample"],
            }
            for c in result["clusters"]
        ]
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

    # 1. Hard-error detection (including broadened HTTP 5xx and linear doctor/audit FAIL)
    check(detect_hard_error("2026-12-31T00:00:01Z thread 'main' panicked at src/lib.rs:42") == "panic")
    check(detect_hard_error("HTTP 503 Service Unavailable") == "http_5xx")
    check(detect_hard_error("HTTP/1.1 503 Service Unavailable") == "http_5xx")
    check(detect_hard_error("HTTP/2 500 Internal Server Error") == "http_5xx")
    check(detect_hard_error("http_status=502 bad gateway") == "http_5xx")
    check(detect_hard_error('{"status": 503, "msg": "overload"}') == "http_5xx")
    check(detect_hard_error("doctor check FAIL on pg") == "doctor_fail")
    check(detect_hard_error("verify-audit-trail hash chain FAIL") == "audit_fail")
    check(detect_hard_error("ERROR: DEADLOCK detected in pg transaction") == "deadlock")
    check(detect_hard_error("worker pool deadlocked waiting for mutex") == "deadlock")
    check(detect_hard_error("WARN normal retry") is None)
    checks.append("hard_error_pass")

    # 2. Normalization collapses timestamps, UUIDs, IPs, durations, numbers
    a = normalize_line("2026-12-31T01:02:03Z WARN peer 10.0.0.1:8080 req 550e8400-e29b-41d4-a716-446655440000 retry in 250ms attempt 1")
    b = normalize_line("2026-12-31T09:08:07Z WARN peer 10.0.0.9:9090 req 11111111-2222-3333-4444-555555555555 retry in 980ms attempt 4")
    check(a == b, "normalization mismatch: %r != %r" % (a, b))
    checks.append("normalization")

    # 3. Secret redaction before cut
    secret_line = "WARN postgres://admin:SuperSecret99@db.local/app github_pat_1234567890abcdef sk-ant-abcdefghijklmnopqrstuvwx"
    redacted = jev_ci_class.redact_then_cut(secret_line, SAMPLE_CHARS)
    check("SuperSecret99" not in redacted)
    check("github_pat_" not in redacted)
    check("sk-ant-" not in redacted)
    checks.append("redaction")

    # 4. Score parsing & NaN/out-of-range confidence guards
    val, conf = parse_score({"score": 3, "expected_score": 3.2, "confidence": 0.85})
    check(val == 3.2 and conf == 0.85)
    check(parse_score({"score": float("nan"), "confidence": 0.9}) == (None, None))
    check(parse_score({"score": 3, "confidence": float("nan")}) == (None, None))
    check(_safe_answer_confidence({"choice": "degraded", "confidence": float("inf")}) is None)
    check(_safe_answer_confidence({"choice": "degraded", "probabilities": {"degraded": 0.91}}, "degraded") == 0.91)
    checks.append("score_and_confidence")

    msg = "SELF-TEST: PASS (%d assertions)" % assertions
    payload = {"script": "jev_soak_triage.py", "ok": True, "assertions": assertions, "checks": checks, "message": msg}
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
    parser.add_argument("target", nargs="?")
    parser.add_argument("--top", type=int, default=DEFAULT_TOP)
    parser.add_argument("--max-clusters", type=int, default=DEFAULT_MAX_CLUSTERS)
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
                print(json.dumps({"script": "jev_soak_triage.py", "ok": False, "error": msg}))
            else:
                print(msg)
            return EXIT_FAIL

    try:
        if not opts.target:
            print(USAGE_LINE if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": USAGE_LINE, "error": "missing target"}))
            return EXIT_OK
        result = run_triage(opts.target, top=opts.top, max_clusters=opts.max_clusters)
        print(format_output(result, fmt))
    except Exception:
        line = _make_header(0, 0, 0, 0, 0, 0)
        print(line if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": line, "error": "internal"}))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
