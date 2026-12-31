#!/usr/bin/env python3
"""jev_logcut.py <log-file | run-id> --question "<what failed>" [--top 3] [--context 20] -- print only the log lines that matter.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

The primary token saver: a frontier model reads at most MAX_OUTPUT_LINES lines of a CI or build log instead of the whole file.
Prints a header, then the best windows in log order, each with 1-based line numbers within the analysed tail:
  LOGCUT: source=jev|fallback windows=<n> kept=<k>
(`skipped_bytes=<n>` is appended when the log was longer than MAX_LOG_BYTES and only its tail was read.)

How (docs.typesafe.ai: concepts/how-to-build-with-system-one, api/errors): control stays in code. The last MAX_LOG_BYTES
are split into fixed windows of --context lines; a deterministic pre-filter keeps the most failure-looking windows;
Jev answers ONE Noul per window ("does `windows.<id>` show the root cause of `question`?"), batched in at most
MAX_QUESTIONS_PER_CALL per call and MAX_CALLS calls; the top-k by p(yes) are kept in code. A 400 max_tokens_exceeded
halves the batch and retries once; 429/529 back off (jev.call_with_backoff); anything else falls back deterministically
to lines matching error/FAILED/panicked/error[E plus the last FALLBACK_TAIL_LINES lines.
Secrets: private-key blocks are redacted over the WHOLE tail (jev_ci_class.redact_key_material, fail closed, before windows
exist) so a key longer than one window or cut by the tail never reaches Jev or stdout; every printed line and every line
and window sent is shortened only by jev_ci_class.redact_then_cut: redact the uncut text, cut, drop any straddling token.
A printed line is at most PRINT_LINE_CHARS + len(REDACTED) characters after its `n: ` prefix.
Set `REPO=owner/name` when fetching a GitHub Actions run-id.
Usage log: the call record carries saved_bytes (log bytes read minus the most the output can hold), which jev_usage.py
turns into estimated frontier-model tokens avoided.
FAIL-SAFE: exit 0 always; unreadable input prints `LOGCUT: unavailable (...)`. A run-id is fetched with
`gh run view <id> --log-failed` into a disk-backed scratch file under $TMPDIR (else the usage-log directory) and removed afterwards.
"""
import argparse
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile

import jev
import jev_ci_class
import toon

EXIT_OK = 0
MAX_LOG_BYTES = 4 * 1024 * 1024
MAX_OUTPUT_LINES = 150
MAX_QUESTIONS_PER_CALL = 64  # capped at 64 for predictable latency and payload size
MAX_CALLS = 2
MAX_CANDIDATE_WINDOWS = MAX_QUESTIONS_PER_CALL * MAX_CALLS
DEFAULT_TOP = 3
DEFAULT_CONTEXT = 20
MIN_CONTEXT, MAX_CONTEXT = 5, 100
MAX_TOP = 10
SEND_LINE_CHARS = 200
PRINT_LINE_CHARS = 300
SEND_WINDOW_CHARS = 1500
FALLBACK_TAIL_LINES = 40
FALLBACK_MATCH_BUDGET = 100
GH_LOG_TIMEOUT_SECS = 120
RUN_ID_RE = re.compile(r"\d+\Z")
SOURCE_JEV, SOURCE_FALLBACK = "jev", "fallback"
FALLBACK_RE = re.compile(
    r"error|FAILED|panicked|error\[E|Status:\s*FAILURE|Failed Checks:|unwinding assertion|"
    r"Concrete playback|sorryAx|declaration uses 'sorry'|disallowed axiom|unsolved goals",
    re.I,
)
PREFILTER_RE = re.compile(
    r"error|FAILED|panicked|fatal|assertion|exception|traceback|timed out|segfault|killed|"
    r"exit code [1-9]|aborting|could not compile|unresolved|mismatch|denied|"
    r"Status:\s*FAILURE|Failed Checks:|unwinding assertion|Concrete playback|"
    r"sorryAx|declaration uses 'sorry'|disallowed axiom|unsolved goals",
    re.I,
)
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")
PREFILTER_KEYWORD_WEIGHT = 1
PREFILTER_HIT_WEIGHT = 5
TOKENS_EXCEEDED_SPLIT = 2
QUESTION_TEXT = ("Does `windows.%s` show the root cause of the failure described in `question`? "
                 "Answer yes only for lines that show the failing step or its error, not for routine progress output.")


def read_tail(fd):
    """(lines, skipped_bytes) from an open regular file: the last MAX_LOG_BYTES split on newlines; partial first line dropped."""
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise OSError("not a regular file")
    size = info.st_size
    start = max(0, size - MAX_LOG_BYTES)
    os.lseek(fd, start, os.SEEK_SET)
    chunks, remaining = [], size - start
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    raw = b"".join(chunks).split(b"\n")
    if start:
        raw = raw[1:]  # first line was cut mid-way
    if raw and raw[-1] == b"":
        raw.pop()
    return [line.decode("utf-8", errors="replace").rstrip("\r") for line in raw], start


def make_windows(lines, context):
    """[(first_line_no, last_line_no)] fixed windows over 1-based line numbers."""
    return [(a, min(a + context - 1, len(lines))) for a in range(1, len(lines) + 1, context)]


def window_text(lines, window, chars):
    """Redacted text of one window: each line redacted then cut to SEND_LINE_CHARS, joined window redacted then cut
    to `chars` (jev_ci_class.redact_then_cut both times) so a token straddling any cut is dropped."""
    first, last = window
    text = "\n".join(jev_ci_class.redact_then_cut(line, SEND_LINE_CHARS) for line in lines[first - 1:last])
    return jev_ci_class.redact_then_cut(text, chars)


def prefilter(lines, windows, question):
    """Most failure-looking windows (at most MAX_CANDIDATE_WINDOWS), in log order. Linear in log size."""
    keywords = {t.lower() for t in TOKEN_RE.findall(question)}
    scored = []
    for index, (first, last) in enumerate(windows):
        hits = keyword_hits = 0
        for line in lines[first - 1:last]:
            if PREFILTER_RE.search(line):
                hits += 1
            if keywords:
                lowered = line.lower()
                keyword_hits += sum(1 for k in keywords if k in lowered)
        scored.append((hits * PREFILTER_HIT_WEIGHT + keyword_hits * PREFILTER_KEYWORD_WEIGHT, index))
    best = sorted(scored, key=lambda item: (-item[0], -item[1]))[:MAX_CANDIDATE_WINDOWS]
    return sorted(index for _, index in best)


def score_batch(texts, question, saved_bytes=None):
    """{id: p(yes)} for one batch of {id: redacted window text}; raises jev.JevError on failure."""
    state = {"question": question, "windows": texts}
    questions = {key: {"type": "noul", "instructions": QUESTION_TEXT % key} for key in texts}
    answers = jev.call_with_backoff(state, questions, timeout=jev.LOGCUT_TIMEOUT_SECS, tag="logcut", saved_bytes=saved_bytes)
    out = {}
    for key in texts:
        p = jev.noul_probability(answers.get(key)) if isinstance(answers, dict) else None
        if p is None:
            raise jev.JevError("malformed noul answer")
        out[key] = p
    return out


def score_windows(texts, question, per_call, saved_bytes=None):
    """Score every window within the call budget; on max_tokens_exceeded halve the batch once. Raises jev.JevError.

    When multiple batches (> 1, up to MAX_CALLS) are needed, dispatches them concurrently with a bounded thread pool,
    collects results in deterministic batch index order, and attributes saved_bytes to batch 0 only."""
    ids = list(texts)
    if not ids:
        return {}
    if per_call <= 0:
        raise jev.JevError("invalid batch size")
    batches = [ids[i:i + per_call] for i in range(0, len(ids), per_call)]
    if len(batches) > MAX_CALLS:
        raise jev.JevError("call budget exhausted")

    def _score_one_batch(batch_ids, batch_saved_bytes):
        try:
            return score_batch({k: texts[k] for k in batch_ids}, question, batch_saved_bytes)
        except jev.JevError as exc:
            if not jev.tokens_exceeded(exc) or len(batch_ids) <= 1:
                raise
            mid = (len(batch_ids) + TOKENS_EXCEEDED_SPLIT - 1) // TOKENS_EXCEEDED_SPLIT
            first_half = batch_ids[:mid]
            second_half = batch_ids[mid:]
            merged = {}
            merged.update(score_batch({k: texts[k] for k in first_half}, question, batch_saved_bytes))
            if second_half:
                merged.update(score_batch({k: texts[k] for k in second_half}, question, None))
            return merged

    if len(batches) == 1:
        return _score_one_batch(batches[0], saved_bytes)

    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(batches), 4)) as pool:
        futures = [
            pool.submit(_score_one_batch, batch, saved_bytes if i == 0 else None)
            for i, batch in enumerate(batches)
        ]
        batch_results = [fut.result() for fut in futures]
    scores = {}
    for result in batch_results:
        scores.update(result)
    return scores


def segments(numbers):
    """Group sorted 1-based line numbers into [(first, last)] runs of consecutive numbers."""
    out = []
    for n in numbers:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return [tuple(s) for s in out]


def render(lines, segs, header):
    """Header plus the segments, each as a `--- lines a-b` marker and `n: text` lines; capped at MAX_OUTPUT_LINES."""
    out = [header]
    for first, last in segs:
        out.append("--- lines %d-%d" % (first, last))
        out.extend("%d: %s" % (n, jev_ci_class.redact_then_cut(lines[n - 1], PRINT_LINE_CHARS).rstrip("\n"))
                   for n in range(first, last + 1))
    return out[:MAX_OUTPUT_LINES]


def fallback_numbers(lines):
    """Line numbers of the last FALLBACK_MATCH_BUDGET matches (shrunk until output fits) plus the tail lines."""
    tail = set(range(max(1, len(lines) - FALLBACK_TAIL_LINES + 1), len(lines) + 1))
    matches = [n for n, line in enumerate(lines, 1) if FALLBACK_RE.search(line)]
    budget = FALLBACK_MATCH_BUDGET
    while True:
        chosen = sorted(tail | set(matches[-budget:] if budget else []))
        segs = segments(chosen)
        if 1 + len(chosen) + len(segs) <= MAX_OUTPUT_LINES or budget == 0:
            return segs
        budget = max(0, budget - 10)


def saved_bytes(lines, skipped):
    """Bytes of log a frontier model did not have to read: analysed tail plus skipped head, minus max output size."""
    total = skipped + sum(len(line) + 1 for line in lines)
    return max(0, total - MAX_OUTPUT_LINES * PRINT_LINE_CHARS)


def cut(lines, skipped, question, top, context):
    """Printed lines for an in-memory log. Key material is redacted over the WHOLE tail first, before any window exists."""
    lines = jev_ci_class.redact_key_material(lines)
    windows = make_windows(lines, context)
    suffix = " skipped_bytes=%d" % skipped if skipped else ""
    if not lines:
        return ["LOGCUT: unavailable (empty log)"]
    source, segs = SOURCE_FALLBACK, None
    candidates = prefilter(lines, windows, question)
    texts = {str(i): window_text(lines, windows[i], SEND_WINDOW_CHARS) for i in candidates}
    try:
        scores = score_windows(texts, jev_ci_class.redact(question), MAX_QUESTIONS_PER_CALL, saved_bytes(lines, skipped))
        ranked = sorted(scores, key=lambda key: (-scores[key], -int(key)))
        room = max(1, (MAX_OUTPUT_LINES - 1) // (context + 1))
        kept = sorted(int(key) for key in ranked[:min(top, room)])
        segs = [windows[i] for i in kept]
        source = SOURCE_JEV
    except jev.JevError:
        pass
    if segs is None:
        segs = fallback_numbers(lines)
    header = "LOGCUT: source=%s windows=%d kept=%d%s" % (source, len(windows), len(segs), suffix)
    return render(lines, segs, header)


def fetch_run_log(run_id, repo):
    """Path of a disk-backed scratch file holding `gh run view <id> --log-failed`, or None; caller deletes it."""
    if not repo:
        return None
    scratch_dir = pathlib.Path(os.environ.get("TMPDIR") or jev.usage_log_path().parent).expanduser()
    try:
        scratch_dir.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(prefix="logcut-", suffix=".log", dir=str(scratch_dir))
    except OSError:
        return None
    try:
        with os.fdopen(handle, "wb") as sink:
            done = subprocess.run(["gh", "run", "view", run_id, "-R", repo, "--log-failed"], stdout=sink,
                                  stderr=subprocess.DEVNULL, check=False, timeout=GH_LOG_TIMEOUT_SECS)
        if done.returncode == 0:
            return name
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        os.unlink(name)
    except OSError:
        pass
    return None


def run(source, question, top, context, repo):
    """Output lines for a log file or a run id; never raises."""
    scratch = None
    path = pathlib.Path(source)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        try:
            fd = os.open(path, flags)
        except OSError:
            if not RUN_ID_RE.match(source):
                return ["LOGCUT: unavailable (no log)"]
            scratch = fetch_run_log(source, repo)
            if scratch is None:
                return ["LOGCUT: unavailable (gh)"]
            try:
                fd = os.open(scratch, flags)
            except OSError:
                return ["LOGCUT: unavailable (no log)"]
        try:
            lines, skipped = read_tail(fd)
        except OSError:
            return ["LOGCUT: unavailable (no log)"]
        finally:
            os.close(fd)
        return cut(lines, skipped, question, top, context)
    finally:
        if scratch:
            try:
                os.unlink(scratch)
            except OSError:
                pass


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        fmt, args = toon.pop_format_flag(raw)
    except toon.ToonError:
        fmt, args = toon.DEFAULT_FORMAT, []
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, exit_on_error=False)
    parser.add_argument("source")
    parser.add_argument("--question", default="the failure")
    parser.add_argument("--top", type=int, default=DEFAULT_TOP)
    parser.add_argument("--context", type=int, default=DEFAULT_CONTEXT)
    try:
        opts = parser.parse_args(args)
        top = min(max(opts.top, 1), MAX_TOP)
        context = min(max(opts.context, MIN_CONTEXT), MAX_CONTEXT)
        out = run(opts.source, opts.question, top, context, os.environ.get(jev.REPO_ENV, jev.DEFAULT_REPO))
    except (argparse.ArgumentError, SystemExit):
        out = ["LOGCUT: unavailable (usage: jev_logcut.py <log-file|run-id> --question \"...\" [--top N] [--context N])"]
    except Exception:  # fail-safe: never a traceback
        out = ["LOGCUT: unavailable (error)"]
    print("\n".join(out) if fmt == toon.DEFAULT_FORMAT else toon.render({"lines": out}, fmt))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
