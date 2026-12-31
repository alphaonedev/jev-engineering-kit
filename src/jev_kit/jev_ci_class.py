#!/usr/bin/env python3
"""jev_ci_class.py <gh-run-id | log-file> -- classify a CI failure with one Jev call.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Prints one line: CI-CLASS: <compile-error|test-red|gate-red|infra-flake|timeout|unknown> p=<prob> <file|run=ID>
(`--format json` wraps that line as {"line": ...} for machines; the default toon prints it as is.)
FAIL-SAFE: any Jev/gh problem prints `CI-CLASS: unknown (...)` and exits 0. The log tail is trimmed to
160 lines and secret-looking key=value pairs are redacted before anything leaves the host; private-key blocks are redacted
over the whole tail (redact_key_material, shared with jev_logcut). Every redaction pattern is linear in the line length
(ReDoS-free), a line cut at MAX_LINE_CHARS loses the token the cut went through, and an exception inside redaction yields
REDACTION_FAILED for the whole text, never the raw text. Every Jev helper that shortens text it prints or sends calls
redact_then_cut: redact the uncut text, cut, then drop any token straddling the cut boundary; no helper slices first.
"""
import bisect
import itertools
import math
import os
import pathlib
import re
import stat
import sys

import jev
import toon

EXIT_OK = 0
LOG_TAIL_LINES = 160
REDACTED = "<redacted>"
LOG_SUFFIXES = (".log", ".txt", ".out")
MAX_LOG_BYTES = 2_000_000
RUN_ID_RE = re.compile(r"\d+\Z")
KEY_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
KEY_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
KEY_BODY_SHORT_RE = re.compile(r"[A-Za-z0-9+/]{4,}={0,2}")  # short last line of a body, only trusted right before an END line
KEY_RUN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}")  # a base64 run anywhere in a line
KEY_RUN_MIN_CHARS = 40  # shortest run KEY_RUN_RE matches: a shorter line holds no key-body run
KEY_RUN_MAX_SLASH_RATIO = 8  # more than 1 slash per 8 chars is a path, not base64 (random base64 has about 1 per 64)
HEX_RE = re.compile(r"[0-9a-fA-F]+")  # a git sha or digest is not key material
REDACTION_FAILED = "<redacted: redaction failed>"  # whole text when redaction itself raises: fail closed, nothing readable
REDACTION_FAILED_LINE = "jev: redaction failed (%s)\n"  # stderr, once per failure: exception class name only, never text
MAX_LINE_CHARS = 4096  # longer lines are cut (output size); cut part is never shown and a token straddling the cut is dropped
# Per-line patterns; \S and [^\n] keep line boundaries intact. Every pattern is linear in line length (ReDoS-free):
# runs that can be split several ways use possessive quantifiers (`\w++`), keywords inside words use one forward lookahead,
# and the JWT pattern anchors at the run start (lookbehind) after a single lookahead verifies the remaining segments.
LINE_REDACTIONS = (
    (re.compile(r"(?i)(\bBearer\s+)\S+"), r"\1" + REDACTED),
    (re.compile(r"(?i)(\bAuthorization\s*[:=]\s*(?:Basic|Token|Digest)\s+)\S+"), r"\1" + REDACTED),
    (re.compile(r"(?i)([\"']?\b(?:\w++[ -]){0,3}(?=\w*?(?:token|key|secret|password|passwd|pwd|auth|credential))\w++"
                r"(?:[ -]\w++){0,3}[\"']?+\s*+[:=]\s*+[\"']?+)[^\s\"',}]+"), r"\1" + REDACTED),
    (re.compile(r"(?i)(--(?:password|passwd|token|secret|api[-_]?key|auth\w*+|credential\w*+)(?:=|\s+))\S+"), r"\1" + REDACTED),
    (re.compile(r"(?:(?<=\s)|^)(-p)\S+"), r"\1" + REDACTED),
    (re.compile(r"\bxox[abpors]-[A-Za-z0-9-]{10,}"), REDACTED),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}"), REDACTED),
    (re.compile(r"(?<![\w-])(?=[\w-]++\.eyJ[\w-]++\.[\w-])([\w-]*?)\beyJ[\w-]++\.eyJ[\w-]++\.[\w-]+"), r"\1" + REDACTED),
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+(@)"), r"\1" + REDACTED + r"\2"),
    (re.compile(r"\b(?:gh[pousr]_\w{20,}|github_pat_\w+)"), REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
)
# LINE_TRIGGERS[pattern] is a fast literal pre-filter (same flags as the pattern) that every match contains, so a line
# without the trigger skips that pattern (one search per pattern over the whole text instead of one sub per pattern per
# line). No replacement creates a trigger because REDACTED contains angle brackets absent from every trigger. Any
# pattern omitted from LINE_TRIGGERS (a custom rule or test double) runs on every line.
LINE_TRIGGERS = dict(zip((pattern for pattern, _ in LINE_REDACTIONS), (
    re.compile(r"(?i)bearer"),
    re.compile(r"(?i)authorization"),
    re.compile(r"(?i)token|key|secret|password|passwd|pwd|auth|credential"),
    re.compile(r"--"),
    re.compile(r"-p"),
    re.compile(r"xox"),
    re.compile(r"sk-"),
    re.compile(r"eyJ"),
    re.compile(r"://"),
    re.compile(r"gh[pousr]_|github_pat_"),
    re.compile(r"AKIA"),
), strict=True))
# Exact ASCII literal triggers (literals_tuple, ignore_case) matching every rule in LINE_REDACTIONS 1-to-1.
# Used on ASCII inputs (joined.isascii()) for C-level substring pre-filtering (~10x faster than regex scanning).
# Any non-ASCII text or custom/unmapped pattern falls back verbatim to LINE_TRIGGERS / all lines.
LINE_LITERAL_TRIGGERS = dict(zip((pattern for pattern, _ in LINE_REDACTIONS), (
    (("bearer",), True),
    (("authorization",), True),
    (("token", "key", "secret", "password", "passwd", "pwd", "auth", "credential"), True),
    (("--",), False),
    (("-p",), False),
    (("xox",), False),
    (("sk-",), False),
    (("eyJ",), False),
    (("://",), False),
    (("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), False),
    (("AKIA",), False),
), strict=True))
ANSI_SGR_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# Deterministic formal-verification failure rules (Kani / Lean 4; #10873/#10874). Checked in strict priority order on
# ANSI-stripped, already-redacted text before any Jev LLM call; every pattern is linear-time (no nested quantifiers).
FORMAL_SORRY_AXIOM_RE = re.compile(
    r"(?:declaration uses 'sorry'|\bsorryAx\b|disallowed axiom|check_proofs:\s*forbidden\s+(?:sorry|admit|axiom|unsafe))",
    re.I,
)
FORMAL_KANI_UNWIND_RE = re.compile(
    r"(?:unwinding assertion|(?:\bkani\b|\bcbmc\b)[^\n]{0,80}(?:timed out|timeout exceeded))",
    re.I,
)
FORMAL_KANI_COUNTEREXAMPLE_RE = re.compile(
    r"(?:VERIFICATION:-\s*FAILED|Concrete playback unit test)",
    re.I,
)
FORMAL_LEAN_BUILD_RE = re.compile(
    r"(?:\.lean:\d+:\d+:\s*error:|\blake:\s*error:|error:\s*build failed[^\n]{0,80}\blean\b)",
    re.I,
)
QUESTIONS = {"cls": {"type": "choice", "instructions": "Classify the dominant cause of this failed CI job from its log tail", "criteria": {
    "compile-error": "compiler or linker error, type error, missing symbol, build syntax error",
    "test-red": "a test assertion failed or panicked; the build itself succeeded",
    "gate-red": "a repository check script (linter, clippy, fmt, static audit, docs gate) exited non-zero",
    "infra-flake": "runner, network, disk, OOM, container, package download, permission or CI infrastructure failure unrelated to the code",
    "timeout": "the job or a step was cancelled or killed for exceeding its time budget",
    "unknown": "none of the above is clear from the log"}}}


def tail_text(text):
    return "".join(text.splitlines(keepends=True)[-LOG_TAIL_LINES:])


def _payload(line):
    """The last whitespace-separated token of a line (a log prefix such as `job<TAB>step<TAB>time` is skipped)."""
    parts = line.split()
    return parts[-1] if parts else ""


def looks_like_key_body(line):
    """True when ANY base64 run of the line is a long mixed-case key-body run (not a hex digest, not a path).

    Every run is tested, not only the last token, so a body line with trailing text (`<body> (x)`) and a JSON-escaped key
    whose BEGIN was cut off (`<body>\\n<body>\\n`) are both caught without a BEGIN marker in view."""
    for match in KEY_RUN_RE.finditer(line):
        run = match.group(0)
        if HEX_RE.fullmatch(run) or run.count("/") * KEY_RUN_MAX_SLASH_RATIO > len(run):
            continue  # a digest, or a path-like run (many slashes)
        if any(c.isupper() for c in run) and any(c.islower() or c.isdigit() for c in run):
            return True
    return False


def redact_key_material(lines):
    """Fail-closed removal of private-key material from a WHOLE log tail (a list of lines); returns a list of the same length.

    Every line from a BEGIN ... PRIVATE KEY marker to its END marker (or to the end of the tail when the key is not
    terminated) becomes REDACTED; an END marker with no BEGIN means the tail was cut inside a key, so the body lines before
    it become REDACTED; any line that looks like a key body is REDACTED wherever it sits. Run this on the whole tail
    BEFORE the tail is split into windows or printed: a per-window pass cannot see a BEGIN marker in an earlier window.
    An exception inside the pass makes EVERY line REDACTION_FAILED (fail closed). A line longer than MAX_LINE_CHARS
    comes back cut AND with any straddling token dropped (drop_cut_token): a caller that cuts it shorter can never bring
    part of that token into view. Any non-str pass result becomes REDACTION_FAILED for that line."""
    try:
        out, reported = [], False
        for raw, line in zip(lines, _key_material_pass(lines), strict=True):
            if not isinstance(line, str):
                if not reported:  # one REDACTION_FAILED_LINE per call, however many lines failed
                    checked_result(line)
                    reported = True
                out.append(REDACTION_FAILED)
                continue
            if cut_splits_token(raw, MAX_LINE_CHARS) and line != REDACTED:
                line = drop_cut_token(line)
            out.append(line)
        return out
    except Exception as exc:  # fail closed: never hand back raw lines
        report_redaction_failure(exc)
        try:
            return [REDACTION_FAILED] * len(lines)
        except Exception:
            return [REDACTION_FAILED]


def _hit_lines(regex, joined, starts):
    """The indices of the lines (`starts` holds each line's offset in `joined`, then the end) where `regex` matches: one
    search per hit line, each resumed at the next line start, so the cost is linear in len(joined)."""
    hits = set()
    found = regex.search(joined)
    while found:
        index = bisect.bisect_right(starts, found.start()) - 1
        hits.add(index)
        found = regex.search(joined, starts[index + 1])
    return hits


def _line_starts(lines, separator_chars):
    starts = [0]
    starts.extend(itertools.accumulate(len(line) + separator_chars for line in lines))
    return starts


def _key_material_pass(lines):
    """Linear in total length for every input. Markers are searched once over the joined (cut) lines; a line where
    neither marker matches costs the key-body test only when it is long enough to hold a run (no marker regex matches a
    newline). The END-without-BEGIN walk-back stops where the previous walk-back stopped so each line is walked at most once."""
    cut = [line[:MAX_LINE_CHARS] for line in lines]
    joined = "\n".join(cut)
    starts = _line_starts(cut, 1)
    marked = _hit_lines(KEY_BEGIN_RE, joined, starts) | _hit_lines(KEY_END_RE, joined, starts)
    out, inside = [], False
    walked_end, walked_stop = -1, -1  # previous walk-back: index of its END line and index it stopped at
    for index, line in enumerate(cut):
        if index not in marked:
            if inside:
                out.append(REDACTED)
            elif len(line) >= KEY_RUN_MIN_CHARS and looks_like_key_body(line):
                out.append(REDACTED)
            else:
                out.append(line)
            continue
        begin = KEY_BEGIN_RE.search(line)
        if inside:
            inside = not KEY_END_RE.search(line)
            out.append(REDACTED)
        elif begin:
            inside = not KEY_END_RE.search(line, begin.end())
            out.append(REDACTED)
        elif KEY_END_RE.search(line):  # tail cut inside a key: the body before this END is key material
            back = len(out) - 1
            while back >= 0 and (out[back] == REDACTED or KEY_BODY_SHORT_RE.fullmatch(_payload(out[back]))):
                if back == walked_end:  # already walked by previous walk-back
                    back = walked_stop
                    break
                out[back] = REDACTED
                back -= 1
            walked_end, walked_stop = len(out), back
            out.append(REDACTED)
        elif looks_like_key_body(line):
            out.append(REDACTED)
        else:
            out.append(line)
    return out


def redact_patterns(text):
    """Per-line secret patterns (tokens, passwords, bearer values, URLs with credentials); line structure is preserved.

    Linear in text length with no length cut of its own. Helpers should call redact() or redact_then_cut(), which run
    the whole-text key pass before these patterns. An exception or non-str result returns REDACTION_FAILED (fail closed)."""
    try:
        clean = _patterns_pass(text)
    except Exception as exc:  # fail closed: a redactor that cannot finish emits nothing readable
        report_redaction_failure(exc)
        return REDACTION_FAILED
    return checked_result(clean)


def _patterns_pass(text):
    return "".join(_lines_patterns_pass(text.splitlines(keepends=True), ""))


def _hit_lines_literals(literals, hay, starts):
    """Line indices where any literal in `literals` occurs in `hay` via C-level str.find, linear in len(hay)."""
    hits = set()
    for lit in literals:
        pos = hay.find(lit)
        while pos != -1:
            index = bisect.bisect_right(starts, pos) - 1
            hits.add(index)
            pos = hay.find(lit, starts[index + 1])
    return hits


def _lines_patterns_pass(lines, separator):
    """Apply line patterns over a list of lines (`separator` joins them: "\\n" or "" when lines keep endings).

    Each pattern runs in LINE_REDACTIONS order on lines where its trigger occurs, preserving exact pattern semantics
    in linear time. ASCII inputs use C-level literal pre-filtering; non-ASCII or custom patterns fall back verbatim."""
    joined = separator.join(lines)
    starts = _line_starts(lines, len(separator))
    active = {}
    if joined.isascii():
        low = None
        for pattern, replacement in LINE_REDACTIONS:
            lit_entry = LINE_LITERAL_TRIGGERS.get(pattern)
            if lit_entry is not None and pattern in LINE_TRIGGERS:
                literals, ignore_case = lit_entry
                if ignore_case:
                    if low is None:
                        low = joined.lower()
                    hay = low
                else:
                    hay = joined
                hits = _hit_lines_literals(literals, hay, starts)
            else:
                trigger = LINE_TRIGGERS.get(pattern)
                hits = range(len(lines)) if trigger is None else _hit_lines(trigger, joined, starts)
            for index in hits:
                active.setdefault(index, []).append((pattern, replacement))
    else:
        for pattern, replacement in LINE_REDACTIONS:
            trigger = LINE_TRIGGERS.get(pattern)
            hits = range(len(lines)) if trigger is None else _hit_lines(trigger, joined, starts)
            for index in hits:
                active.setdefault(index, []).append((pattern, replacement))
    out = list(lines)
    for index in sorted(active):
        pieces = []
        for piece in out[index].splitlines(keepends=True):
            for pattern, replacement in active[index]:
                piece = pattern.sub(replacement, piece)
            pieces.append(piece)
        out[index] = "".join(pieces)
    return out


def drop_cut_token(line):
    """Drop the trailing non-whitespace run (a token split by a cut) and append REDACTED so the readable head of a
    credential straddling a cut boundary is never emitted. Linear: one walk back."""
    end = len(line)
    while end and not line[end - 1].isspace():
        end -= 1
    return line[:end] + REDACTED


def cut_splits_token(text, limit):
    """True when cutting `text` at `limit` characters splits a non-whitespace token."""
    return len(text) > limit and not text[limit].isspace()


def report_redaction_failure(exc):
    """Write one fixed stderr line naming only the exception class (never raw text) so redaction failures are observable.
    Never raises: a closed or broken stderr does not turn a fail-closed result into an uncaught exception."""
    try:
        sys.stderr.write(REDACTION_FAILED_LINE % type(exc).__name__)
    except Exception:
        pass


def check_text(text, what):
    """Validate that `text` is a str; raise TypeError immediately so caller type bugs fail loudly instead of silently."""
    if not isinstance(text, str):
        raise TypeError("%s: text must be str, not %s" % (what, type(text).__name__))


def redact_checked(text):
    """redact() for helpers that cache redacted text and cut it multiple times: raises TypeError for non-str input;
    returns REDACTION_FAILED if redaction raises or yields a non-str."""
    check_text(text, "redact_checked")
    try:
        clean = redact(text)
    except Exception as exc:  # fail closed
        report_redaction_failure(exc)
        return REDACTION_FAILED
    return checked_result(clean)


def checked_result(clean):
    """Return `clean` when it is a str, else report failure and return REDACTION_FAILED."""
    if isinstance(clean, str):
        return clean
    report_redaction_failure(TypeError())
    return REDACTION_FAILED


def cut_redacted(clean, limit, cut_at_end=False):
    """Slice already-redacted text to `limit` characters and drop any straddling token; `cut_at_end` also drops the
    final token (for bounded reads that ended mid-token). REDACTION_FAILED or non-str stays REDACTION_FAILED."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("cut_redacted: limit must be int, not %s" % type(limit).__name__)
    if limit < 0:
        raise ValueError("cut_redacted: limit must not be negative")
    if not isinstance(clean, str) or clean == REDACTION_FAILED:
        return REDACTION_FAILED
    try:
        if len(clean) > limit:
            head = clean[:limit]
            return drop_cut_token(head) if cut_splits_token(clean, limit) else head
        return drop_cut_token(clean) if cut_at_end else clean
    except Exception as exc:  # fail closed
        report_redaction_failure(exc)
        return REDACTION_FAILED


def redact_then_cut(text, limit, cut_at_end=False):
    """Single canonical way a helper shortens text before printing or sending: redact the WHOLE uncut text (key pass,
    line patterns, MAX_LINE_CHARS straddle drop), cut to `limit` characters, then drop any token split by the cut.
    `cut_at_end` indicates the input was already truncated mid-token by a bounded read. The result is at most
    limit + len(REDACTED) characters. Caller type/limit bugs raise TypeError/ValueError; internal redaction errors
    return REDACTION_FAILED and write one REDACTION_FAILED_LINE to stderr."""
    check_text(text, "redact_then_cut")
    cut_redacted("", limit)  # validate limit before redaction
    return cut_redacted(redact_checked(text), limit, cut_at_end)


def redact(text):
    """Remove secret-looking material before anything leaves the host: whole-text key pass, then per-line secret
    patterns, then straddling-token drop on cut lines. Any exception returns REDACTION_FAILED for the whole text."""
    try:
        raw_lines = text.split("\n")
        out = _lines_patterns_pass(_key_material_pass(raw_lines), "\n")
        for index, raw in enumerate(raw_lines):
            if cut_splits_token(raw, MAX_LINE_CHARS) and out[index] != REDACTED:
                out[index] = drop_cut_token(out[index])
        return "\n".join(out)
    except Exception as exc:  # fail closed
        report_redaction_failure(exc)
        return REDACTION_FAILED


def load_log_sized(source, repo):
    """Return (log_tail_text, tag, full_bytes); empty text when unreadable or refused.

    Local files are opened with O_NOFOLLOW | O_NONBLOCK and verified via fstat(S_ISREG) to refuse symlinks and FIFOs."""
    path = pathlib.Path(source)
    if path.suffix in LOG_SUFFIXES:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return "", "file", 0
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_LOG_BYTES:
                return "", "file", 0
            chunks, remaining = [], MAX_LOG_BYTES + 1
            while remaining > 0:
                chunk = os.read(fd, min(remaining, 1 << 16))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > MAX_LOG_BYTES:
                return "", "file", 0
            full = raw.decode("utf-8", errors="replace")
            return tail_text(full), "file", len(full.encode("utf-8", errors="replace"))
        except OSError:
            return "", "file", 0
        finally:
            os.close(fd)
    if not RUN_ID_RE.match(source) or not repo:
        return "", "file", 0
    out = jev.run_gh(["run", "view", source, "-R", repo, "--log-failed"]) or ""
    return tail_text(out), "run=" + source, len(out.encode("utf-8", errors="replace"))


def load_log(source, repo):
    """Return (log_tail_text, tag); the text is empty when no log could be read or the source is refused."""
    text, tag, _ = load_log_sized(source, repo)
    return text, tag


def classify_formal_proof(text):
    """Deterministic p=1.0 classifier for Kani/Lean 4 CI failures on already-redacted log text, or None if not formal.

    Priority: anti-gaming (`lean-sorry-or-axiom`) > Kani unwind/timeout (`kani-unwind-timeout`, checked before
    `kani-counterexample` because Kani also prints `VERIFICATION:- FAILED` on unwind failures) > Kani counterexample
    (`kani-counterexample`) > Lean 4 / Lake build failure (`lean-build-red`). Linear-time and ANSI-stripped."""
    if not text or text == REDACTION_FAILED:
        return None
    clean = ANSI_SGR_RE.sub("", text)
    if FORMAL_SORRY_AXIOM_RE.search(clean):
        return "lean-sorry-or-axiom"
    if FORMAL_KANI_UNWIND_RE.search(clean):
        return "kani-unwind-timeout"
    if FORMAL_KANI_COUNTEREXAMPLE_RE.search(clean) or ("Failed Checks:" in clean and "Status: FAILURE" in clean):
        return "kani-counterexample"
    if FORMAL_LEAN_BUILD_RE.search(clean):
        return "lean-build-red"
    return None


def run(source, repo):
    text, tag, full_bytes = load_log_sized(source, repo)
    if not text:
        return "CI-CLASS: unknown (no log)"
    # Local-only deterministic formal-proof check returns one of 4 fixed constants (zero bytes leave the host)
    # and runs before key-body redaction so long CamelCase `.lean` paths are not masked as base64.
    formal_cls = classify_formal_proof(text)
    if formal_cls:
        return "CI-CLASS: %s p=1.0 %s" % (formal_cls, tag)
    text = redact(text)
    try:
        answers = jev.call_jev(text, QUESTIONS, timeout=jev.CI_CLASS_TIMEOUT_SECS, tag="ci-class",
                               saved_bytes=full_bytes)  # one-line answer replaces reading the whole log
    except jev.JevError:
        return "CI-CLASS: unknown (jev unavailable) " + tag
    try:
        answer = answers["cls"]
        choice = answer.get("choice", "unknown")
        if choice not in QUESTIONS["cls"]["criteria"]:
            return "CI-CLASS: unknown (parse) " + tag
        conf = jev.answer_confidence(answer)
        if conf is None or not math.isfinite(conf):
            return "CI-CLASS: unknown (parse) " + tag
        prob = round(conf, jev.CONFIDENCE_DIGITS)
        return "CI-CLASS: %s p=%s %s" % (choice, prob, tag)
    except Exception:  # malformed answer: stay fail-safe
        return "CI-CLASS: unknown (parse) " + tag


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        fmt, args = toon.pop_format_flag(raw)
    except toon.ToonError:
        args = []
        fmt = toon.DEFAULT_FORMAT
    if not args:
        print("CI-CLASS: unknown (usage: jev_ci_class.py <run-id|log-file>)")
        return EXIT_OK
    try:
        line = run(args[0], os.environ.get(jev.REPO_ENV, jev.DEFAULT_REPO))
    except Exception:  # fail-safe: never a traceback
        line = "CI-CLASS: unknown (error)"
    print(line if fmt == toon.DEFAULT_FORMAT else toon.render({"line": line}, fmt))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
