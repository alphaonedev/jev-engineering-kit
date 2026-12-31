#!/usr/bin/env python3
"""jev_doc_drift.py --facts <fact-sheet.md> <doc-file-or-dir> [--min-score 0.8] [--max-chunks 20] [--format toon|json] [--self-test]

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Semantic prose-drift sweep across HTML/MD/TXT docs, agent-skills, runbooks, or draft release pages
against a compact Shipped Capabilities Fact Sheet.
1. Refuses symlinks and FIFOs (lstat + O_NOFOLLOW | O_NONBLOCK + fstat dev/ino), walks dirs via
   dir_fd (O_DIRECTORY | O_NOFOLLOW), caps fact sheet at 16 KiB, caps per-doc read at 256 KiB,
   max 250 files, walking only .md/.html/.htm/.txt.
2. Strips HTML tags cleanly via stdlib html.parser.HTMLParser ignoring <script>, <style>, <svg>,
   <noscript> contents, then re-runs key-material + pattern redaction after entity decoding.
3. Splits prose into chunks (<= 900 chars) with file path + line/section reference, deterministically
   pre-filtering (including section headings) to chunks with claim/limitation/version/benchmark
   signals OR high lexical overlap with the fact sheet; capped at --max-chunks (max 24).
4. Sends batched Jev calls (up to 6 chunks/call, tag="doc-drift", passing accurate saved_bytes)
   asking per chunk: contra_<id> (noul), ret_<id> (noul), bench_<id> (noul), drift_<id> (score 0..4 -> 0..1).
5. Outputs ONLY flagged chunks where drift_score >= min_score OR contra >= 0.80 OR ret >= 0.80 OR
   bench >= 0.80, with header: DOC-DRIFT: files=<F> chunks=<C> flagged=<K> saved_bytes=<B>.
   Exit 0 always in operational mode.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import html as html_lib
from html.parser import HTMLParser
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
TAG = "doc-drift"
TIMEOUT_SECS = 25.0
MAX_FACTS_BYTES = 16 * 1024
MAX_DOC_BYTES = 256 * 1024
MAX_FILES = 250
MAX_DIR_DEPTH = 32
DOC_SUFFIXES = frozenset({".md", ".html", ".htm", ".txt"})
HTML_SUFFIXES = frozenset({".html", ".htm"})
SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", "target"})

MAX_CHUNK_CHARS = 900
DEFAULT_MIN_SCORE = 0.8
DEFAULT_MAX_CHUNKS = 20
HARD_MAX_CHUNKS = 24
BATCH_SIZE = 6
MAX_BATCH_WORKERS = 4
SCORE_MAX = 4
NOUL_FLOOR = 0.80
EXCERPT_CHARS = 260
TOKENS_EXCEEDED_SPLIT = 2

SKIP_HTML_TAGS = frozenset({"script", "style", "svg", "noscript"})
BLOCK_HTML_TAGS = frozenset({
    "p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6",
    "tr", "td", "th", "br", "hr", "section", "article",
    "header", "footer", "blockquote", "pre", "dt", "dd", "figcaption",
})
HEADING_HTML_TAGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})

DRIFT_CRITERIA = [
    "0: fully consistent with the shipped capabilities fact sheet, no drift",
    "1: minor wording imprecision with no factual discrepancy",
    "2: potentially stale phrasing or unconfirmed minor detail",
    "3: clear retired limitation, unverified benchmark/percentage, or partial contradiction",
    "4: direct contradiction of shipped capabilities or materially false claim",
]

# All regexes audited for strictly linear O(N) time (no nested/overlapping quantifiers).
SIGNAL_RE = re.compile(
    r"(?:"
    r"\b501\b|\bplanned\b|\bnot[ \t]+supported\b|\bunsupported\b|\bsqlite-only\b|"
    r"\bfuture\b|\broadmap\b|\blimitation(?:s)?\b|\bnot[ \t]+yet\b|\bcoming[ \t]+soon\b|"
    r"\bbenchmark(?:s|ed|ing)?\b|%|\bonly\b|\bv1\.0\b|\bv1\.1\b|\bpqc\b|"
    r"\bpost-quantum\b|\bskill(?:s)?\b|\ba2a\b|\bfencing\b|\bidempotency\b"
    r")",
    re.I,
)

SIGNAL_LOW_RE = re.compile(
    r"\b501\b|\bplanned\b|\bnot[ \t]+supported\b|\bunsupported\b|\bsqlite-only\b|"
    r"\bfuture\b|\broadmap\b|\blimitation(?:s)?\b|\bnot[ \t]+yet\b|\bcoming[ \t]+soon\b|"
    r"\bbenchmark(?:s|ed|ing)?\b|%|\bonly\b|\bv1\.0\b|\bv1\.1\b|\bpqc\b|"
    r"\bpost-quantum\b|\bskill(?:s)?\b|\ba2a\b|\bfencing\b|\bidempotency\b"
)

# Linear non-backtracking Markdown heading regex; trailing '#' and whitespace stripped in Python.
MD_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(.+)$")
WORD_RE = re.compile(r"[a-z0-9][a-z0-9_-]{3,}", re.I)
WORD_LOW_RE = re.compile(r"[a-z0-9][a-z0-9_-]{3,}")
WS_RE = re.compile(r"[ \t]+")
STOPWORDS = frozenset({
    "this", "that", "with", "from", "have", "will", "into", "when", "where", "which",
    "their", "there", "these", "those", "about", "after", "before", "between", "under",
    "above", "below", "through", "should", "would", "could", "using", "used", "also",
    "more", "most", "some", "such", "than", "then", "them", "they", "been", "being",
    "does", "done", "each", "every", "both", "other", "over", "same", "very", "just",
    "what", "your", "ours", "ourselves", "http", "https", "true", "false", "none",
})

USAGE_LINE = (
    "DOC-DRIFT: files=0 chunks=0 flagged=0 saved_bytes=0 "
    "(usage: jev_doc_drift.py --facts <fact-sheet.md> <doc-file-or-dir> "
    "[--min-score 0.8] [--max-chunks 20] [--format toon|json] [--self-test])"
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


def _safe_noul_prob(answer):
    """Return finite p(yes) in [0.0, 1.0] for a noul answer, or None if malformed/NaN."""
    if not isinstance(answer, dict):
        return None
    p = _safe_unit_float(answer.get("noul"))
    if p is None:
        return None
    if "confidence" in answer and answer["confidence"] is not None:
        if _safe_unit_float(answer["confidence"]) is None:
            return None
    return p


def _safe_noul_answer(answer):
    """Return (p_yes, confidence) in [0.0, 1.0] for a noul answer, or (None, None) if malformed/NaN."""
    p = _safe_noul_prob(answer)
    if p is None:
        return None, None
    prob_conf = max(p, 1.0 - p)
    if "confidence" in answer and answer["confidence"] is not None:
        exp_conf = _safe_unit_float(answer["confidence"])
        if exp_conf is None:
            return None, None
        return p, min(prob_conf, exp_conf)
    return p, prob_conf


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
        return None, None, "unreadable"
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


class _HtmlProseParser(HTMLParser):
    """Strip HTML tags cleanly while ignoring script/style/svg/noscript and tracking headings + line numbers."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.heading_depth = 0
        self.heading_buf = []
        self.current_section = ""
        self.buf = []
        self.buf_start_line = 1
        self.blocks = []

    def _flush(self):
        text = WS_RE.sub(" ", "".join(self.buf)).strip()
        self.buf = []
        if text:
            self.blocks.append((self.buf_start_line, self.current_section, text))

    def handle_starttag(self, tag, attrs):
        del attrs
        low = tag.lower()
        if low in SKIP_HTML_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth > 0:
            return
        if low == "redacted":
            # Preserve literal <redacted> markers inserted by pre-HTML redaction.
            if not self.buf:
                self.buf_start_line = self.getpos()[0]
            if self.heading_depth > 0:
                self.heading_buf.append(jev_ci_class.REDACTED)
            self.buf.append(jev_ci_class.REDACTED)
            return
        if low in BLOCK_HTML_TAGS:
            self._flush()
        if low in HEADING_HTML_TAGS:
            self.heading_depth += 1
            self.heading_buf = []

    def handle_endtag(self, tag):
        low = tag.lower()
        if low in SKIP_HTML_TAGS:
            if self.skip_depth > 0:
                self.skip_depth -= 1
            return
        if self.skip_depth > 0:
            return
        if low in HEADING_HTML_TAGS and self.heading_depth > 0:
            self.heading_depth -= 1
            heading = WS_RE.sub(" ", "".join(self.heading_buf)).strip()
            self.heading_buf = []
            if heading:
                # Keep full heading (NO raw [:120] slice before redaction!).
                self.current_section = heading
        if low in BLOCK_HTML_TAGS:
            self._flush()

    def handle_data(self, data):
        if self.skip_depth > 0 or not data:
            return
        if not self.buf:
            self.buf_start_line = self.getpos()[0]
        if self.heading_depth > 0:
            self.heading_buf.append(data)
        self.buf.append(data)

    def finish(self):
        self._flush()
        return self.blocks


def strip_html_blocks(html_text):
    """Extract [(line_no, section, text)] prose blocks from HTML, dropping script/style/svg/noscript."""
    parser = _HtmlProseParser()
    parser.feed(html_text)
    parser.close()
    return parser.finish()


def read_bounded_text(path, max_bytes, dir_fd=None):
    """Open regular non-symlink file safely, read max_bytes + 1 to detect truncation,
    and run redact_then_cut(..., cut_at_end=truncated) BEFORE returning.

    Returns (redacted_text, file_size_bytes, refused_reason).
    """
    fd, info, err = _safe_open_reg(path, dir_fd=dir_fd)
    if err or fd is None:
        return None, 0, err or "open refused"
    try:
        file_size = info.st_size
        chunks = []
        to_read = max_bytes + 1
        got = 0
        while got < to_read:
            chunk = os.read(fd, min(to_read - got, 1 << 16))
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
    except OSError:
        return None, 0, "read error"
    finally:
        os.close(fd)

    raw = b"".join(chunks)
    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
    decoded = raw.decode("utf-8", errors="replace")
    limit = max(len(decoded) * 5 + 1024, max_bytes * 2)
    safe_text = jev_ci_class.redact_then_cut(decoded, limit, cut_at_end=truncated)
    return safe_text, file_size, ""


def collect_doc_files(target):
    """Collect up to MAX_FILES regular non-symlink doc files (.md/.html/.htm/.txt) via dir_fd.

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
        if path.suffix.lower() not in DOC_SUFFIXES:
            return [], "unsupported extension", 0, False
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
                if pathlib.Path(name).suffix.lower() not in DOC_SUFFIXES:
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


def _load_doc_entries(target):
    """Safely walk and read up to MAX_FILES doc files directly via dir_fd (zero TOCTOU).

    Returns (entries, refused_reason, skipped_symlinks, capped) where each entry is
    (rel_name, suffix, safe_text, file_size).
    """
    path = pathlib.Path(target)
    try:
        st = os.lstat(path)
    except OSError:
        return [], "path unreadable", 0, False
    if stat.S_ISLNK(st.st_mode):
        return [], "symlink refused", 1, False
    if stat.S_ISREG(st.st_mode):
        suffix = path.suffix.lower()
        if suffix not in DOC_SUFFIXES:
            return [], "unsupported extension", 0, False
        doc_text, doc_size, err = read_bounded_text(path, MAX_DOC_BYTES)
        if err or doc_text is None:
            return [], err or "open refused", 0, False
        return [(path.name, suffix, doc_text, doc_size)], "", 0, False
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
                suffix = pathlib.Path(name).suffix.lower()
                if suffix not in DOC_SUFFIXES:
                    continue
                if len(entries) >= MAX_FILES:
                    capped = True
                    continue
                doc_text, doc_size, ferr = read_bounded_text(name, MAX_DOC_BYTES, dir_fd=dfd)
                if ferr or doc_text is None:
                    if "symlink" in ferr:
                        skipped_symlinks += 1
                    continue
                rel_name = (rel_prefix + "/" + name) if rel_prefix else name
                entries.append((rel_name, suffix, doc_text, doc_size))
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


def _split_text_bounded(text, limit=MAX_CHUNK_CHARS):
    """Split text cleanly into pieces of at most `limit` characters."""
    text = text.strip()
    if not text:
        return []
    if len(text) <= limit:
        return [text]
    pieces = []
    pos = 0
    n = len(text)
    while pos < n:
        end = min(pos + limit, n)
        if end < n:
            cut = text.rfind("\n", pos, end)
            if cut <= pos + limit // 3:
                cut = text.rfind(". ", pos, end)
                if cut > pos + limit // 3:
                    cut += 1
            if cut <= pos + limit // 3:
                cut = text.rfind(" ", pos, end)
            if cut > pos:
                end = cut
        piece = text[pos:end].strip()
        if piece:
            pieces.append(piece[:limit])
        pos = end
        while pos < n and text[pos].isspace():
            pos += 1
    return pieces


def chunk_markdown_or_text(text, rel_path, _already_redacted=False):
    """Split markdown/plain text into <= MAX_CHUNK_CHARS prose chunks with line/section refs."""
    if not isinstance(text, str) or text == jev_ci_class.REDACTION_FAILED:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    redacted_doc = normalized if _already_redacted else jev_ci_class.redact(normalized)
    if redacted_doc == jev_ci_class.REDACTION_FAILED:
        return []
    safe_lines = redacted_doc.split("\n")
    chunks = []
    safe_section = ""
    para_lines = []
    para_start = 1

    def flush_para(end_line):
        nonlocal para_lines
        if not para_lines:
            return
        body = "\n".join(para_lines).strip()
        para_lines = []
        if not body:
            return
        ref = "%s:L%d-L%d" % (rel_path, para_start, end_line) if end_line > para_start else "%s:L%d" % (rel_path, para_start)
        for piece in _split_text_bounded(body, MAX_CHUNK_CHARS):
            safe_piece = jev_ci_class.cut_redacted(piece, MAX_CHUNK_CHARS)
            if safe_piece == jev_ci_class.REDACTION_FAILED:
                continue
            chunks.append({
                "ref": ref,
                "section": safe_section,
                "text": safe_piece,
            })

    for lineno, line in enumerate(safe_lines, 1):
        heading = MD_HEADING_RE.match(line)
        if heading:
            flush_para(lineno - 1)
            # Heading is already redacted via whole-document pass; cut safely only when heading changes.
            raw_sec = heading.group(2).rstrip(" \t#").strip()
            if raw_sec:
                cut_sec = jev_ci_class.cut_redacted(raw_sec, 120)
                safe_section = "" if cut_sec == jev_ci_class.REDACTION_FAILED else cut_sec
            else:
                safe_section = ""
            para_start = lineno
            para_lines = [line]
            continue
        if not line.strip():
            flush_para(lineno - 1)
            continue
        if not para_lines:
            para_start = lineno
        para_lines.append(line)
    flush_para(len(safe_lines))
    return chunks


def _redact_string_list_once(items):
    """Redact a list of strings in a single whole-document redact() call preserving item boundaries."""
    if not items:
        return []
    flat_lines = []
    counts = []
    for item in items:
        lines = item.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        counts.append(len(lines))
        flat_lines.extend(lines)
    redacted_all = jev_ci_class.redact("\n".join(flat_lines))
    if redacted_all == jev_ci_class.REDACTION_FAILED:
        return None
    out_lines = redacted_all.split("\n")
    if len(out_lines) != len(flat_lines):
        return None
    out = []
    pos = 0
    for cnt in counts:
        out.append("\n".join(out_lines[pos:pos + cnt]))
        pos += cnt
    return out


def chunk_html(text, rel_path, _already_redacted=False):
    """Strip HTML, decode entities, re-run key-material + secret redaction once, and chunk cleanly."""
    if not isinstance(text, str) or text == jev_ci_class.REDACTION_FAILED:
        return []
    if _already_redacted:
        html_src = text
    else:
        pre_lines = jev_ci_class.redact_key_material(text.splitlines())
        if any(ln == jev_ci_class.REDACTION_FAILED for ln in pre_lines):
            return []
        html_src = "\n".join(pre_lines)
    blocks = strip_html_blocks(html_src)
    if not blocks:
        return []

    # Unescape any remaining entities and redact whole document ONCE (both key-material and patterns).
    decoded_bodies = [html_lib.unescape(body) for _, _, body in blocks]
    redacted_bodies = _redact_string_list_once(decoded_bodies)
    if redacted_bodies is None:
        return []

    unique_raw_secs = []
    seen_secs = set()
    for _, sec, _ in blocks:
        if sec and sec not in seen_secs:
            seen_secs.add(sec)
            unique_raw_secs.append(sec)
    sec_map = {"": ""}
    if unique_raw_secs:
        decoded_secs = [html_lib.unescape(s) for s in unique_raw_secs]
        redacted_secs = _redact_string_list_once(decoded_secs)
        if redacted_secs is None:
            return []
        for raw_s, red_s in zip(unique_raw_secs, redacted_secs):
            cut_s = jev_ci_class.cut_redacted(red_s, 120)
            sec_map[raw_s] = "" if cut_s == jev_ci_class.REDACTION_FAILED else cut_s

    chunks = []
    for (lineno, raw_sec, _), redacted_body in zip(blocks, redacted_bodies):
        if redacted_body == jev_ci_class.REDACTION_FAILED:
            continue
        safe_section = sec_map.get(raw_sec, "")
        ref = "%s:L%d" % (rel_path, lineno)
        for piece in _split_text_bounded(redacted_body, MAX_CHUNK_CHARS):
            safe_piece = jev_ci_class.cut_redacted(piece, MAX_CHUNK_CHARS)
            if safe_piece == jev_ci_class.REDACTION_FAILED:
                continue
            chunks.append({
                "ref": ref,
                "section": safe_section,
                "text": safe_piece,
            })
    return chunks


def salient_tokens(text):
    return set(WORD_LOW_RE.findall(text.lower())) - STOPWORDS


def prefilter_chunks(chunks, facts_text, max_chunks):
    """Select up to max_chunks chunks containing drift signals or high lexical overlap with facts.

    Matches both chunk["section"] (heading) and chunk["text"] against signals and fact tokens.
    """
    fact_tokens = salient_tokens(facts_text)
    candidates = []
    findall_signal = SIGNAL_LOW_RE.findall
    findall_word = WORD_LOW_RE.findall
    stopwords = STOPWORDS
    for idx, chunk in enumerate(chunks):
        section = chunk.get("section") or ""
        combined = (section + " " + chunk["text"]).strip() if section else chunk["text"]
        low = combined.lower()
        signal_hits = len(findall_signal(low))
        c_tokens = set(findall_word(low)) - stopwords
        overlap = len(c_tokens & fact_tokens) if fact_tokens else 0
        overlap_ratio = (overlap / max(1, len(c_tokens))) if c_tokens else 0.0
        high_overlap = overlap >= 4 or (overlap >= 3 and overlap_ratio >= 0.15)
        if signal_hits > 0 or high_overlap:
            score = signal_hits * 3 + overlap
            candidates.append((score, signal_hits, overlap, idx, chunk))
    candidates.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3]))
    kept = candidates[:min(max_chunks, HARD_MAX_CHUNKS)]
    kept.sort(key=lambda item: item[3])
    return [item[4] for item in kept]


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


def _build_batch_payload(facts_text, batch):
    chunk_map = {}
    questions = {}
    for cid, chunk in batch:
        chunk_map[cid] = {
            "ref": chunk["ref"],
            "section": chunk["section"],
            "text": chunk["text"],
        }
        # Strictly opaque sequential IDs k1..kN in questions (never interpolate untrusted filenames/headings).
        questions["contra_" + cid] = {
            "type": "noul",
            "instructions": (
                "Does documentation chunk `chunks.%s` directly contradict any shipped capability, "
                "default, or fact in `facts`?" % cid
            ),
        }
        questions["ret_" + cid] = {
            "type": "noul",
            "instructions": (
                "Does documentation chunk `chunks.%s` describe a retired limitation, planned item, "
                "501/unsupported claim, or 'not yet supported' behavior that `facts` states is already shipped?" % cid
            ),
        }
        questions["bench_" + cid] = {
            "type": "noul",
            "instructions": (
                "Does documentation chunk `chunks.%s` make an unverified benchmark claim, performance number, "
                "or numeric percentage claim not supported by `facts`?" % cid
            ),
        }
        questions["drift_" + cid] = {
            "type": "score",
            "instructions": (
                "How severely does documentation chunk `chunks.%s` drift from or contradict `facts`?" % cid
            ),
            "criteria": list(DRIFT_CRITERIA),
        }
    state = {"facts": facts_text, "chunks": chunk_map}
    return state, questions


def evaluate_chunks(facts_text, candidates, min_score, saved_bytes_hint):
    """Evaluate candidate chunks via batched Jev calls. Never raises; fail-safe on unavailable/malformed."""
    if not candidates:
        return [], "deterministic", []

    tagged = [("k%d" % (i + 1), c) for i, c in enumerate(candidates)]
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
                state, questions = _build_batch_payload(facts_text, sub_batch)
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

    if jev_failed:
        fallback = [
            {
                "ref": c["ref"],
                "section": c["section"],
                "excerpt": jev_ci_class.redact_then_cut(c["text"], EXCERPT_CHARS),
            }
            for _, c in tagged[:8]
        ]
        return [], "fallback", fallback

    flagged = []
    malformed = 0
    for cid, chunk in tagged:
        contra, contra_conf = _safe_noul_answer(answers_all.get("contra_" + cid))
        ret, ret_conf = _safe_noul_answer(answers_all.get("ret_" + cid))
        bench, bench_conf = _safe_noul_answer(answers_all.get("bench_" + cid))
        drift_raw, drift_conf = parse_score(answers_all.get("drift_" + cid), SCORE_MAX)
        if contra is None or ret is None or bench is None or drift_raw is None:
            malformed += 1
            flagged.append({
                "ref": chunk["ref"],
                "section": chunk["section"],
                "drift_score": None,
                "contra": None,
                "ret": None,
                "bench": None,
                "confidence": None,
                "reasons": "malformed_fail_closed",
                "excerpt": jev_ci_class.redact_then_cut(chunk["text"], EXCERPT_CHARS),
            })
            continue
        confs = (contra_conf, ret_conf, bench_conf, drift_conf)
        min_conf = min(confs) if all(c is not None for c in confs) else None
        drift_score = round(drift_raw / SCORE_MAX, jev.CONFIDENCE_DIGITS)
        reasons = []
        if contra >= NOUL_FLOOR:
            reasons.append("contradiction")
        if ret >= NOUL_FLOOR:
            reasons.append("retired_limitation")
        if bench >= NOUL_FLOOR:
            reasons.append("unverified_benchmark")
        if drift_score >= min_score:
            reasons.append("drift_score")
        if min_conf is None or min_conf < jev.CONFIDENCE_FLOOR:
            reasons.append("low_confidence")
        if reasons:
            flagged.append({
                "ref": chunk["ref"],
                "section": chunk["section"],
                "drift_score": drift_score,
                "contra": round(contra, jev.CONFIDENCE_DIGITS),
                "ret": round(ret, jev.CONFIDENCE_DIGITS),
                "bench": round(bench, jev.CONFIDENCE_DIGITS),
                "confidence": round(min_conf, jev.CONFIDENCE_DIGITS) if min_conf is not None else None,
                "reasons": ",".join(reasons),
                "excerpt": jev_ci_class.redact_then_cut(chunk["text"], EXCERPT_CHARS),
            })

    if malformed == len(tagged):
        fallback = [
            {
                "ref": c["ref"],
                "section": c["section"],
                "excerpt": jev_ci_class.redact_then_cut(c["text"], EXCERPT_CHARS),
            }
            for _, c in tagged[:8]
        ]
        return [], "fallback", fallback

    flagged.sort(
        key=lambda item: (
            -(item["drift_score"] if item["drift_score"] is not None else -1.0),
            -max(
                item["contra"] if item["contra"] is not None else -1.0,
                item["ret"] if item["ret"] is not None else -1.0,
                item["bench"] if item["bench"] is not None else -1.0,
            ),
            item["ref"],
        )
    )
    return flagged, ("jev" if malformed == 0 else "fallback"), []


def _make_header(files, chunks, flagged, saved_bytes):
    return "DOC-DRIFT: files=%d chunks=%d flagged=%d saved_bytes=%d" % (
        files, chunks, flagged, saved_bytes,
    )


def _error_result(source, reason, skipped_symlinks=0):
    res = {
        "header": _make_header(0, 0, 0, 0),
        "files": 0,
        "chunks": 0,
        "candidates": 0,
        "flagged": 0,
        "saved_bytes": 0,
        "source": source,
        "reason": reason,
        "flagged_chunks": [],
    }
    if skipped_symlinks:
        res["skipped_symlinks"] = skipped_symlinks
    return res


def run_sweep(facts_path, target, min_score=DEFAULT_MIN_SCORE, max_chunks=DEFAULT_MAX_CHUNKS):
    """Run full doc-drift sweep and return structured dict. Never raises."""
    raw_min = float(min_score)
    min_score = DEFAULT_MIN_SCORE if not math.isfinite(raw_min) else min(max(raw_min, 0.0), 1.0)
    max_chunks = min(max(int(max_chunks), 1), HARD_MAX_CHUNKS)

    if not facts_path or not str(facts_path).strip():
        return _error_result("unavailable", "unavailable (invalid_facts)")

    facts_safe, _, facts_err = read_bounded_text(facts_path, MAX_FACTS_BYTES)
    if facts_err or facts_safe is None:
        return _error_result("refused", "facts " + (facts_err or "unreadable"))

    if facts_safe == jev_ci_class.REDACTION_FAILED:
        return _error_result("unavailable", "unavailable (redaction)")
    if not facts_safe.strip():
        return _error_result("unavailable", "unavailable (invalid_facts)")

    doc_entries, doc_err, skipped_symlinks, files_capped = _load_doc_entries(target)
    if doc_err:
        return _error_result("refused", doc_err, skipped_symlinks=skipped_symlinks)

    all_chunks = []
    total_files = 0
    total_raw_bytes = 0
    for rel, suffix, doc_text, doc_size in doc_entries:
        total_files += 1
        total_raw_bytes += doc_size
        rel_safe = jev_ci_class.redact_then_cut(rel, 120)
        if suffix in HTML_SUFFIXES:
            all_chunks.extend(chunk_html(doc_text, rel_safe, _already_redacted=True))
        else:
            all_chunks.extend(chunk_markdown_or_text(doc_text, rel_safe, _already_redacted=True))

    candidates = prefilter_chunks(all_chunks, facts_safe, max_chunks)
    est_kept = 120 + sum(min(len(c["text"].encode("utf-8")), EXCERPT_CHARS) + 80 for c in candidates[:6])
    est_saved = max(0, total_raw_bytes - est_kept)

    flagged, source, fallback_candidates = evaluate_chunks(facts_safe, candidates, min_score, est_saved)
    kept_payload = flagged if flagged else fallback_candidates
    payload_bytes = len(json.dumps(kept_payload).encode("utf-8"))

    hdr0 = _make_header(total_files, len(all_chunks), len(flagged), 0)
    saved = max(0, total_raw_bytes - (payload_bytes + len(hdr0.encode("utf-8"))))
    hdr = _make_header(total_files, len(all_chunks), len(flagged), saved)
    saved = max(0, total_raw_bytes - (payload_bytes + len(hdr.encode("utf-8"))))
    header = _make_header(total_files, len(all_chunks), len(flagged), saved)

    result = {
        "header": header,
        "files": total_files,
        "chunks": len(all_chunks),
        "candidates": len(candidates),
        "flagged": len(flagged),
        "saved_bytes": saved,
        "source": source,
        "skipped_symlinks": skipped_symlinks,
        "files_capped": files_capped,
        "flagged_chunks": flagged,
    }
    if fallback_candidates:
        result["fallback_candidates"] = fallback_candidates
    return result


def format_output(result, fmt):
    if fmt == toon.FORMAT_JSON:
        return json.dumps(result)
    body = {"source": result["source"]}
    if result.get("reason"):
        body["reason"] = result["reason"]
    if result.get("skipped_symlinks"):
        body["skipped_symlinks"] = result["skipped_symlinks"]
    if result["flagged_chunks"]:
        body["flagged_chunks"] = result["flagged_chunks"]
    elif result.get("fallback_candidates"):
        body["fallback_candidates"] = result["fallback_candidates"]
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

    # 1. HTML script/style/svg/noscript stripping + entity-encoded secret redaction
    html = (
        "<html><head><style>.x{color:red}</style><script>var secret='leak';</script></head>"
        "<body><h1>Capabilities</h1><svg><text>svg-noise</text></svg>"
        "<noscript>enable js</noscript>"
        "<p>PostgreSQL is not supported yet (501 planned). Key &#65;KIAIOSFODNN7EXAMPLE</p></body></html>"
    )
    blocks = strip_html_blocks(html)
    joined = " ".join(b[2] for b in blocks)
    check("PostgreSQL is not supported yet" in joined)
    check("color:red" not in joined)
    check("secret" not in joined)
    check("svg-noise" not in joined)
    check("enable js" not in joined)
    checks.append("html_strip")

    # 2. Chunking, HTML entity secret redaction & prefilter (including section heading)
    chunks = chunk_html(html, "page.html")
    check(len(chunks) >= 1)
    check(all(len(c["text"]) <= MAX_CHUNK_CHARS + len(jev_ci_class.REDACTED) for c in chunks))
    check(all("AKIAIOSFODNN7EXAMPLE" not in c["text"] for c in chunks))
    kept = prefilter_chunks(chunks, "PostgreSQL backend ships in v1.1 with PQC and A2A.", 10)
    check(len(kept) >= 1)
    sec_only = [{"ref": "a.md:L1", "section": "Retired sqlite-only limitation", "text": "Plain prose."}]
    check(len(prefilter_chunks(sec_only, "PostgreSQL backend ships.", 10)) == 1)
    checks.append("chunk_and_prefilter")

    # 3. Secret redaction (including heading > 120 chars)
    secret_doc = (
        "# " + ("Heading " * 16) + "AKIAIOSFODNN7EXAMPLE\n"
        "Token github_pat_1234567890abcdef and postgres://u:MyPass123@host/db\n"
    )
    sec_chunks = chunk_markdown_or_text(secret_doc, "doc.md")
    check(all("MyPass123" not in c["text"] and "github_pat_" not in c["text"] for c in sec_chunks))
    check(all("AKIA" not in c["section"] and "AKIA" not in c["text"] for c in sec_chunks))
    checks.append("redaction")

    # 4. NaN / out-of-range confidence & noul guards
    check(_safe_noul_prob({"noul": float("nan")}) is None)
    check(_safe_noul_prob({"noul": 1.5}) is None)
    check(_safe_noul_answer({"noul": 0.10}) == (0.10, 0.90))
    check(_safe_noul_answer({"noul": 0.55}) == (0.55, 0.55))
    check(parse_score({"score": 3, "confidence": float("nan")}) == (None, None))
    checks.append("confidence_guards")

    msg = "SELF-TEST: PASS (%d assertions)" % assertions
    payload = {"script": "jev_doc_drift.py", "ok": True, "assertions": assertions, "checks": checks, "message": msg}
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
    parser.add_argument("--facts", default=None)
    parser.add_argument("target", nargs="?")
    parser.add_argument("--min-score", type=float, default=DEFAULT_MIN_SCORE)
    parser.add_argument("--max-chunks", type=int, default=DEFAULT_MAX_CHUNKS)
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
                print(json.dumps({"script": "jev_doc_drift.py", "ok": False, "error": msg}))
            else:
                print(msg)
            return EXIT_FAIL

    try:
        if opts.facts is None or not opts.target:
            print(USAGE_LINE if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": USAGE_LINE, "error": "usage"}))
            return EXIT_OK
        result = run_sweep(opts.facts, opts.target, min_score=opts.min_score, max_chunks=opts.max_chunks)
        print(format_output(result, fmt))
    except Exception:
        line = _make_header(0, 0, 0, 0)
        print(line if fmt == toon.DEFAULT_FORMAT else json.dumps({"header": line, "error": "internal"}))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
