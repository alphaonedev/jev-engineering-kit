#!/usr/bin/env python3
"""jev_dedup.py "<title>" [body-file] -- before filing a new issue, ask Jev whether an OPEN issue already covers it.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Prefilter: open triage/bug issues (or, when none carries those labels, ALL open issues fetched title-only) ranked by
word overlap (deterministic, top 12), then ONE Jev choice call. Prints exactly one line:
  DEDUP: none | DEDUP: none (0 candidates) | DEDUP: likely #NNNN p=<prob> ... | DEDUP: unknown (...)
(`none (0 candidates)` = the repository has no open issue to compare with; plain `none` = Jev compared and found no duplicate.)
`--format json` wraps the same line as {"line": ...} for machines; the default (toon) prints the line as is.
FAIL-SAFE: exit 0 always; the caller decides, Jev only advises. Set `REPO=owner/name` to target a GitHub repository.
"""
import json
import os
import re
import stat
import sys

import jev
import jev_ci_class
import toon

EXIT_OK = 0
USAGE_LINE = 'DEDUP: unknown (usage: jev_dedup.py "<title>" [body-file])'
LABEL_NAMES = ("bug", "triage", "found-in-testing")
ISSUE_LIMIT = "600"
BODY_BYTES = 2500
BODY_PREFILTER_CHARS = 600
BODY_STATE_CHARS = 1500
TOP_CANDIDATES = 12
MIN_WORD_LEN = 3
CRITERION_TITLE_CHARS = 140
WORD_RE = re.compile(r"[a-z0-9_]{%d,}" % MIN_WORD_LEN)
STOP_WORDS = frozenset("the a an of to in on for and or is are be with by from that this it as at not no into than then when its".split())
NONE_CRITERION = "the new finding is a different defect from every listed issue (same file or subsystem is NOT enough)"
INSTRUCTIONS = ("Decide whether the new finding duplicates one of the open issues. "
                "Only choose an issue when the defect, not just the area, is the same.")


def words(text):
    return {w for w in WORD_RE.findall(text.lower()) if w not in STOP_WORDS}


def read_body(path):
    """(body text, cut): at most BODY_BYTES bytes of a regular file (O_NOFOLLOW | O_NONBLOCK); `cut` is True when the
    read stopped mid-token (more bytes follow and the next byte is not whitespace), so the state drops that token
    after redaction."""
    if not path:
        return "", False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return "", False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "", False
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(BODY_BYTES)
            following = handle.read(1)
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return "", False
    cut = bool(following) and not following.isspace()
    text = raw.decode("utf-8", "replace")
    return (text if cut else text.rstrip("\n")), cut


def list_open(repo, fields):
    """Parsed `gh issue list --json <fields>` rows, or None when gh failed or the output is not a JSON list."""
    out = jev.run_gh(["issue", "list", "-R", repo, "--state", "open", "--limit", ISSUE_LIMIT, "--json", fields])
    if not out:
        return None
    try:
        issues = json.loads(out)
    except ValueError:
        return None
    if not isinstance(issues, list):
        return None
    return [i for i in issues if isinstance(i, dict) and "number" in i and "title" in i]


def candidate_issues(repo):
    """Open issues as (number, title) pairs: those carrying one of LABEL_NAMES; when that yields 0 rows, ALL open
    issues fetched title-only (`--json number,title`, ISSUE_LIMIT). None when gh failed, [] when no open issues."""
    labelled = list_open(repo, "number,title,labels")
    rows = [(i["number"], i["title"]) for i in labelled or []
            if any(label.get("name") in LABEL_NAMES for label in i.get("labels", []) if isinstance(label, dict))]
    if rows:
        return rows
    everything = list_open(repo, "number,title")
    if everything is None:
        return None if labelled is None else []
    return [(i["number"], i["title"]) for i in everything]


def rank(title, body, rows):
    title_words = words(title) | words(body[:BODY_PREFILTER_CHARS])
    scored = [(len(title_words & words(t)), n, t) for n, t in rows]
    scored.sort(reverse=True)
    return [r for r in scored if r[0] > 0][:TOP_CANDIDATES]


def build_questions(top):
    criteria = {"#%d" % n: "the new finding is the SAME defect as open issue #%d: %s"
                % (n, jev_ci_class.redact_then_cut(t, CRITERION_TITLE_CHARS))
                for _, n, t in top}
    criteria["none"] = NONE_CRITERION
    return {"dup": {"type": "choice", "instructions": INSTRUCTIONS, "criteria": criteria}}


def run(title, body_file, repo):
    if not repo:
        return "DEDUP: unknown (no repo configured; set REPO=owner/name)"
    body, body_cut = read_body(body_file)
    rows = candidate_issues(repo)
    if rows is None:
        return "DEDUP: unknown (no candidate list)"
    if not rows:
        return "DEDUP: none (0 candidates)"
    top = rank(title, body, rows)
    if not top:
        return "DEDUP: none (no lexical candidates)"
    state = {"new_finding": {"title": title,
                             "body": jev_ci_class.redact_then_cut(body, BODY_STATE_CHARS, cut_at_end=body_cut)},
             "open_issues": {"#%d" % n: t for _, n, t in top}}
    try:
        answers = jev.call_jev(state, build_questions(top), timeout=jev.DEDUP_TIMEOUT_SECS, tag="dedup")
    except jev.JevError:
        return "DEDUP: unknown (jev unavailable)"
    try:
        answer = answers["dup"]
        choice = answer.get("choice", "none")
        if choice not in build_questions(top)["dup"]["criteria"]:
            return "DEDUP: unknown (parse)"
        if choice == "none":
            return "DEDUP: none"
        return "DEDUP: likely %s p=%s  (verify by reading the issue before deciding)" % (choice, jev.confidence(answer, "none"))
    except Exception:  # malformed answer: stay fail-safe
        return "DEDUP: unknown (parse)"


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        fmt, args = toon.pop_format_flag(raw)
    except toon.ToonError:
        args = []
        fmt = toon.DEFAULT_FORMAT
    if not args:
        print(USAGE_LINE)
        return EXIT_OK
    body_file = args[1] if len(args) > 1 else ""
    try:
        line = run(args[0], body_file, os.environ.get(jev.REPO_ENV, jev.DEFAULT_REPO))
    except Exception:  # fail-safe: never a traceback
        line = "DEDUP: unknown (error)"
    print(line if fmt == toon.DEFAULT_FORMAT else toon.render({"line": line}, fmt))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
