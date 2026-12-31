#!/usr/bin/env python3
"""jev_route.py --pr N | --files F --title T -- pick the review class and the coder tier for a change.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Prints one line: ROUTE: class=<1|2|3> tier=<easy-coder|coder|hard-coder|harder-coder> conf=<x>
(`--format json` wraps that line as {"line": ...} for machines.)

--files takes a list file holding one changed path per line, or a comma-separated list of paths. --pr N reads the title and
the changed files with `gh api repos/<owner/repo>/pulls/N` and `.../pulls/N/files` as JSON (filename AND previous_filename, so
both names of a rename are judged, and a name with a newline stays one path). Set `REPO=owner/name` when using `--pr`.

Design (docs.typesafe.ai: concepts/how-to-build-with-system-one, api/errors). Control stays in code: ONE batched Jev
call asks three atomic Noul questions about the structured state, the class is derived from the answers in code, and
two deterministic path floors mean Jev can raise the class, never lower it: SECURITY_GLOBS force class 3, and the
tooling-logic floor forces class 2 on every path that is not in the short LOW-RISK list (markdown prose outside logic
homes and class-rule files). Because the allowlist names only what is low-risk, unknown file types fail closed to class 2.
Invariant: class_floor returns 0 only when EVERY path of the change, under EVERY name it has or had, is low-risk, is
outside the logic homes (hooks, scripts: checked before any exemption) and is not a class-rule file. A Noul answer is
yes at p >= NOUL_YES and no at p <= NOUL_NO; anything between is ambiguous and takes the higher class. When confidence
is under CONFIDENCE_MIN the class goes up one step (never past 3).
Classes:
  1 = low-risk prose documentation with no decision logic;
  2 = ordinary product fix, tests, CI YAML, or tooling/script logic (highest class of a mixed diff wins);
  3 = security-critical (parsers, scanners, redaction, gates, auth, TLS/SSRF, crypto, federation).
A missing, unreadable, empty or unparseable path list, a name with a backslash or a character outside printable ASCII,
a gh failure and an exception never lower a class: they floor at 2. A change list that is capped (MAX_PATHS, or
MAX_FILE_LIST_BYTES) or reaches the GitHub 3000-file API limit may hide a security path, so it fails closed to class 3.
FAIL-SAFE: exit 0 always; on any failure prints `ROUTE: unavailable (...)`, plus `min-class=<2|3>` when a deterministic
floor applies; a gh failure and an exception always carry `min-class=2`. Hint only, never a verdict; API key never printed.
"""
import fnmatch
import json
import os
import posixpath
import re
import stat
import sys
import unicodedata

import jev
import jev_ci_class
import toon

EXIT_OK = 0
PR_NUMBER_RE = re.compile(r"\d+\Z")
CLASS_LOW, CLASS_PRODUCT, CLASS_SECURITY = 1, 2, 3
SECURITY_FLOOR_CLASS = CLASS_SECURITY
LOGIC_FLOOR_CLASS = CLASS_PRODUCT
UNKNOWN_PATHS = "(unknown paths)"  # floor marker: empty, unparseable or non-string path never lowers class
SCRIPT_SUFFIX = "(script suffix)"  # floor marker: executable script outside a logic home is decision logic
CLASS_RULE = "(class rule file)"  # floor marker: path is one of CLASS_RULE_FILES
TIERS = ("easy-coder", "coder", "hard-coder", "harder-coder")
TIER_FOR_CLASS = {CLASS_LOW: "easy-coder", CLASS_PRODUCT: "coder", CLASS_SECURITY: "hard-coder"}
TIER_HARDEST = "harder-coder"
NOUL_YES = 0.7
NOUL_NO = 0.3
CONFIDENCE_MIN = 0.8
CONFIDENCE_DIGITS = 2
MAX_PATHS_SENT = 200  # the floor sees every path; Jev sees at most this many plus the total count
MAX_PATHS = 5000
GITHUB_FILE_LIMIT = 3000  # pulls/N/files returns at most this many files: a list this long may be truncated
TOO_MANY_FILES = "(too many files)"  # floor marker: list is capped or truncated, so floor cannot see every path
MAX_PATH_CHARS = 300
MAX_TITLE_CHARS = 300
MAX_FILE_LIST_BYTES = 1024 * 1024
# A path matching any of these globs (fnmatch on the lower-cased path; `*` crosses `/`) forces class >= 3.
SECURITY_GLOBS = (
    "*redact*", "*scanner*", "*scan_*", "*_scan*", "*parser*", "*parse_*", "*sanitiz*", "*escape*",
    "*auth*", "*tls*", "*ssrf*", "*crypto*", "*encrypt*", "*decrypt*", "*cipher*", "*signing*", "*signature*",
    "*federat*", "*gate*", "*secret*", "*credential*", "*password*", "*token*", "*permission*", "*privacy*",
    "*governance*", "*sandbox*", "*acl*", "*cert*", "*keyring*", "*validate_input*",
    "formal/lean/*/spec/*", "formal/lean/spec/*", "formal/spec/*",
    "*/formal/lean/*/spec/*", "*/formal/lean/spec/*", "*/formal/spec/*",
    "formal/lean/*/audit.lean", "*/formal/lean/*/audit.lean",
    "formal/check_proofs.py", "formal/lean/check_proofs.py",
    "*/formal/check_proofs.py", "*/formal/lean/check_proofs.py",
)
# Paths under these prefixes, or ending in these suffixes, are docs/CI/test material exempt from the security glob floor.
FLOOR_EXEMPT_PREFIXES = ("docs/", "tests/", "changelog.d/", ".github/")
FLOOR_EXEMPT_SUFFIXES = (".md", ".txt")
# Tooling-logic floor: only the explicit low-risk prose allowlist gets no floor; every other path floors at class 2.
# Logic homes are checked BEFORE any low-risk exemption, regardless of extension.
LOGIC_HOME_GLOBS = ("hooks/*", ".githooks/*", "*/hooks/*", "scripts/*", "*/scripts/*", "src/jev_kit/*")
# Policy/process markdown files that govern review rules are never low-risk prose.
CLASS_RULE_FILES = (
    "security.md", ".github/codeowners", "codeowners",
    "rules/engineering-process.md", "skills/engineering-process/skill.md",
    "skills/engineering-standards/skill.md", "skills/adversarial-review/skill.md",
    "skills/pre-merge-checklist/skill.md", "skills/jev-hints/skill.md",
)
CLASS_RULE_NORMAL = frozenset(name.lower() for name in CLASS_RULE_FILES)
SCRIPT_SUFFIXES = (".py", ".sh", ".bash", ".zsh", ".ps1", ".js", ".mjs", ".cjs")
# Low-risk allowlist (prose only): tests, CI YAML, fixtures, and code files floor at class 2.
LOWRISK_DOC_SUFFIXES = (".md",)
UNLISTED_PATH = "(unlisted path)"
UNSAFE_NAME = "(unsafe name)"
UNREADABLE_LIST = "(unreadable path list)"
PRINTABLE_ASCII_RE = re.compile(r"[\x20-\x7e]*")  # every printable ASCII char is its own NFKC form
PR_FILES_JQ = ".[] | {filename, previous_filename} | @json"  # one JSON object per changed file: both names of a rename
QUESTIONS = {
    "security": {"type": "noul", "instructions": "Does `changes` touch a security surface: a parser, scanner, redaction, gate, auth, TLS/SSRF, crypto or federation code path (judge from `changes.files` and `changes.title`)?"},
    "lowrisk": {"type": "noul", "instructions": "Are all the changes in `changes.files` documentation, comments, CI configuration or tests only, with no shipped product code and no decision logic (no branch, matcher, parser, exit code or label in a hook, guard, gate, supervisor, waiter or helper script)?"},
    "hardest": {"type": "noul", "instructions": "Does `changes` involve concurrency, a distributed protocol or cryptographic internals that need the strongest coder?"},
}
FAILURE_FLOOR = " min-class=%d" % LOGIC_FLOOR_CLASS
UNAVAILABLE_USAGE = "ROUTE: unavailable (usage: jev_route.py --pr N | --files F --title T)"


def normalize_path(path):
    """Canonical comparison form of one changed path, or None when untrustworthy (not text, empty, NUL, escapes root).

    NFKC, backslash to slash, surrounding whitespace dropped, `.` and `..` hops collapsed, leading `/` dropped, lower-cased."""
    if not isinstance(path, str) or "\x00" in path:
        return None
    text = unicodedata.normalize("NFKC", path).replace("\\", "/").strip()
    text = posixpath.normpath(text).lstrip("/") if text else ""
    if text in ("", ".") or text == ".." or text.startswith("../"):
        return None
    return text.lower()


def floor_glob(paths):
    """First SECURITY_GLOBS pattern matched by any non-exempt path, or None."""
    for path in paths:
        lowered = normalize_path(path)
        if lowered is None or lowered.startswith(FLOOR_EXEMPT_PREFIXES) or lowered.endswith(FLOOR_EXEMPT_SUFFIXES):
            continue
        for glob in SECURITY_GLOBS:
            if fnmatch.fnmatchcase(lowered, glob):
                return glob
    return None


def has_unsafe_char(text):
    """True when a path contains a backslash or any character outside printable ASCII (space to tilde).

    Fail-closed against NFKC confusables (e.g. dot leaders normalizing to `..` or fullwidth solidus normalizing to `/`):
    every printable ASCII character is invariant under NFKC, so any other character is treated as unsafe."""
    return "\\" in text or PRINTABLE_ASCII_RE.fullmatch(text) is None


def is_lowrisk(lowered):
    """True when the normalized lower-cased path is in the low-risk prose allowlist (logic homes already excluded)."""
    return lowered.endswith(LOWRISK_DOC_SUFFIXES)


def logic_floor_reason(path):
    """Why one path floors at class 2, or None when it is low-risk.

    Order (first match wins): UNKNOWN_PATHS, UNSAFE_NAME, CLASS_RULE_FILES, LOGIC_HOME_GLOBS, low-risk None,
    SCRIPT_SUFFIX, UNLISTED_PATH."""
    lowered = normalize_path(path)
    if lowered is None:
        return UNKNOWN_PATHS
    if has_unsafe_char(path):
        return UNSAFE_NAME
    if lowered in CLASS_RULE_NORMAL:
        return CLASS_RULE
    for glob in LOGIC_HOME_GLOBS:
        if fnmatch.fnmatchcase(lowered, glob):
            return glob
    if is_lowrisk(lowered):
        return None
    return SCRIPT_SUFFIX if lowered.endswith(SCRIPT_SUFFIXES) else UNLISTED_PATH


def class_floor(paths):
    """(class, reason) forced by paths regardless of Jev output: 3 for security glob, 2 for everything not low-risk.

    (0, None) means every path is low-risk prose. Highest class wins; unreadable/empty/non-iterable input floors at 2."""
    if getattr(paths, "unreadable", False):
        return LOGIC_FLOOR_CLASS, UNREADABLE_LIST
    try:
        listed = list(paths)
    except TypeError:
        return LOGIC_FLOOR_CLASS, UNKNOWN_PATHS
    glob = floor_glob(listed)
    if glob:
        return SECURITY_FLOOR_CLASS, glob
    if not listed:
        return LOGIC_FLOOR_CLASS, UNKNOWN_PATHS
    for path in listed:
        reason = logic_floor_reason(path)
        if reason:
            return LOGIC_FLOOR_CLASS, reason
    return 0, None


def decide(probs, floor, floor_class=SECURITY_FLOOR_CLASS):
    """(class, tier, conf) from the three p(yes) values and deterministic floor."""
    security, lowrisk, hardest = probs["security"], probs["lowrisk"], probs["hardest"]
    if security >= NOUL_YES:
        cls = CLASS_SECURITY
    elif security > NOUL_NO:  # ambiguous: take the higher class
        cls = CLASS_SECURITY
    elif lowrisk >= NOUL_YES:
        cls = CLASS_LOW
    else:  # lowrisk no or ambiguous: ordinary product code
        cls = CLASS_PRODUCT
    sure = [max(security, 1 - security)]
    if cls != CLASS_SECURITY:
        sure.append(max(lowrisk, 1 - lowrisk))
    conf = min(sure)
    if conf < CONFIDENCE_MIN:
        cls = min(CLASS_SECURITY, cls + 1)
    if floor:
        cls = max(cls, floor_class)
    tier = TIER_FOR_CLASS[cls]
    if cls == CLASS_SECURITY and hardest >= NOUL_YES:
        tier = TIER_HARDEST
    return cls, tier, round(conf, CONFIDENCE_DIGITS)


class PathList(list):
    """List of paths carrying truncation/unreadable metadata."""

    truncated = False


def too_many(paths):
    """True when the floor cannot guarantee it saw every changed path: truncated, over MAX_PATHS, or at GitHub API cap."""
    return bool(getattr(paths, "truncated", False)) or len(paths) >= GITHUB_FILE_LIMIT


def route(paths, title):
    """ROUTE line for these paths and title (one Jev call); never raises.

    A capped or API-limited list fails closed to class 3 (min-class=3 when Jev is unavailable)."""
    floor_class, floor = class_floor(paths)
    if too_many(paths):
        floor = floor if floor_class == SECURITY_FLOOR_CLASS else TOO_MANY_FILES
        floor_class = SECURITY_FLOOR_CLASS
    state = {"changes": {"title": jev_ci_class.redact_then_cut(title, MAX_TITLE_CHARS), "file_count": len(paths),
                         "files": [jev_ci_class.redact_then_cut(str(p), MAX_PATH_CHARS) for p in paths[:MAX_PATHS_SENT]]}}
    try:
        answers = jev.call_with_backoff(state, QUESTIONS, timeout=jev.ROUTE_TIMEOUT_SECS, tag="route")
    except jev.JevError:
        return "ROUTE: unavailable (jev)" + (" min-class=%d" % floor_class if floor else "")
    probs = {key: jev.noul_probability(answers.get(key)) if isinstance(answers, dict) else None for key in QUESTIONS}
    if any(value is None for value in probs.values()):
        return "ROUTE: unavailable (parse)" + (" min-class=%d" % floor_class if floor else "")
    cls, tier, conf = decide(probs, floor, floor_class)
    return "ROUTE: class=%d tier=%s conf=%s" % (cls, tier, conf)


def read_paths(spec):
    """Paths from a list file (one per line, opened with O_NOFOLLOW | O_NONBLOCK and S_ISREG check) or a comma-separated
    list; blank lines dropped, capped at MAX_PATHS (then .truncated is set). An unreadable single-token spec returns an
    empty list marked `.unreadable` (class_floor floors it at 2)."""
    cut = False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(spec, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a regular file")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw = handle.read(MAX_FILE_LIST_BYTES)
                following = handle.read(1)
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        cut = bool(following)
        parts = raw.decode("utf-8", errors="replace").split("\n")
        if cut and parts[-1] and not following.isspace():
            parts[-1] = jev_ci_class.redact_then_cut(parts[-1], MAX_PATH_CHARS, cut_at_end=True)
    except (OSError, ValueError):
        if "," not in spec:
            out = PathList()
            out.unreadable = True
            return out
        parts = spec.split(",")
    paths = [p.strip(" \r") for p in parts if p.strip()]
    out = PathList(paths[:MAX_PATHS])
    out.truncated = cut or len(paths) > MAX_PATHS
    return out


def parse_file_entries(text):
    """Path names from `PR_FILES_JQ`: filename and previous_filename (when present), one JSON object per line.

    Any malformed entry adds None so class_floor fails closed to class 2."""
    names = []
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            names.append(None)
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str):
            names.append(None)
            continue
        names.append(entry["filename"])
        previous = entry.get("previous_filename")
        if previous is not None:
            names.append(previous if isinstance(previous, str) else None)
    return names


def pr_inputs(number, repo):
    """(paths, title) from gh for one PR (both names of a renamed file), or (None, None) on any failure."""
    if not repo:
        return None, None
    title = jev.run_gh(["api", "repos/%s/pulls/%s" % (repo, number), "--jq", ".title"])
    files = jev.run_gh(["api", "repos/%s/pulls/%s/files" % (repo, number), "--paginate", "--jq", PR_FILES_JQ])
    if title is None or files is None:
        return None, None
    paths = parse_file_entries(files)
    out = PathList(paths[:MAX_PATHS])
    out.truncated = len(paths) > MAX_PATHS
    return out, title.strip()


def parse_args(raw):
    """(pr, files, title) from argv or None on bad usage; no argparse so bad flags never exit non-zero."""
    values = {"--pr": None, "--files": None, "--title": ""}
    index = 0
    while index < len(raw):
        if raw[index] not in values or index + 1 >= len(raw):
            return None
        values[raw[index]] = raw[index + 1]
        index += 2
    if (values["--pr"] is None) == (values["--files"] is None):
        return None
    if values["--pr"] is not None and not PR_NUMBER_RE.match(values["--pr"]):
        return None
    return values["--pr"], values["--files"], values["--title"]


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        fmt, args = toon.pop_format_flag(raw)
    except toon.ToonError:
        fmt, args = toon.DEFAULT_FORMAT, None
    parsed = parse_args(args) if args is not None else None
    try:
        if parsed is None:
            line = UNAVAILABLE_USAGE
        else:
            pr, files, title = parsed
            if pr is not None:
                paths, title = pr_inputs(pr, os.environ.get(jev.REPO_ENV, jev.DEFAULT_REPO))
            else:
                paths = read_paths(files)
            line = "ROUTE: unavailable (gh)" + FAILURE_FLOOR if paths is None else route(paths, title)
    except Exception:  # fail-safe: never a traceback; floor still holds
        line = "ROUTE: unavailable (error)" + FAILURE_FLOOR
    print(line if fmt == toon.DEFAULT_FORMAT else toon.render({"line": line}, fmt))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
