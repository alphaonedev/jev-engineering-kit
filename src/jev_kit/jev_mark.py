#!/usr/bin/env python3
"""jev_mark.py TAG followed|overrode|n/a [--reason SHORT] -- record what you did with a Jev hint (one mark per decision).

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Appends one schema-v2 `kind: mark` line to the Jev usage log (jev.usage_log_path()):
  {"v": 2, "kind": "mark", "ts", "node", "agent", "session", "tag", "decision", "reason"}
TAG is the helper that gave the hint (e.g. logcut, ci-class, dedup, route, recall, airlock, cve-triage, soak-triage,
doc-drift, bench-cluster, research-triage); the decision is `followed` (you acted on the hint), `overrode` (you did
something else) or `n/a` (the hint was unavailable or not applicable). Give one mark per routing or dedup decision.
jev_usage.py counts the marks next to the calls so low-ROI helpers are immediately visible and can be tuned or retired.
The reason is redacted whole (jev_ci_class.redact_checked), kept whole when it fits MAX_REASON_CHARS, else cut at
REASON_CUT_CHARS with any straddling token dropped (cut_redacted); it never exceeds MAX_REASON_CHARS. Never put state
text, questions, or answers in it.
Prints `JEV-MARK: recorded tag=<tag> decision=<decision>`.
FAIL-SAFE: exit 0 always; bad usage or an unwritable log prints `JEV-MARK: unavailable (...)`.
"""
import sys

import jev
import jev_ci_class

EXIT_OK = 0
DECISIONS = ("followed", "overrode", "n/a")
MAX_REASON_CHARS = 120
REASON_CUT_CHARS = MAX_REASON_CHARS - len(jev_ci_class.REDACTED)  # dropped token's marker still fits in MAX_REASON_CHARS
USAGE_LINE = "JEV-MARK: unavailable (usage: jev_mark.py TAG followed|overrode|n/a [--reason SHORT])"
REASON_FLAG = "--reason"


def parse_args(raw):
    """(tag, decision, reason) from argv, or None on bad usage (no argparse: a bad flag never exits non-zero)."""
    args, reason, index = [], "", 0
    while index < len(raw):
        if raw[index] == REASON_FLAG:
            if index + 1 >= len(raw):
                return None
            reason = raw[index + 1]
            index += 2
            continue
        args.append(raw[index])
        index += 1
    if len(args) != 2 or args[1] not in DECISIONS or not args[0] or args[0].startswith("-"):
        return None
    return args[0], args[1], reason


def mark_record(tag, decision, reason):
    """Mark record for a tag, a decision, and a short redacted reason."""
    record = jev.base_record(jev.KIND_MARK, tag)
    clean = jev_ci_class.redact_checked(" ".join(reason.split()))
    # Keep redacted reason whole when it fits MAX_REASON_CHARS; otherwise cut where REDACTED marker still fits.
    cleaned = jev_ci_class.cut_redacted(clean, MAX_REASON_CHARS if len(clean) <= MAX_REASON_CHARS else REASON_CUT_CHARS)
    record.update({"decision": decision, "reason": cleaned})
    return record


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        parsed = parse_args(raw)
        if parsed is None:
            print(USAGE_LINE)
            return EXIT_OK
        tag, decision, reason = parsed
        if jev.append_record(mark_record(tag, decision, reason)):
            print("JEV-MARK: recorded tag=%s decision=%s" % (tag[:jev.MAX_FIELD_CHARS], decision))
        else:
            print("JEV-MARK: unavailable (log not writable)")
    except Exception:  # fail-safe: never a traceback
        print("JEV-MARK: unavailable (error)")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
