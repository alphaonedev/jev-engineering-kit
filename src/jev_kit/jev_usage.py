#!/usr/bin/env python3
"""jev_usage.py -- the Jev empirical ROI report: calls, outcomes, latency, tokens, follow/override marks and savings.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

  jev_usage.py [--days N | --hours H] [--since UTC] [--by node,agent,tag] [--agent A] [--session S] [--tag T]
               [--nodes host1,host2] [--log PATH] [--format text|json|toon] [--lane-line]

Reads JEV_USAGE_LOG (jev.usage_log_path(); schema-v2 lines written by jev.call_jev and jev_mark.py, v1 lines still
parse) and keeps records inside the window: the last N days (default DEFAULT_DAYS), or H hours, or since the UTC
time `YYYY-MM-DDTHH:MM:SSZ` (latest cutoff wins). Records are grouped by --by (default tag); a record without an
agent, session or node counts under `unattributed`. Per group:
  calls, ok / below_floor / unavailable counts and rates (of calls), p50_ms / p95_ms latency (nearest rank),
  questions, input_tokens, output_tokens, unreported (calls that got an answer but no token count: null is NOT zero),
  followed / overrode / na (from jev_mark.py marks), saved_tokens_est.
saved_tokens_est = sum(saved_bytes) // BYTES_PER_TOKEN_ESTIMATE: an ESTIMATE of frontier-model tokens not read
(4 bytes per token), counted for calls that got an answer (plus `measure` records).
--nodes <ssh-host>[,<ssh-host2>] also reads each remote host's log over ssh from JEV_PEER_LOG_PATH (default
`~/.local/share/jev-kit/jev-usage.jsonl`); an unreachable host is named in the summary (`nodes=<host>:unreachable`)
and local data is still reported.
Output ends with one summary line:
  JEV-USAGE: days=<N> calls=<n> groups=<m> input_tokens=<x> output_tokens=<y> unreported=<u> saved_tokens_est=<s> skipped=<k>
Malformed lines are counted in skipped, never fatal. --lane-line prints `jev: <n> calls (<tags>)` for the calls of
the current agent (AI_MEMORY_AGENT_ID, else A2A_ID) or session (CLAUDE_CODE_SESSION_ID, else CODEX_SESSION_ID).
FAIL-SAFE: exit 0 always; a missing log prints `JEV-USAGE: unavailable (no log)`.
"""
import argparse
from datetime import datetime
import json
import math
import os
import re
import shlex
import subprocess
import sys
import time

import jev
import toon

EXIT_OK = 0
DEFAULT_DAYS = 7
MAX_DAYS = 3650
SECS_PER_HOUR = 3600
SECS_PER_DAY = 86400
UNTAGGED = "(none)"
UNATTRIBUTED = "unattributed"
OTHER_GROUP = "(other)"
MAX_GROUPS = 200  # distinct groups kept; the rest fold into OTHER_GROUP so a hostile log cannot grow memory
MAX_LATENCY_SAMPLES = 100000  # per group, for percentiles
GROUP_FIELDS = ("node", "agent", "tag")
DEFAULT_GROUP = ("tag",)
BYTES_PER_TOKEN_ESTIMATE = 4  # rough bytes per token of English/log text: saved_tokens_est is an estimate
RATE_DIGITS = 3
PEER_LOG_PATH_ENV = "JEV_PEER_LOG_PATH"
DEFAULT_PEER_LOG_PATH = "~/.local/share/jev-kit/jev-usage.jsonl"
SSH_TIMEOUT_SECS = 15
SSH_CONNECT_TIMEOUT_SECS = 5
MAX_REMOTE_BYTES = 32 * 1024 * 1024
FORMAT_TEXT = "text"
FORMATS = (FORMAT_TEXT, "json", toon.DEFAULT_FORMAT)
ANSWERED = (jev.OUTCOME_OK, jev.OUTCOME_BELOW_FLOOR)
USAGE_LINE = ("JEV-USAGE: unavailable (usage: jev_usage.py [--days N | --hours H] [--since UTC] [--by node,agent,tag] "
              "[--agent A] [--session S] [--tag T] [--nodes host1,host2] [--log PATH] [--format text|json|toon] [--lane-line])")
NUMBER_COLUMNS = ("calls", "ok", "below_floor", "unavailable", "ok_rate", "below_floor_rate", "unavailable_rate", "p50_ms",
                  "p95_ms", "questions", "input_tokens", "output_tokens", "unreported", "followed", "overrode", "na",
                  "saved_tokens_est")
NODE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")  # strict hostname: no leading '-', no spaces or shell syntax
REMOTE_PATH_RE = re.compile(r"^(?:~/|/)[A-Za-z0-9._/-]{1,255}$")


def parse_time(text):
    if (isinstance(text, str) and len(text) == 20 and text[10] == "T" and text[19] == "Z"
            and text[4] == "-" and text[7] == "-" and text[13] == ":" and text[16] == ":"):
        try:
            return int(datetime.fromisoformat(text).timestamp())
        except (ValueError, OverflowError):
            return None
    return None


def count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def reported(value):
    """Int token count, or None when null, missing, or not a non-negative int (not reported)."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def text_or(value, default):
    return value if isinstance(value, str) and value else default


def normalise(record, default_node=None):
    """Flat view of one v1 or v2 log record, or None when not a valid record."""
    if not isinstance(record, dict):
        return None
    stamp = parse_time(record.get("ts", record.get("t")))
    if stamp is None:
        return None
    kind = record.get("kind") if record.get("kind") in (jev.KIND_MARK, jev.KIND_MEASURE) else jev.KIND_CALL
    usage = record.get("usage") if isinstance(record.get("usage"), dict) else {}
    old = record.get("v") != jev.USAGE_SCHEMA_VERSION
    in_tok = reported(usage.get("input_tokens") if old else record.get("input_tokens"))
    out_tok = reported(usage.get("output_tokens") if old else record.get("output_tokens"))
    latency = record.get("ms") if old else record.get("latency_ms")
    return {
        "stamp": stamp, "kind": kind,
        "node": text_or(record.get("node"), default_node or UNATTRIBUTED),
        "agent": text_or(record.get("agent"), UNATTRIBUTED),
        "session": text_or(record.get("session"), UNATTRIBUTED),
        "tag": text_or(record.get("tag"), UNTAGGED),
        "outcome": text_or(record.get("outcome"), jev.OUTCOME_OK),
        "latency": latency if isinstance(latency, int) and not isinstance(latency, bool) and latency >= 0 else None,
        "questions": count(record.get("n_questions", record.get("q"))),
        "input_tokens": in_tok, "output_tokens": out_tok,
        "saved_bytes": count(record.get("saved_bytes")),
        "decision": record.get("decision"),
    }


def percentile(sorted_values, fraction):
    """Nearest-rank percentile of an ascending list; 0 when empty."""
    if not sorted_values:
        return 0
    return sorted_values[max(0, math.ceil(fraction * len(sorted_values)) - 1)]


def blank_group(key):
    row = dict(key)
    row.update({name: 0 for name in NUMBER_COLUMNS})
    row["_latencies"] = []
    return row


def tally(lines, cutoff, by, filters, default_node=None, groups=None, skipped=0):
    """(groups, skipped) over an iterable of log lines; records older than cutoff or failing a filter are ignored."""
    groups = {} if groups is None else groups
    for line in lines:
        try:
            item = normalise(json.loads(line), default_node)
        except (ValueError, TypeError, RecursionError):
            item = None
        if item is None:
            skipped += 1
            continue
        if item["stamp"] < cutoff or any(item[name] != wanted for name, wanted in filters.items()):
            continue
        key = tuple((name, item[name]) for name in by)
        if key not in groups and len(groups) >= MAX_GROUPS:
            key = tuple((name, OTHER_GROUP) for name in by)
        row = groups.setdefault(key, blank_group(dict(key)))
        if item["kind"] == jev.KIND_MARK:
            column = {"followed": "followed", "overrode": "overrode"}.get(item["decision"], "na")
            row[column] += 1
            continue
        if item["kind"] == jev.KIND_MEASURE:  # measured bytes saved (e.g. jev_recall --measure); not a Jev call
            row["saved_tokens_est"] += item["saved_bytes"]
            continue
        row["calls"] += 1
        row["questions"] += item["questions"]
        if item["latency"] is not None and len(row["_latencies"]) < MAX_LATENCY_SAMPLES:
            row["_latencies"].append(item["latency"])
        if item["outcome"] in ANSWERED:
            row["ok" if item["outcome"] == jev.OUTCOME_OK else "below_floor"] += 1
            if item["input_tokens"] is None or item["output_tokens"] is None:
                row["unreported"] += 1  # answer came back without a token count: null is not zero
            row["input_tokens"] += item["input_tokens"] or 0
            row["output_tokens"] += item["output_tokens"] or 0
            row["saved_tokens_est"] += item["saved_bytes"]  # bytes for now; converted in finish()
        else:
            row["unavailable"] += 1
    return groups, skipped


def finish(groups):
    """Sorted, JSON-ready rows: rates, percentiles and saved-token estimate computed, helper fields dropped."""
    rows = []
    for row in groups.values():
        latencies = sorted(row.pop("_latencies"))
        calls = row["calls"]
        row["p50_ms"] = percentile(latencies, 0.50)
        row["p95_ms"] = percentile(latencies, 0.95)
        for name in ("ok", "below_floor", "unavailable"):
            row[name + "_rate"] = round(row[name] / calls, RATE_DIGITS) if calls else 0
        row["saved_tokens_est"] //= BYTES_PER_TOKEN_ESTIMATE
        rows.append(row)
    return sorted(rows, key=lambda r: (-r["calls"], [str(r.get(name)) for name in GROUP_FIELDS]))


def valid_node(name):
    return isinstance(name, str) and bool(NODE_RE.fullmatch(name))


def valid_remote_path(path):
    return isinstance(path, str) and bool(REMOTE_PATH_RE.fullmatch(path)) and ".." not in path.split("/")


def peer_log_path():
    return os.environ.get(PEER_LOG_PATH_ENV) or DEFAULT_PEER_LOG_PATH


def read_remote(name):
    """Text of a peer host's usage log over ssh, or None when unreachable or invalid (fail-safe)."""
    if not valid_node(name):  # never hand ssh a value that could be read as an option
        return None
    remote_path = peer_log_path()
    if not valid_remote_path(remote_path):
        return None
    if remote_path.startswith("~/"):
        remote_cmd = 'cat -- "$HOME/"' + shlex.quote(remote_path[2:])
    else:
        remote_cmd = "cat -- " + shlex.quote(remote_path)
    try:
        done = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % SSH_CONNECT_TIMEOUT_SECS, "--", name, remote_cmd],
            capture_output=True, check=False, timeout=SSH_TIMEOUT_SECS)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    if done.returncode != 0:
        return None
    return done.stdout[-MAX_REMOTE_BYTES:].decode("utf-8", errors="replace")


def report(path, window, now, by=DEFAULT_GROUP, filters=None, nodes=(), since=0):
    """(summary line, rows, groups): report for the local log plus named peer hosts' logs.

    `window` is (label, seconds), e.g. ("days=7", 604800)."""
    label, seconds = window
    filters = filters or {}
    cutoff = max(now - seconds, since)
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            groups, skipped = tally(handle, cutoff, by, filters)
    except OSError:
        return "JEV-USAGE: unavailable (no log)", [], {}
    notes = []
    for name in nodes:
        text = read_remote(name)
        if text is None:
            notes.append("%s:unreachable" % name)
            continue
        groups, skipped = tally(text.splitlines(), cutoff, by, filters, default_node=name, groups=groups, skipped=skipped)
    rows = finish(groups)
    summary = "JEV-USAGE: %s calls=%d groups=%d input_tokens=%d output_tokens=%d unreported=%d saved_tokens_est=%d skipped=%d" % (
        label, sum(r["calls"] for r in rows), len(rows), sum(r["input_tokens"] for r in rows),
        sum(r["output_tokens"] for r in rows), sum(r["unreported"] for r in rows),
        sum(r["saved_tokens_est"] for r in rows), skipped)
    if nodes:
        summary += " nodes=" + ",".join(notes if notes else ["%s:ok" % n for n in nodes])
    return summary, rows, groups


def lane_line(path, now, days):
    """`jev: <n> calls (<tags>)` for calls of the current agent or session."""
    agent = jev._env_first(jev.AGENT_ENV_VARS)
    session = jev._env_first(jev.SESSION_ENV_VARS)
    cutoff = now - days * SECS_PER_DAY
    tags = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    item = normalise(json.loads(line))
                except (ValueError, TypeError, RecursionError):
                    continue
                if item is None or item["kind"] != jev.KIND_CALL or item["stamp"] < cutoff:
                    continue
                if (agent and item["agent"] == agent) or (session and item["session"] == session):
                    tags[item["tag"]] = tags.get(item["tag"], 0) + 1
    except OSError:
        pass
    ordered = sorted(tags, key=lambda t: (-tags[t], t))
    return "jev: %d calls (%s)" % (sum(tags.values()), ", ".join(ordered) if ordered else "none")


def render_text(rows, by, summary):
    """Fixed-width table of group columns plus key metrics, followed by the summary line."""
    columns = list(by) + ["calls", "ok_rate", "below_floor_rate", "unavailable_rate", "p50_ms", "p95_ms", "input_tokens",
                          "output_tokens", "unreported", "followed", "overrode", "saved_tokens_est"]
    table = [columns] + [[str(row[c]) for c in columns] for row in rows]
    widths = [max(len(line[i]) for line in table) for i in range(len(columns))]
    body = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(line)).rstrip() for line in table]
    return "\n".join(body + [summary])


def render(rows, by, summary, fmt):
    if fmt == FORMAT_TEXT:
        return render_text(rows, by, summary)
    if not rows:
        return summary if fmt == toon.DEFAULT_FORMAT else toon.render({"line": summary}, fmt)
    if fmt == toon.DEFAULT_FORMAT:
        return toon.render({"groups": rows}, fmt) + "\n" + summary
    return toon.render({"JEV-USAGE": summary, "groups": rows}, fmt)


def parse_by(text):
    names = tuple(part.strip() for part in text.split(",") if part.strip())
    if not names or any(name not in GROUP_FIELDS for name in names) or len(set(names)) != len(names):
        raise ValueError("bad --by")
    return names


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, exit_on_error=False)
    parser.add_argument("--days", type=int)
    parser.add_argument("--hours", type=float)
    parser.add_argument("--since")
    parser.add_argument("--by", default=",".join(DEFAULT_GROUP))
    parser.add_argument("--agent")
    parser.add_argument("--session")
    parser.add_argument("--tag")
    parser.add_argument("--nodes", default="")
    parser.add_argument("--log", default=None)
    parser.add_argument("--format", choices=FORMATS, default=toon.DEFAULT_FORMAT)
    parser.add_argument("--lane-line", action="store_true")
    try:
        opts = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
        log_path = opts.log or str(jev.usage_log_path())
        now = time.time()
        if opts.lane_line:
            print(lane_line(log_path, now, min(max(opts.days or DEFAULT_DAYS, 1), MAX_DAYS)))
            return EXIT_OK
        since = parse_time(opts.since) if opts.since else 0
        if since is None:
            raise ValueError("bad --since")
        if opts.hours is not None:
            hours = min(max(opts.hours, 0.01), MAX_DAYS * 24)
            window = ("hours=%g" % hours, hours * SECS_PER_HOUR)
        else:
            days = min(max(opts.days or DEFAULT_DAYS, 1), MAX_DAYS)
            window = ("days=%d" % days, days * SECS_PER_DAY)
        by = parse_by(opts.by)
        filters = {name: value for name, value in (("agent", opts.agent), ("session", opts.session), ("tag", opts.tag)) if value}
        nodes = tuple(n.strip() for n in opts.nodes.split(",") if n.strip())
        if not all(valid_node(n) for n in nodes):
            raise ValueError("bad node name")
        summary, rows, _ = report(log_path, window, now, by, filters, nodes, since)
        text = render(rows, by, summary, opts.format)
    except (argparse.ArgumentError, SystemExit, ValueError):
        text = USAGE_LINE
    except Exception:  # fail-safe: never a traceback
        text = "JEV-USAGE: unavailable (error)"
    print(text)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
