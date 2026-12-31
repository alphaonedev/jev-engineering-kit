#!/usr/bin/env python3
"""jev_recall.py --query "<task>" [--namespace NS] [--k 5] [--wide 30] [--digest] [--measure] [--format toon|json]

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

Cuts the frontier-model tokens spent reading ai-memory recall results.
1. Wide recall (default 30 rows): FTS5 MATCH over memories_fts joined to memories, every query term an FTS5 string literal,
   expired / archived rows filtered when those columns exist, then the union of the best-matching directives (priority 10, the
   constant DIRECTIVE_PRIORITY, or tag operator-directive; priority 9 is an ordinary memory) in the namespace (at most DIRECTIVE_UNION_LIMIT).
2. ONE batched Jev call (tag `recall`): per non-directive candidate a relevance Score, a superseded Noul and (from the second
   candidate on) a duplicate-of-an-earlier-candidate Noul. The 0.8 floor guards the drop decisions: a Noul below it drops
   nothing. Relevance ranks by the probability-weighted Score of every well-formed answer (ranking only reorders).
3. The top K by relevance after dropping superseded and duplicate candidates; printed as TOON (or JSON) with a content head.
4. Optional --digest sends the kept set (never a directive) to an OpenRouter summarizer model for <= 8 lines, each citing a
   kept id; a line citing any id outside the kept set, or none, is dropped in code.

INVARIANTS: a directive is always output verbatim (content and title), never asked about, filtered or summarised; when the
whole output would pass HARD_OUTPUT_BYTES a directive is listed by id with `omitted` set and empty content (never cut);
the bytes printed (newline included) never pass HARD_OUTPUT_BYTES, and a directive that cannot be listed is counted in
`directives_omitted` (or in the truncation marker), never dropped silently.
Jev down or malformed: plain top-K in recall order. Summarizer down: no digest, one status line. Exit 0 always.

LIVE DB: resolved from `AI_MEMORY_DB` (never argv), else optional config, else `~/.local/share/ai-memory/ai-memory.db`
(falling back to `~/.claude/ai-memory.db` if present), opened by stdlib sqlite3 as `file:<path>?mode=ro` (uri=True;
never immutable=1, the DB is live in WAL mode). No ai-memory binary is run, so nothing can migrate the DB.
Schema drift (a required table or column missing) prints one line naming it and exits 0. Secrets: every string sent to Jev
or the optional summarizer passes jev.scrub_state, and every shortened string is redacted BEFORE it is cut
(jev_ci_class.redact_then_cut); API keys are read by path and never printed.
--measure appends one `measure` record (candidates, kept, bytes_in, bytes_out, jev_ms, gemma_ms, saved_bytes) to the Jev
usage log; jev_usage.py adds saved_bytes to saved_tokens_est without counting it as a call.
"""
import argparse
import json
import math
import os
import pathlib
import re
import sqlite3
import sys
import time
import urllib.request

import jev
import jev_ci_class
import toon

EXIT_OK = 0
TAG = "recall"
DB_PATH_ENV = "AI_MEMORY_DB"
DEFAULT_K = 5
MAX_K = 20
DEFAULT_WIDE = 30
MAX_WIDE = 60
DIRECTIVE_PRIORITY = 10
DIRECTIVE_TAG = "operator-directive"
DIRECTIVE_UNION_LIMIT = 10
HEAD_CHARS = 240
STATE_HEAD_CHARS = 600
TITLE_CHARS = 200
REDACTED_CACHE_KEY = "_redacted"  # per row: {field: the WHOLE field redacted once}; no database column has this name
HARD_OUTPUT_BYTES = 32 * 1024
PRINT_NEWLINE_BYTES = 1  # main() prints the text and one newline; the cap covers both
NAMESPACE_CHARS = 200
TAGS_CHARS = 200
MAX_QUERY_TERMS = 16
MAX_TERM_CHARS = 64
MAX_QUERY_CHARS = 4096
REL_LEVELS = (
    "unrelated: the memory is about a different subject than the query",
    "tangential: shares words or area with the query but would not change how the task is done",
    "useful: gives context, a past decision or a fact that bears on the query",
    "essential: a rule, decision or finding the task must follow or would get wrong without it",
)
REL_MAX = len(REL_LEVELS) - 1
JEV_RECALL_TIMEOUT_SECS = 30.0
GEMMA_MODEL = "google/gemma-4-31b-it"
GEMMA_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
GEMMA_KEY_ENV = "OPENROUTER_API_KEY"
GEMMA_TIMEOUT_SECS = 45.0
GEMMA_MAX_TOKENS = 600
GEMMA_HEAD_CHARS = 1200
DIGEST_MAX_LINES = 8
DIGEST_LINE_CHARS = 400
REQUIRED_TABLES = ("memories", "memories_fts")
REQUIRED_COLUMNS = ("id", "namespace", "title", "content", "tags", "priority")
EXPIRY_COLUMN = "expires_at"
ARCHIVED_FLAG_COLUMN = "archived"
ARCHIVED_AT_COLUMN = "archived_at"
UPDATED_COLUMN = "updated_at"
NOW_FORMAT = "%Y-%m-%dT%H:%M:%S"
USAGE_LINE = ("RECALL: unavailable (usage: jev_recall.py --query \"<task>\" [--namespace NS] [--k 1-%d] [--wide 1-%d] "
              "[--digest] [--measure] [--format toon|json])" % (MAX_K, MAX_WIDE))
ID_TOKEN_RE = re.compile(r"\[([0-9A-Za-z][0-9A-Za-z_-]{3,63})\]")
UUID_RE = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")
HEX_PREFIX_RE = re.compile(r"\b[0-9A-Fa-f]{8}\b")
GEMMA_SYSTEM = ("You summarise memory records for an engineer. Write at most %d short lines, one fact per line. "
                "End every line with the id of the record it comes from in square brackets, for example [<id>]. "
                "Use only ids that appear in the records. No preamble, no headings." % DIGEST_MAX_LINES)


class SchemaDrift(Exception):
    """A required table or column is missing; the message names it."""


def live_db_path():
    """Resolve the SQLite DB path from AI_MEMORY_DB env var, optional config, or default user paths. Never from argv."""
    env_db = os.environ.get(DB_PATH_ENV)
    if env_db:
        return pathlib.Path(env_db).expanduser()
    configured = getattr(jev._CFG, "live_db", "") if jev._CFG else ""
    if configured:
        return pathlib.Path(configured).expanduser()
    xdg = pathlib.Path("~/.local/share/ai-memory/ai-memory.db").expanduser()
    if xdg.is_file():
        return xdg
    return pathlib.Path("~/.claude/ai-memory.db").expanduser()


def readonly_uri(path):
    """`file:<percent-encoded absolute path>?mode=ro`. Never immutable=1: the DB is live (WAL) and may change under us."""
    return pathlib.Path(os.path.abspath(str(path))).as_uri() + "?mode=ro"


def open_readonly(path):
    """Read-only stdlib sqlite3 connection (any write raises OperationalError: attempt to write a readonly database)."""
    conn = sqlite3.connect(readonly_uri(path), uri=True)
    conn.execute("PRAGMA query_only = ON")
    return conn


def fts_query(text):
    """FTS5 MATCH expression: each whitespace term (at most MAX_QUERY_TERMS, each cut to MAX_TERM_CHARS) quoted as an
    FTS5 string literal with embedded quotes doubled, joined with OR; non-printable characters split terms."""
    printable = "".join(ch if ch.isprintable() else " " for ch in text[:MAX_QUERY_CHARS])  # NUL and controls never reach FTS
    terms = [t[:MAX_TERM_CHARS] for t in printable.split()][:MAX_QUERY_TERMS]
    return " OR ".join('"' + t.replace('"', '""') + '"' for t in terms if t)


def columns_of(conn, table):
    return {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}


def check_schema(conn):
    """Set of memories columns; raises SchemaDrift naming the first missing table or required column."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")}
    for table in REQUIRED_TABLES[:1]:
        if table not in tables:
            raise SchemaDrift("missing table " + table)
    cols = columns_of(conn, "memories")
    for col in REQUIRED_COLUMNS:
        if col not in cols:
            raise SchemaDrift("missing column memories." + col)
    if "memories_fts" not in tables:
        raise SchemaDrift("missing table memories_fts")
    return cols


def parse_tags(raw):
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except ValueError:
            value = [t.strip() for t in raw.split(",")]
        if isinstance(value, list):
            return [str(t) for t in value]
    return []


def as_priority(raw):
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def is_directive(row):
    return row["priority"] == DIRECTIVE_PRIORITY or DIRECTIVE_TAG in row["tags"]


def fetch_candidates(conn, query, namespace, wide):
    """Candidate rows in recall order (plus directive union) as dicts. Raises SchemaDrift; sqlite errors propagate."""
    cols = check_schema(conn)
    match = fts_query(query)
    if not match:
        return None
    updated = "m.%s" % UPDATED_COLUMN if UPDATED_COLUMN in cols else "NULL"
    where = ["memories_fts MATCH ?"]
    params = [match]
    if namespace:
        where.append("m.namespace = ?")
        params.append(namespace)
    if EXPIRY_COLUMN in cols:
        where.append("(m.{0} IS NULL OR m.{0} = '' OR m.{0} > ?)".format(EXPIRY_COLUMN))
        params.append(time.strftime(NOW_FORMAT, time.gmtime()))
    if ARCHIVED_FLAG_COLUMN in cols:
        where.append("(m.{0} IS NULL OR m.{0} = 0)".format(ARCHIVED_FLAG_COLUMN))
    if ARCHIVED_AT_COLUMN in cols:
        where.append("(m.{0} IS NULL OR m.{0} = '')".format(ARCHIVED_AT_COLUMN))
    base = ("SELECT m.id, m.title, m.namespace, m.priority, m.tags, m.content, %s FROM memories_fts "
            "JOIN memories m ON m.rowid = memories_fts.rowid WHERE %s" % (updated, " AND ".join(where)))
    wide_rows = conn.execute(base + " ORDER BY bm25(memories_fts) LIMIT ?", params + [wide]).fetchall()
    union_rows = conn.execute(base + " AND (m.priority = ? OR m.tags LIKE ?) ORDER BY m.priority DESC, bm25(memories_fts) "
                              "LIMIT ?", params + [DIRECTIVE_PRIORITY, "%" + DIRECTIVE_TAG + "%", DIRECTIVE_UNION_LIMIT]
                              ).fetchall()
    seen, out = set(), []
    for raw in list(wide_rows) + list(union_rows):
        ident = str(raw[0])
        if ident in seen:
            continue
        seen.add(ident)
        out.append({"id": ident, "title": str(raw[1] or ""), "namespace": str(raw[2] or ""), "priority": as_priority(raw[3]),
                    "tags": parse_tags(raw[4]), "content": str(raw[5] or ""), "updated_at": str(raw[6] or ""),
                    "recall_rank": len(out)})
    return out


def redacted_field(r, field):
    """Row's `field` redacted WHOLE, once per row: build_state and gemma_digest both cut this cached redacted text
    (jev_ci_class.cut_redacted), avoiding redundant full-field redaction passes."""
    cache = r.setdefault(REDACTED_CACHE_KEY, {})
    if field not in cache:
        cache[field] = jev_ci_class.redact_checked(r[field])
    return cache[field]


def build_state(query, directives, others):
    """Jev state: query, candidates (key c<n>, content head), and directives as context (key d<n>)."""
    def view(r):  # redact uncut text first, then cut: any token straddling the cut is dropped
        return {"title": jev_ci_class.cut_redacted(redacted_field(r, "title"), TITLE_CHARS), "namespace": r["namespace"],
                "updated_at": r["updated_at"],
                "content_head": jev_ci_class.cut_redacted(redacted_field(r, "content"), STATE_HEAD_CHARS)}
    return {"query": jev_ci_class.redact_then_cut(query, MAX_QUERY_CHARS),
            "candidates": {"c%d" % (i + 1): view(r) for i, r in enumerate(others)},
            "directives": {"d%d" % (i + 1): view(r) for i, r in enumerate(directives)}}


def build_questions(count):
    questions = {}
    for i in range(1, count + 1):
        key = "c%d" % i
        questions["rel_" + key] = {
            "type": "score",
            "instructions": "How much does memory `candidates.%s` help with the task in `query`?" % key,
            "criteria": list(REL_LEVELS)}
        questions["sup_" + key] = {
            "type": "noul",
            "instructions": ("Is memory `candidates.%s` superseded: another candidate or directive with a later "
                             "`updated_at` states a newer version of the same fact, decision or rule?" % key)}
        if i > 1:
            questions["dup_" + key] = {
                "type": "noul",
                "instructions": ("Is memory `candidates.%s` a near-duplicate of one of the candidates c1 to c%d (the same "
                                 "fact or decision, adding nothing new)?" % (key, i - 1))}
    return questions


def score_of(answer):
    """(score, confidence) of a Score answer; raises ValueError when malformed or non-finite."""
    if not isinstance(answer, dict):
        raise ValueError("score answer not an object")
    score, conf = answer.get("score"), answer.get("confidence")
    for value, top in ((score, REL_MAX), (conf, 1)):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= top:
            raise ValueError("score answer out of range")
    return float(score), float(conf)


def noul_of(answer):
    p = jev.noul_probability(answer)
    if p is None:
        raise ValueError("noul answer malformed")
    return p


def jev_rank(query, directives, others, k):
    """(kept rows, status, dropped counts, jev_ms). Any Jev failure or malformed answer: plain top-K in recall order."""
    plain = others[:k]
    for r in plain:
        r["relevance"] = None
    if not others:
        return plain, "skipped (no candidates)", {}, 0
    started = time.time()
    try:
        answers = jev.call_with_backoff(build_state(query, directives, others), build_questions(len(others)),
                                        timeout=JEV_RECALL_TIMEOUT_SECS, tag=TAG)
    except jev.JevError:
        return plain, "unavailable (jev down)", {}, int((time.time() - started) * jev.MS_PER_SEC)
    jev_ms = int((time.time() - started) * jev.MS_PER_SEC)
    try:
        if not isinstance(answers, dict):
            raise ValueError("answers not an object")
        scored, dropped, below = [], {"superseded": 0, "duplicate": 0}, 0
        n = len(others)
        for i, r in enumerate(others, 1):
            score, conf = score_of(answers.get("rel_c%d" % i))
            sup = noul_of(answers.get("sup_c%d" % i))
            dup = noul_of(answers.get("dup_c%d" % i)) if i > 1 else 0.0
            # Rank by the probability-weighted Score of every well-formed answer, and apply the 0.8 floor only to the
            # destructive drop decisions (superseded, duplicate). Ranking only reorders and never removes a candidate.
            relevance = score / REL_MAX
            if conf < jev.CONFIDENCE_FLOOR:
                below += 1
            if sup >= jev.CONFIDENCE_FLOOR:
                dropped["superseded"] += 1
                continue
            if dup >= jev.CONFIDENCE_FLOOR:
                dropped["duplicate"] += 1
                continue
            scored.append((-relevance, i, r, relevance))
    except ValueError:
        for r in plain:
            r["relevance"] = None
        return plain, "unavailable (malformed answer)", {}, jev_ms
    scored.sort(key=lambda item: (item[0], item[1]))
    kept = []
    for _, _, r, relevance in scored[:k]:
        r["relevance"] = round(relevance, jev.CONFIDENCE_DIGITS)
        kept.append(r)
    status = "ok" if not below else "ok (%d of %d relevance answers spread, expected score used)" % (below, n)
    return kept, status, dropped, jev_ms


def read_router_key():
    """OPENROUTER_API_KEY from environment or ~/.env; None when missing. Never printed."""
    key = os.environ.get(GEMMA_KEY_ENV)
    if key:
        return key
    try:
        for line in jev.ENV_FILE.expanduser().read_text(encoding="utf-8").splitlines():
            if line.startswith(GEMMA_KEY_ENV + "="):
                return line.split("=", 1)[1].strip().strip('"').strip("'") or None
    except (OSError, ValueError):
        return None
    return None


def gemma_open(request, timeout):
    """urlopen without redirects (the bearer key never follows a 3xx). Single seam tests patch."""
    return jev.open_url(request, timeout)


def validate_digest(text, kept_ids):
    """Digest lines to print: stripped, non-empty, at most DIGEST_LINE_CHARS, citing at least one [id] and no id
    (bracketed, bare UUID or 8-hex prefix) outside kept_ids; at most DIGEST_MAX_LINES."""
    allowed = {i.lower() for i in kept_ids}
    prefixes = {i[:8] for i in allowed}
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or len(line) > DIGEST_LINE_CHARS:
            continue
        cited = [c.lower() for c in ID_TOKEN_RE.findall(line)]
        bare = [u.lower() for u in UUID_RE.findall(line)]
        if not cited or any(c not in allowed for c in cited) or any(u not in allowed for u in bare):
            continue
        hexes = [h.lower() for h in HEX_PREFIX_RE.findall(UUID_RE.sub(" ", line))]
        if any(h not in prefixes for h in hexes):
            continue
        out.append(line)
        if len(out) >= DIGEST_MAX_LINES:
            break
    return out


def gemma_digest(query, kept):
    """(lines or None, status, gemma_ms). Never raises; key is never printed."""
    if not kept:
        return None, "skipped (nothing kept)", 0
    key = read_router_key()
    if not key:
        return None, "unavailable (key missing)", 0
    try:
        records = jev.scrub_state([{"id": r["id"],
                                    "title": jev_ci_class.cut_redacted(redacted_field(r, "title"), TITLE_CHARS),
                                    "content": jev_ci_class.cut_redacted(redacted_field(r, "content"), GEMMA_HEAD_CHARS)}
                                   for r in kept])
        task = jev.scrub_state(jev_ci_class.redact_then_cut(query, MAX_QUERY_CHARS))
    except jev.JevError:
        return None, "unavailable (scrub failed)", 0
    body = json.dumps({"model": GEMMA_MODEL, "temperature": 0, "max_tokens": GEMMA_MAX_TOKENS, "messages": [
        {"role": "system", "content": GEMMA_SYSTEM},
        {"role": "user", "content": json.dumps({"task": task, "records": records})}]}).encode()
    request = urllib.request.Request(GEMMA_ENDPOINT, data=body, method="POST",
                                     headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    started = time.time()
    try:
        with gemma_open(request, GEMMA_TIMEOUT_SECS) as reply:
            raw = reply.read(jev.MAX_RESPONSE_BYTES + 1)
            if len(raw) > jev.MAX_RESPONSE_BYTES:
                raise ValueError("response too large")
            response = json.loads(raw)
        text = response["choices"][0]["message"]["content"]
        if not isinstance(text, str):
            raise ValueError("content not text")
    except Exception:  # network, TLS, HTTP status, JSON, shape: no digest
        return None, "unavailable (gemma down)", int((time.time() - started) * jev.MS_PER_SEC)
    gemma_ms = int((time.time() - started) * jev.MS_PER_SEC)
    lines = validate_digest(text, [r["id"] for r in kept])
    if not lines:
        return None, "unavailable (no valid line)", gemma_ms
    raw_count = len([l for l in text.splitlines() if l.strip()])
    dropped = max(0, min(raw_count, DIGEST_MAX_LINES) - len(lines))
    return lines, "ok" if not dropped else "ok (%d dropped)" % dropped, gemma_ms


def clip(value, limit):
    """At most `limit` characters (a str slice never lands inside a character)."""
    return str(value)[:limit]


def directive_view(r, omitted):
    tags = ",".join(r["tags"])
    return {"id": r["id"], "title": r["title"][:TITLE_CHARS] if omitted else r["title"],
            "namespace": clip(r["namespace"], NAMESPACE_CHARS), "priority": r["priority"],
            "tags": clip(tags, TAGS_CHARS) if omitted else tags,
            "content": "" if omitted else r["content"],
            "omitted": "over byte cap; memory_get %s" % r["id"] if omitted else ""}


def kept_view(r):
    return {"id": r["id"], "title": r["title"][:TITLE_CHARS], "namespace": clip(r["namespace"], NAMESPACE_CHARS),
            "priority": r["priority"], "relevance": r.get("relevance"), "head": r["content"][:HEAD_CHARS]}


def truncation_marker(count):
    return "RECALL: truncated (%d directives omitted)" % count


def largest_fit(total, fits):
    """Largest n in 0..total with fits(n), by binary search plus a downward check. 0 when nothing fits."""
    low, high = 0, total
    while low < high:
        mid = (low + high + 1) // 2
        low, high = (mid, high) if fits(mid) else (low, mid - 1)
    while low and not fits(low):
        low -= 1
    return low


def render_capped(header, directives, kept, digest, fmt):
    """Output text; with the newline main() adds it is at most HARD_OUTPUT_BYTES for every input. Directives are
    never silently dropped or truncated mid-content: either shown verbatim or listed as omitted stubs/counts."""
    budget = HARD_OUTPUT_BYTES - PRINT_NEWLINE_BYTES

    def doc(hdr, dirs, keep, dig):
        out = {"recall": hdr, "directives": dirs, "kept": keep}
        if dig:
            out["digest"] = dig
        return out

    def size(obj):
        return len(toon.render(obj, fmt).encode())

    def finish(obj):
        text = toon.render(obj, fmt)
        return text if len(text.encode()) <= budget else truncation_marker(len(directives))

    header = dict(header)
    for key, limit in (("namespace", NAMESPACE_CHARS), ("query", TITLE_CHARS)):
        if key in header:
            header[key] = clip(header[key], limit)

    def shown(n_keep):
        return dict(header, kept_printed=n_keep) if n_keep < len(kept) else header

    dirs = [directive_view(r, True) for r in directives]
    keep = [kept_view(r) for r in kept]
    dig = list(digest or [])
    if size(doc(shown(0), dirs, [], [])) > budget:
        listed = [dict(d, title="", tags="") for d in dirs]

        def ids_doc(n):
            hdr = dict(shown(0), directives_listed=n)
            if n < len(listed):
                hdr["directives_omitted"] = len(listed) - n
            return doc(hdr, listed[:n], [], [])

        return finish(ids_doc(largest_fit(len(listed), lambda n: size(ids_doc(n)) <= budget)))
    while dig and size(doc(shown(len(keep)), dirs, keep, dig)) > budget:
        dig.pop()
    while keep and size(doc(shown(len(keep)), dirs, keep, dig)) > budget:
        keep.pop()
        printed = {k["id"] for k in keep}
        dig = validate_digest("\n".join(dig), printed) if dig else dig
    for i, r in enumerate(directives):
        trial = dirs[:i] + [directive_view(r, False)] + dirs[i + 1:]
        if size(doc(shown(len(keep)), trial, keep, dig)) <= budget:
            dirs = trial
    return finish(doc(shown(len(keep)), dirs, keep, dig))


def write_measure(fields):
    record = jev.base_record(jev.KIND_MEASURE, TAG)
    record.update(fields)
    jev.append_record(record)


def run(opts):
    """Text to print. Never raises for a DB, Jev or summarizer failure."""
    try:
        conn = open_readonly(live_db_path())
    except sqlite3.Error:
        return "RECALL: unavailable (db not readable)"
    try:
        rows = fetch_candidates(conn, opts.query, opts.namespace, opts.wide)
    except SchemaDrift as exc:
        return "RECALL: schema drift (%s)" % exc
    except sqlite3.Error:
        return "RECALL: unavailable (db not readable)"
    finally:
        conn.close()
    if rows is None:
        return "RECALL: no query terms"
    directives = [r for r in rows if is_directive(r)]
    others = [r for r in rows if not is_directive(r)]
    kept, status, dropped, jev_ms = jev_rank(opts.query, directives, others, opts.k)
    digest, digest_status, gemma_ms = (None, "", 0)
    if opts.digest:
        digest, digest_status, gemma_ms = gemma_digest(opts.query, kept)
    header = {"query": opts.query[:TITLE_CHARS], "namespace": opts.namespace or "", "candidates": len(rows),
              "directives": len(directives), "kept": len(kept), "jev": status}
    if dropped:
        header["dropped"] = dropped
    if opts.digest:
        header["digest"] = digest_status
    text = render_capped(header, directives, kept, digest, opts.format)
    if opts.measure:
        bytes_in = len(json.dumps([{k: r[k] for k in ("id", "title", "namespace", "priority", "tags", "content")}
                                   for r in rows]).encode())
        bytes_out = len(text.encode()) + 1
        write_measure({"candidates": len(rows), "directives": len(directives), "kept": len(kept), "bytes_in": bytes_in,
                       "bytes_out": bytes_out, "saved_bytes": max(0, bytes_in - bytes_out), "jev_ms": jev_ms,
                       "gemma_ms": gemma_ms, "jev": status.split(" ")[0]})
    return text


def bounded_int(low, high):
    def parse(text):
        value = int(text)
        if not low <= value <= high:
            raise ValueError("out of range")
        return value
    return parse


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # never exit 2 or print argparse noise: fail-safe
        raise ValueError(message)


def build_parser():
    parser = _Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, add_help=False)
    parser.add_argument("--query", required=True)
    parser.add_argument("--namespace", default="")
    parser.add_argument("--k", type=bounded_int(1, MAX_K), default=DEFAULT_K)
    parser.add_argument("--wide", type=bounded_int(1, MAX_WIDE), default=DEFAULT_WIDE)
    parser.add_argument("--digest", action="store_true")
    parser.add_argument("--measure", action="store_true")
    parser.add_argument("--format", choices=toon.FORMATS, default=toon.DEFAULT_FORMAT)
    return parser


def main(argv=None):
    try:
        opts = build_parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    except (ValueError, SystemExit, argparse.ArgumentError):
        print(USAGE_LINE)
        return EXIT_OK
    try:
        text = run(opts)
    except Exception:  # fail-safe: never a traceback
        text = "RECALL: unavailable (error)"
    print(text)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
