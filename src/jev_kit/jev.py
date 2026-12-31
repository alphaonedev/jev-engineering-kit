#!/usr/bin/env python3
"""Shared TypeSafe Jev (System One) batch client for engineering helpers.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

CLI:  jev.py --state-file F | --state 'text' | --state-json F  --questions Q.json
              [--model <pinned-model>] [--timeout 20] [--tag NAME] [--format toon|json]
  Q.json = {"<id>": {"type": "noul|choice|score", "instructions": ..., "criteria": ...}, ...}
  Batch many questions into ONE call. Prints the answers on stdout: TOON by default, JSON with --format json
  (machine consumers).

FAIL-CLOSED: any HTTP / parse / missing-key error exits 2 with nothing on stdout; callers
must treat that as "unknown". The API key is read from the environment variable
TYPESAFE_API_KEY or from `~/.env` by path and is never printed. Every call, successful or not, appends
one schema-v2 JSON line to JEV_USAGE_LOG (counts, latency, outcome, tokens; never state text, questions or answers).
jev_usage.py reports on it, jev_mark.py adds follow/override marks. Other helpers import call_jev() from this module.
"""
import json
import math
import os
import pathlib
import socket
import sys
import threading
import time

_HERE = pathlib.Path(__file__).resolve().parent
for _dir in (_HERE, _HERE.parent):
    if str(_dir) not in sys.path:
        sys.path.append(str(_dir))

EXIT_OK = 0
EXIT_FAIL_CLOSED = 2
JEV_ENDPOINT = "https://api.typesafe.ai/v1/systemone"
JEV_ENDPOINT_ENV = "JEV_ENDPOINT"  # override for tests / unreachable-host checks
JEV_MODEL_ENV = "JEV_MODEL"
JEV_USAGE_LOG_ENV = "JEV_USAGE_LOG"
DEFAULT_JEV_MODEL = "jev-1.13.0"  # explicitly pinned default; unpinned aliases are never sent
UNPINNED_MODELS = frozenset({"jev-latest", "latest"})
API_KEY_ENV = "TYPESAFE_API_KEY"
REPO_ENV = "REPO"
DEFAULT_TIMEOUT_SECS = 20.0
DEDUP_TIMEOUT_SECS = 25.0
CI_CLASS_TIMEOUT_SECS = 20.0
MS_PER_SEC = 1000
UTC_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
CONFIDENCE_DIGITS = 2
GH_TIMEOUT_SECS = 30
ROUTE_TIMEOUT_SECS = 25.0
LOGCUT_TIMEOUT_SECS = 30.0
RETRY_STATUS_CODES = frozenset({429, 529})  # docs.typesafe.ai api/errors: back off and retry, then fall back
RETRY_MAX = 2
BACKOFF_BASE_SECS = 0.5
TOKENS_EXCEEDED_CODE = 400
TOKENS_EXCEEDED_MARKER = "max_tokens_exceeded"
ERROR_BODY_PROBE_BYTES = 4096
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # hard ceiling on raw & decompressed API response bodies (zip-bomb defense)
HTTPS_SCHEME = "https"
USAGE_SCHEMA_VERSION = 2
KIND_CALL = "call"
KIND_MARK = "mark"
KIND_MEASURE = "measure"  # jev_recall.py --measure: bytes in vs out of one helper run, not a Jev call
OUTCOME_OK = "ok"
OUTCOME_BELOW_FLOOR = "below_floor"
OUTCOME_UNAVAILABLE = "unavailable:"  # + down | timeout | http_<code> | malformed
CONFIDENCE_FLOOR = 0.8  # docs.typesafe.ai: an answer below this confidence takes the higher class
AGENT_ENV_VARS = ("AI_MEMORY_AGENT_ID", "A2A_ID")  # first one set names the agent in the usage log
SESSION_ENV_VARS = ("CLAUDE_CODE_SESSION_ID", "CODEX_SESSION_ID")
MAX_FIELD_CHARS = 128  # agent / session / tag are cut to this so a hostile env cannot bloat the log
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})  # plain http only for local test endpoints


def _load_optional_config():
    """Optionally load a sibling fleet_config.py if installed; returns None in standalone deployments."""
    here = pathlib.Path(__file__).resolve().parent
    candidates = [here / "fleet_config.py"]
    for candidate in candidates:
        if candidate.is_file():
            import importlib.util
            spec = importlib.util.spec_from_file_location("fleet_config", candidate)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module.load_or_default(anchor=__file__)
    return None


try:
    _CFG = _load_optional_config()
except Exception:
    _CFG = None

DEFAULT_REPO = os.environ.get(REPO_ENV) or (getattr(_CFG, "product_repo", "") if _CFG else "")
JEV_MODEL = os.environ.get(JEV_MODEL_ENV) or (getattr(_CFG, "jev_model", "") if _CFG else DEFAULT_JEV_MODEL)
ENV_FILE = pathlib.Path(getattr(_CFG, "env_file", "~/.env") if _CFG else "~/.env")
_DEFAULT_USAGE_DIR = (
    pathlib.Path(getattr(_CFG, "deputy_dir", ""))
    if (_CFG and getattr(_CFG, "deputy_dir", ""))
    else (pathlib.Path.home() / ".local" / "share" / "jev-kit")
)
JEV_USAGE_LOG = pathlib.Path(os.environ.get(JEV_USAGE_LOG_ENV) or (_DEFAULT_USAGE_DIR / "jev-usage.jsonl")).expanduser()


class JevError(Exception):
    """Raised for every failure; callers translate it into their fail-safe output."""


def usage_log_path():
    """Resolve the active usage log path (JEV_USAGE_LOG env var takes precedence over module default)."""
    env_val = os.environ.get(JEV_USAGE_LOG_ENV)
    if env_val:
        return pathlib.Path(env_val).expanduser()
    return pathlib.Path(JEV_USAGE_LOG).expanduser()


def read_api_key():
    """Return the API key from TYPESAFE_API_KEY or ~/.env by path; never log it."""
    key = os.environ.get(API_KEY_ENV)
    if key:
        return key
    try:
        for line in ENV_FILE.expanduser().read_text(encoding="utf-8").splitlines():
            if line.startswith(API_KEY_ENV + "="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except (OSError, ValueError) as exc:
        raise JevError("api key file unreadable") from exc
    raise JevError("api key missing")


def endpoint():
    """Return the endpoint URL; raise JevError unless it is https (loopback http allowed for tests)."""
    import urllib.parse
    url = os.environ.get(JEV_ENDPOINT_ENV) or JEV_ENDPOINT
    parts = urllib.parse.urlparse(url)
    if parts.scheme != HTTPS_SCHEME and not (parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS):
        raise JevError("endpoint must be https")
    return url


_OPENER = None
_OPENER_LOCK = threading.Lock()
_NO_REDIRECT_CLS = None
_LOG_LOCK = threading.Lock()


def _build_no_redirect_class():
    import urllib.error
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        """Any 3xx is an error: the bearer key must never be forwarded to another host."""

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)

    return _NoRedirect


def _get_opener():
    """Return a cached urllib OpenerDirector that refuses all 3xx redirects (lazily built to avoid import-time urllib)."""
    global _OPENER, _NO_REDIRECT_CLS
    if _OPENER is None:
        with _OPENER_LOCK:
            if _OPENER is None:
                import urllib.request
                if _NO_REDIRECT_CLS is None:
                    _NO_REDIRECT_CLS = _build_no_redirect_class()
                _OPENER = urllib.request.build_opener(_NO_REDIRECT_CLS)
    return _OPENER


def __getattr__(name):
    global _NO_REDIRECT_CLS
    if name == "_NoRedirect":
        if _NO_REDIRECT_CLS is None:
            with _OPENER_LOCK:
                if _NO_REDIRECT_CLS is None:
                    _NO_REDIRECT_CLS = _build_no_redirect_class()
        return _NO_REDIRECT_CLS
    raise AttributeError("module %r has no attribute %r" % (__name__, name))


def open_url(request, timeout):
    """urlopen without redirect following (single seam the tests patch)."""
    return _get_opener().open(request, timeout=timeout)


def build_request_body(state, questions, model):
    return json.dumps({"state": state, "model": model, "questions": questions}, separators=(",", ":")).encode()


def _env_first(names):
    """The first non-empty environment value among names, cut to MAX_FIELD_CHARS, or None."""
    for name in names:
        value = os.environ.get(name)
        if value:
            return value[:MAX_FIELD_CHARS]
    return None


def base_record(kind, tag):
    """The fields every usage-log line carries: schema version, kind, UTC time, node, agent, session, tag. No secrets, no text."""
    return {
        "v": USAGE_SCHEMA_VERSION,
        "kind": kind,
        "ts": time.strftime(UTC_TIME_FORMAT, time.gmtime()),
        "node": socket.gethostname()[:MAX_FIELD_CHARS],
        "agent": _env_first(AGENT_ENV_VARS),
        "session": _env_first(SESSION_ENV_VARS),
        "tag": (tag or "")[:MAX_FIELD_CHARS],
    }


def append_record(record):
    """Best-effort thread-safe append of one JSON line to JEV_USAGE_LOG; True when written. A logging failure never changes the result."""
    try:
        line = json.dumps(record) + "\n"
        log_path = usage_log_path()
        with _LOG_LOCK:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(line)
    except (OSError, TypeError, ValueError):
        return False
    return True


def noul_probability(answer):
    """p(yes) of a noul answer as a finite float in [0, 1], or None when the answer is malformed."""
    value = answer.get("noul") if isinstance(answer, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
        return None
    return float(value)


def answer_confidence(answer):
    """The finite confidence of one answer in [0, 1] (noul: max(p, 1-p); else explicit confidence or top probability), or None."""
    if not isinstance(answer, dict):
        return None
    p = noul_probability(answer)
    if p is not None:
        return max(p, 1 - p)
    value = answer.get("confidence")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and 0 <= value <= 1:
        return float(value)
    probabilities = answer.get("probabilities")
    if isinstance(probabilities, dict):
        numbers = [
            float(v) for v in probabilities.values()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 <= v <= 1
        ]
        if numbers:
            return max(numbers)
    return None


def min_confidence(answers):
    """The lowest answer confidence in a batch (rounded), or None when no answer carries one."""
    values = [c for c in (answer_confidence(a) for a in (answers.values() if isinstance(answers, dict) else [])) if c is not None]
    return round(min(values), CONFIDENCE_DIGITS + 1) if values else None


def token_count(usage, field):
    """The token count of a TypeSafe Usage object; None (kept as null) when not reported."""
    value = usage.get(field) if isinstance(usage, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def failure_outcome(exc):
    """The usage-log outcome for a failed request: unavailable:<http_<code>|timeout|malformed|down>."""
    status = failure_status(exc) if isinstance(exc, JevError) else getattr(exc, "code", None)
    if isinstance(status, int):
        return OUTCOME_UNAVAILABLE + "http_%d" % status
    cause = exc.__cause__ if isinstance(exc, JevError) and exc.__cause__ is not None else exc
    reason = getattr(cause, "reason", None)
    if isinstance(cause, (TimeoutError, socket.timeout)) or isinstance(reason, (TimeoutError, socket.timeout)):
        return OUTCOME_UNAVAILABLE + "timeout"
    if isinstance(cause, ValueError):  # JSONDecodeError: the reply was not JSON
        return OUTCOME_UNAVAILABLE + "malformed"
    return OUTCOME_UNAVAILABLE + "down"


def log_usage(tag, answers, response, started, saved_bytes=None, n_questions=None, outcome=None):
    """Best-effort schema-v2 call record. `response` may be {} for a failed call; null token counts stay null.

    saved_bytes (optional) is the log bytes a frontier-model session did not have to read (bytes_in - bytes_kept)."""
    usage = response.get("usage") if isinstance(response, dict) else None
    floor_value = min_confidence(answers)
    if outcome is None:
        outcome = OUTCOME_BELOW_FLOOR if floor_value is not None and floor_value < CONFIDENCE_FLOOR else OUTCOME_OK
    record = base_record(KIND_CALL, tag)
    record.update({
        "model": response.get("model") if isinstance(response, dict) else None,
        "n_questions": n_questions if n_questions is not None else (len(answers) if hasattr(answers, "__len__") else 0),
        "latency_ms": int((time.time() - started) * MS_PER_SEC),
        "outcome": outcome,
        "min_confidence": floor_value,
        "input_tokens": token_count(usage, "input_tokens"),
        "output_tokens": token_count(usage, "output_tokens"),
    })
    if isinstance(saved_bytes, int) and not isinstance(saved_bytes, bool) and saved_bytes > 0 and outcome in (OUTCOME_OK, OUTCOME_BELOW_FLOOR):
        record["saved_bytes"] = saved_bytes
    append_record(record)


MAX_SCRUB_DEPTH = 8


def scrub_state(value, depth=0):
    """Return `value` with every string passed through jev_ci_class.redact (private-key blocks over the whole string,
    fail closed, then linear per-line secret patterns). This is the single egress chokepoint for ALL helpers, applied
    to both `state` and `questions` so no helper can leak credentials through either payload field. Raises JevError when
    the redactor cannot be loaded or the structure is nested deeper than MAX_SCRUB_DEPTH."""
    if isinstance(value, str):
        return _redactor().redact(value)
    if depth >= MAX_SCRUB_DEPTH and isinstance(value, (dict, list, tuple)):
        raise JevError("state too deeply nested to scrub")
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(key, str):  # string keys carry text too: scrub them
                key = _redactor().redact(key)
                base, count = key, 1
                while key in out:  # two keys can scrub to the same text; never drop a value
                    count += 1
                    key = "%s#%d" % (base, count)
            out[key] = scrub_state(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [scrub_state(item, depth + 1) for item in value]
    return value


def _redactor():
    try:
        import jev_ci_class  # same directory as this file; imported late because jev_ci_class imports jev
    except ImportError as exc:
        raise JevError("redactor unavailable") from exc
    return jev_ci_class


def _content_encoding(reply):
    """Return lowercased Content-Encoding header value, or '' when absent (handles test doubles cleanly)."""
    headers = getattr(reply, "headers", None)
    if headers is None:
        return ""
    value = headers.get("Content-Encoding")
    if value is None:
        value = headers.get("content-encoding")
    return value.strip().lower() if isinstance(value, str) else ""


def call_jev(state, questions, model=None, timeout=DEFAULT_TIMEOUT_SECS, tag="", saved_bytes=None):
    """POST one batch and return the answers dict, or raise JevError (fail closed). Every attempt is logged (log_usage)."""
    import urllib.request
    resolved_model = (os.environ.get(JEV_MODEL_ENV) or JEV_MODEL) if model is None else model
    if not isinstance(resolved_model, str) or not resolved_model.strip() or resolved_model.strip() in UNPINNED_MODELS:
        raise JevError("jev model pin unavailable or unpinned")
    resolved_model = resolved_model.strip()
    body = build_request_body(scrub_state(state), scrub_state(questions), resolved_model)
    url = endpoint()
    headers = {
        "Authorization": "Bearer " + read_api_key(),
        "Content-Type": "application/json",
        "Accept-Encoding": "gzip",
    }
    request = urllib.request.Request(url, data=body, method="POST", headers=headers)
    started = time.time()
    count = len(questions) if hasattr(questions, "__len__") else 0
    try:
        with open_url(request, timeout) as reply:
            raw_body = reply.read(MAX_RESPONSE_BYTES + 1)
            if len(raw_body) > MAX_RESPONSE_BYTES:
                raise JevError("response too large")
            if _content_encoding(reply) in ("gzip", "x-gzip"):
                import gzip
                import io
                with gzip.GzipFile(fileobj=io.BytesIO(raw_body)) as gz:
                    raw_body = gz.read(MAX_RESPONSE_BYTES + 1)
                if len(raw_body) > MAX_RESPONSE_BYTES:
                    raise JevError("response too large")
            response = json.loads(raw_body)
    except Exception as exc:  # network, TLS, HTTP status, JSON: all fail closed
        log_usage(tag, {}, {}, started, n_questions=count, outcome=failure_outcome(exc))
        raise JevError("request failed (" + type(exc).__name__ + ")") from exc
    if not isinstance(response, dict) or "answers" not in response:
        log_usage(tag, {}, {}, started, n_questions=count, outcome=OUTCOME_UNAVAILABLE + "malformed")
        raise JevError("no answers")
    answers = response["answers"]
    log_usage(tag, answers, response, started, saved_bytes=saved_bytes, n_questions=count)
    return answers


def failure_status(exc):
    """The HTTP status of the failure behind a JevError (its __cause__), or None when it was not an HTTP status."""
    cause = getattr(exc, "__cause__", None)
    code = getattr(cause, "code", None)
    return code if isinstance(code, int) else None


def tokens_exceeded(exc):
    """True when the failure is the 400 `max_tokens_exceeded` (state over the model context); the body is probed, never printed."""
    if failure_status(exc) != TOKENS_EXCEEDED_CODE:
        return False
    try:
        body = exc.__cause__.read(ERROR_BODY_PROBE_BYTES)
    except Exception:  # unreadable error body: treat as a plain failure
        return False
    return TOKENS_EXCEEDED_MARKER.encode() in (body if isinstance(body, bytes) else str(body).encode())


def call_with_backoff(state, questions, timeout=DEFAULT_TIMEOUT_SECS, tag="", saved_bytes=None):
    """call_jev with exponential backoff on 429/529 (at most RETRY_MAX retries); any other failure raises at once."""
    attempt = 0
    while True:
        try:
            return call_jev(state, questions, timeout=timeout, tag=tag, saved_bytes=saved_bytes)
        except JevError as exc:
            if failure_status(exc) not in RETRY_STATUS_CODES or attempt >= RETRY_MAX:
                raise
            time.sleep(BACKOFF_BASE_SECS * (2 ** attempt))
            attempt += 1


def confidence(answer, default_choice):
    """Finite probability shown to humans in [0, 1]: explicit confidence, else the chosen option's probability, else 0.0."""
    if not isinstance(answer, dict):
        return 0.0
    explicit = answer.get("confidence")
    if isinstance(explicit, (int, float)) and not isinstance(explicit, bool) and math.isfinite(explicit) and 0 <= explicit <= 1:
        return round(float(explicit), CONFIDENCE_DIGITS)
    probabilities = answer.get("probabilities")
    if isinstance(probabilities, dict):
        chosen = answer.get("choice", default_choice)
        chosen_prob = probabilities.get(chosen)
        if (isinstance(chosen_prob, (int, float)) and not isinstance(chosen_prob, bool)
                and math.isfinite(chosen_prob) and 0 <= chosen_prob <= 1):
            return round(float(chosen_prob), CONFIDENCE_DIGITS)
    return 0.0


def run_gh(args):
    """Run `gh <args>` and return stdout text, or None on any failure (helpers are fail-safe)."""
    import subprocess
    try:
        done = subprocess.run(["gh"] + list(args), capture_output=True, text=True, check=False,
                              timeout=GH_TIMEOUT_SECS)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def main(argv=None):
    import argparse
    import toon
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state")
    parser.add_argument("--state-file")
    parser.add_argument("--state-json")
    parser.add_argument("--questions", required=True)
    parser.add_argument("--model", default=None)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECS)
    parser.add_argument("--tag", default="")
    parser.add_argument("--format", choices=toon.FORMATS, default=toon.DEFAULT_FORMAT, help="stdout format (json is for machines)")
    opts = parser.parse_args(argv)
    try:
        if opts.state is not None:
            state = opts.state
        elif opts.state_file:
            state = pathlib.Path(opts.state_file).read_text(encoding="utf-8")
        elif opts.state_json:
            state = json.loads(pathlib.Path(opts.state_json).read_text(encoding="utf-8"))
        else:
            return EXIT_FAIL_CLOSED
        questions = json.loads(pathlib.Path(opts.questions).read_text(encoding="utf-8"))
        answers = call_jev(state, questions, opts.model, opts.timeout, opts.tag)
        text = toon.render(answers, opts.format)
    except (JevError, OSError, ValueError) as exc:  # ToonError is a ValueError
        sys.stderr.write("jev: " + str(exc) + "\n")
        return EXIT_FAIL_CLOSED
    print(text)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
