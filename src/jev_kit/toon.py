#!/usr/bin/env python3
"""Stdlib TOON (Token-Oriented Object Notation) encoder/decoder, plus shared --format helpers.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

encode(obj) -> str and decode(str) -> obj are lossless for JSON-shaped data (None, bool, int, float, str, list, tuple
as list, dict with str keys). Layout:
  - objects are `key: value` lines, nested objects indented two spaces;
  - arrays of scalars are inline: `xs[3]: 1,2,3`;
  - arrays of dicts with identical scalar-valued keys are tabular: `rows[2]{id,name}:` then one indented CSV row each;
  - any other array is a `[N]:` list of `- item` lines (an item that is an object puts its first field after the dash);
  - strings are quoted only when needed (empty, edge spaces, true/false/null, number-like, or containing any of
    , : " \\ [ ] { } - at the start, or a control character).
Deliberate deviations from the TOON v3 spec (all lossless and self-consistent): control characters are escaped as
\\uXXXX; the only delimiter is the comma (no tab or pipe delimiters); keys are never folded into dotted paths;
unquoted leading-zero tokens (`05`) are rejected on decode (TOON v3 reads them as strings).
decode() is strict: a bad indent, count, quote, escape or duplicate key raises ToonError.

CLI: toon.py [--decode] [file]   reads stdin by default; encode reads JSON and prints TOON, --decode prints compact
JSON. Exit 0 = ok, 2 = bad input (nothing on stdout).

Shared by every helper script: DEFAULT_FORMAT ("toon"), FORMATS, pop_format_flag(args), render(obj, fmt).
"""
import json
import math
import re
import sys

EXIT_OK = 0
EXIT_BAD_INPUT = 2
DEFAULT_FORMAT = "toon"
FORMAT_JSON = "json"
FORMATS = (DEFAULT_FORMAT, FORMAT_JSON)
FORMAT_FLAG = "--format"
INDENT = 2
DELIMITER = ","
NULL, TRUE, FALSE = "null", "true", "false"
LIST_DASH = "-"
BARE_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
LEADING_ZERO_RE = re.compile(r"-?0[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")  # looks numeric but is not a TOON number
NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
COUNT_RE = re.compile(r"\[([0-9]+)\]")
QUOTE_TRIGGERS = frozenset(',:"\\[]{}')
NEEDS_QUOTE_RE = re.compile(r'[,:"\\\[\]{}\x00-\x1f\x7f]')
_NUMERIC_STARTS = frozenset("-0123456789")
_KEYWORD_STRINGS = frozenset((NULL, TRUE, FALSE))
CONTROL_LIMIT = 0x20
DEL_CODE = 0x7F
SIMPLE_ESCAPES = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
UNESCAPES = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t"}
HEX_DIGITS = 4
SCALAR_TYPES = (type(None), bool, int, float, str)


class ToonError(ValueError):
    """Raised for any value that cannot be encoded or any document that cannot be decoded."""


# --------------------------------------------------------------------------- encode

def _needs_quote(text):
    if not text or text != text.strip() or text in _KEYWORD_STRINGS or text[0] == LIST_DASH:
        return True
    if text[0] in _NUMERIC_STARTS and (NUMBER_RE.fullmatch(text) or LEADING_ZERO_RE.fullmatch(text)):
        return True
    return NEEDS_QUOTE_RE.search(text) is not None


def _quote(text):
    out = ['"']
    for char in text:
        if char in SIMPLE_ESCAPES:
            out.append(SIMPLE_ESCAPES[char])
        elif ord(char) < CONTROL_LIMIT or ord(char) == DEL_CODE:
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _string(text):
    return _quote(text) if _needs_quote(text) else text


def _key(key):
    if not isinstance(key, str):
        raise ToonError("object keys must be strings, got %s" % type(key).__name__)
    return key if BARE_KEY_RE.fullmatch(key) else _quote(key)


def _scalar(value):
    if value is None:
        return NULL
    if isinstance(value, bool):
        return TRUE if value else FALSE
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ToonError("non-finite float cannot be encoded")
        return repr(value)
    if isinstance(value, str):
        return _string(value)
    raise ToonError("unsupported type %s" % type(value).__name__)


def _is_scalar(value):
    return isinstance(value, SCALAR_TYPES)


def _tabular_fields(items):
    """Field names when every item is a dict with the same non-empty key set and scalar values, else None."""
    if not all(isinstance(item, dict) and item for item in items):
        return None
    fields = list(items[0])
    wanted = set(fields)
    for item in items:
        if set(item) != wanted or not all(isinstance(k, str) for k in item):
            return None
        if not all(_is_scalar(v) for v in item.values()):
            return None
    return fields


def _pad(level):
    return " " * (INDENT * level)


def _array(prefix, items, level, out):
    pad = _pad(level)
    count = len(items)
    if count == 0:
        out.append("%s%s[0]:" % (pad, prefix))
    elif all(_is_scalar(i) for i in items):
        out.append("%s%s[%d]: %s" % (pad, prefix, count, DELIMITER.join(_scalar(i) for i in items)))
    else:
        fields = _tabular_fields(items)
        if fields is not None:
            out.append("%s%s[%d]{%s}:" % (pad, prefix, count, DELIMITER.join(_key(f) for f in fields)))
            for item in items:
                out.append(_pad(level + 1) + DELIMITER.join(_scalar(item[f]) for f in fields))
        else:
            out.append("%s%s[%d]:" % (pad, prefix, count))
            for item in items:
                _list_item(item, level + 1, out)


def _list_item(item, level, out):
    lines = []
    _lines(item, level + 1, lines)
    if not lines:
        out.append(_pad(level) + LIST_DASH)  # empty object
        return
    lines[0] = "%s%s %s" % (_pad(level), LIST_DASH, lines[0][INDENT * (level + 1):])
    out.extend(lines)


def _field(key, value, level, out):
    name = _key(key)
    if isinstance(value, dict):
        out.append("%s%s:" % (_pad(level), name))
        _lines(value, level + 1, out)
    elif isinstance(value, (list, tuple)):
        _array(name, list(value), level, out)
    else:
        out.append("%s%s: %s" % (_pad(level), name, _scalar(value)))


def _lines(value, level, out):
    if isinstance(value, dict):
        for key, item in value.items():
            _field(key, item, level, out)
    elif isinstance(value, (list, tuple)):
        _array("", list(value), level, out)
    else:
        out.append(_pad(level) + _scalar(value))


def encode(obj):
    """Return the TOON text for obj (no trailing newline); raise ToonError for unsupported values."""
    out = []
    try:
        _lines(obj, 0, out)
    except RecursionError as exc:
        raise ToonError("document nests too deeply") from exc
    return "\n".join(out)


# --------------------------------------------------------------------------- decode

def _read_quoted(text, pos):
    """Parse the quoted string starting at text[pos]; return (value, index just past the closing quote)."""
    out = []
    i = pos + 1
    while i < len(text):
        char = text[i]
        if char == '"':
            return "".join(out), i + 1
        if char == "\\":
            i += 1
            if i >= len(text):
                break
            code = text[i]
            if code in UNESCAPES:
                out.append(UNESCAPES[code])
            elif code == "u":
                digits = text[i + 1:i + 1 + HEX_DIGITS]
                if len(digits) != HEX_DIGITS or not all(c in "0123456789abcdefABCDEF" for c in digits):
                    raise ToonError("bad \\u escape")
                out.append(chr(int(digits, 16)))
                i += HEX_DIGITS
            else:
                raise ToonError("bad escape \\%s" % code)
        else:
            out.append(char)
        i += 1
    raise ToonError("unterminated quoted string")


def _parse_scalar(token):
    token = token.strip(" ")
    if token == "":
        raise ToonError("empty value")
    if token[0] == '"':
        value, end = _read_quoted(token, 0)
        if end != len(token):
            raise ToonError("text after closing quote")
        return value
    if token == NULL:
        return None
    if token in (TRUE, FALSE):
        return token == TRUE
    if token[0] in _NUMERIC_STARTS and NUMBER_RE.fullmatch(token):
        try:
            number = float(token) if any(c in token for c in ".eE") else int(token)
        except ValueError as exc:
            raise ToonError("number out of range") from exc
        if isinstance(number, float) and not math.isfinite(number):
            raise ToonError("number out of range")
        return number
    if _needs_quote(token):
        raise ToonError("unquoted string needs quotes: %r" % token[:40])
    return token


def _split_cells(text):
    """Split on commas that are outside quotes."""
    if '"' not in text:
        return text.split(DELIMITER)
    cells = []
    start = 0
    i = 0
    in_quote = False
    while i < len(text):
        char = text[i]
        if in_quote:
            if char == "\\":
                i += 1
            elif char == '"':
                in_quote = False
        elif char == '"':
            in_quote = True
        elif char == DELIMITER:
            cells.append(text[start:i])
            start = i + 1
        i += 1
    if in_quote:
        raise ToonError("unterminated quoted string")
    cells.append(text[start:])
    return cells


def _parse_key_token(text, pos):
    """Return (key, next index) for a bare or quoted key at text[pos], or None."""
    if pos < len(text) and text[pos] == '"':
        return _read_quoted(text, pos)
    match = BARE_KEY_RE.match(text, pos)
    return (match.group(0), match.end()) if match else None


def _parse_line(text):
    """Split a `key[N]{f}: rest` / `[N]{f}: rest` line into (key, count, fields, rest); None when it is not one."""
    pos = 0
    key = None
    if not text.startswith("["):
        token = _parse_key_token(text, 0)
        if token is None:
            return None
        key, pos = token
    count = None
    match = COUNT_RE.match(text, pos)
    if match:
        count = int(match.group(1))
        pos = match.end()
    elif key is None:
        return None
    fields = None
    if count is not None and pos < len(text) and text[pos] == "{":
        fields, pos = _parse_fields(text, pos + 1)
    if pos >= len(text) or text[pos] != ":":
        return None
    pos += 1
    if pos < len(text) and text[pos] != " ":
        raise ToonError("missing space after colon")
    return key, count, fields, text[pos:].strip(" ")


def _parse_fields(text, pos):
    """Parse `a,"b c",d}` starting just after the opening brace; return (names, index past the closing brace)."""
    names = []
    while True:
        token = _parse_key_token(text, pos)
        if token is None:
            raise ToonError("bad field name in header")
        name, pos = token
        names.append(name)
        if pos < len(text) and text[pos] == DELIMITER:
            pos += 1
            continue
        if pos < len(text) and text[pos] == "}":
            return names, pos + 1
        raise ToonError("unterminated field list")


class _Parser:
    def __init__(self, text):
        self.lines = []
        for raw in text.split("\n"):
            raw = raw.rstrip("\r")
            if not raw.strip(" "):
                continue
            stripped = raw.lstrip(" ")
            indent = len(raw) - len(stripped)
            if stripped.startswith("\t") or indent % INDENT:
                raise ToonError("bad indentation: %r" % raw[:40])
            self.lines.append((indent, stripped))
        self.i = 0

    def peek(self):
        return self.lines[self.i] if self.i < len(self.lines) else None

    def document(self):
        if not self.lines:
            return {}
        indent, text = self.lines[0]
        if indent:
            raise ToonError("document must start at column 0")
        value = self.node(0)
        if self.i != len(self.lines):
            raise ToonError("unexpected content after the document")
        del text
        return value

    def node(self, indent):
        """Parse the value whose first line is at self.i with the given indent."""
        _, text = self.lines[self.i]
        if text == LIST_DASH or text.startswith(LIST_DASH + " "):
            raise ToonError("list item outside a list")
        parsed = _parse_line(text)
        if parsed is None:
            self.i += 1
            return _parse_scalar(text)
        if parsed[0] is None:  # anonymous array header
            self.i += 1
            return self.value_after(parsed, indent)
        return self.object(indent)

    def object(self, indent):
        result = {}
        while True:
            nxt = self.peek()
            if nxt is None or nxt[0] < indent:
                return result
            if nxt[0] > indent:
                raise ToonError("unexpected indentation: %r" % nxt[1][:40])
            parsed = _parse_line(nxt[1])
            if parsed is None or parsed[0] is None:
                raise ToonError("expected `key: value`, got %r" % nxt[1][:40])
            if parsed[0] in result:
                raise ToonError("duplicate key %r" % parsed[0])
            self.i += 1
            result[parsed[0]] = self.value_after(parsed, indent)

    def value_after(self, parsed, indent):
        _, count, fields, rest = parsed
        child = indent + INDENT
        if count is None:
            if rest:
                return _parse_scalar(rest)
            nxt = self.peek()
            return self.object(child) if nxt is not None and nxt[0] == child else {}
        if fields is not None:
            if rest:
                raise ToonError("tabular header must not carry inline values")
            return self.rows(count, fields, child)
        if rest:
            cells = [_parse_scalar(c) for c in _split_cells(rest)]
            if len(cells) != count:
                raise ToonError("array count %d but %d values" % (count, len(cells)))
            return cells
        if count == 0:
            return []
        return self.items(count, child)

    def rows(self, count, fields, indent):
        out = []
        for _ in range(count):
            nxt = self.peek()
            if nxt is None or nxt[0] != indent:
                raise ToonError("tabular array short of rows")
            cells = _split_cells(nxt[1])
            if len(cells) != len(fields):
                raise ToonError("row has %d cells for %d fields" % (len(cells), len(fields)))
            self.i += 1
            row = {}
            for name, cell in zip(fields, cells):
                if name in row:
                    raise ToonError("duplicate field %r" % name)
                row[name] = _parse_scalar(cell)
            out.append(row)
        return out

    def items(self, count, indent):
        out = []
        for _ in range(count):
            nxt = self.peek()
            if nxt is None or nxt[0] != indent or not (nxt[1] == LIST_DASH or nxt[1].startswith(LIST_DASH + " ")):
                raise ToonError("list array short of items")
            rest = nxt[1][len(LIST_DASH):].lstrip(" ")
            if not rest:
                self.i += 1
                out.append({})
                continue
            self.lines[self.i] = (indent + INDENT, rest)
            out.append(self.node(indent + INDENT))
        return out


def decode(text):
    """Parse TOON text into JSON-shaped data; raise ToonError on anything malformed."""
    if not isinstance(text, str):
        raise ToonError("decode needs str")
    try:
        return _Parser(text).document()
    except RecursionError as exc:
        raise ToonError("document nests too deeply") from exc


# --------------------------------------------------------------------------- shared --format helpers

def pop_format_flag(args):
    """Remove --format X / --format=X from an argv list; return (format, remaining). Raises ToonError on a bad value."""
    chosen = DEFAULT_FORMAT
    rest = []
    items = list(args)
    i = 0
    while i < len(items):
        item = items[i]
        if item == FORMAT_FLAG:
            if i + 1 >= len(items):
                raise ToonError("--format needs a value")
            chosen = items[i + 1]
            i += 2
            continue
        if item.startswith(FORMAT_FLAG + "="):
            chosen = item.split("=", 1)[1]
            i += 1
            continue
        rest.append(item)
        i += 1
    if chosen not in FORMATS:
        raise ToonError("--format must be one of %s" % ", ".join(FORMATS))
    return chosen, rest


def render(obj, fmt=DEFAULT_FORMAT):
    """Text for obj in the requested format ('toon' or 'json')."""
    if fmt == FORMAT_JSON:
        return json.dumps(obj)
    if fmt == DEFAULT_FORMAT:
        return encode(obj)
    raise ToonError("unknown format %r" % fmt)


# --------------------------------------------------------------------------- CLI

def main(argv=None):
    import argparse
    import pathlib
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--decode", action="store_true", help="read TOON, print compact JSON")
    parser.add_argument("file", nargs="?", default="-", help="input file (default: stdin)")
    opts = parser.parse_args(argv)
    try:
        if opts.file == "-":
            text = sys.stdin.read()
        else:
            text = pathlib.Path(opts.file).read_text(encoding="utf-8")
        if opts.decode:
            result = json.dumps(decode(text))
        else:
            result = encode(json.loads(text))
    except (OSError, ValueError) as exc:  # ToonError and JSON errors are ValueErrors
        sys.stderr.write("toon: %s\n" % exc)
        return EXIT_BAD_INPUT
    sys.stdout.write(result + "\n")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
