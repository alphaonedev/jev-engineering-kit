#!/usr/bin/env python3
"""Unit tests for jev-engineering-kit core library and redaction/telemetry helpers.

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.
"""
import calendar
import concurrent.futures
import gzip
import io
import json
import math
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src" / "jev_kit"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import jev  # noqa: E402
import jev_ci_class  # noqa: E402
import jev_logcut  # noqa: E402
import jev_route  # noqa: E402
import jev_usage  # noqa: E402
import toon  # noqa: E402

SCRATCH_ROOT = REPO_ROOT / ".local-runs" / "tmp"


def _make_scratch_dir():
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="jev-test-", dir=str(SCRATCH_ROOT))


class _FakeResponse:
    def __init__(self, payload, headers=None, compress=False, raw_bytes=None):
        if raw_bytes is not None:
            data = raw_bytes
        else:
            data = json.dumps(payload).encode("utf-8")
            if compress:
                data = gzip.compress(data)
        self._buf = io.BytesIO(data)
        if headers is not None:
            self.headers = headers

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestJevCore(unittest.TestCase):
    def test_nan_and_inf_confidence_rejected(self):
        for bad in (float("nan"), float("inf"), float("-inf"), -0.1, 1.1, True, False, "0.9", None):
            self.assertIsNone(jev.noul_probability({"noul": bad}))
            self.assertIsNone(jev.answer_confidence({"confidence": bad}))
            self.assertIsNone(jev.answer_confidence({"probabilities": {"a": bad}}))
            self.assertEqual(jev.confidence({"confidence": bad, "choice": "a", "probabilities": {"a": bad}}, "a"), 0.0)

        self.assertAlmostEqual(jev.noul_probability({"noul": 0.85}), 0.85)
        self.assertAlmostEqual(jev.answer_confidence({"noul": 0.15}), 0.85)
        self.assertAlmostEqual(jev.answer_confidence({"confidence": 0.91}), 0.91)
        self.assertEqual(jev.confidence({"choice": "ok", "probabilities": {"ok": 0.876}}, "unknown"), 0.88)

    def test_model_pin_defaults_and_rejects_unpinned(self):
        self.assertEqual(jev.DEFAULT_JEV_MODEL, "jev-1.13.0")
        self.assertNotEqual(jev.JEV_MODEL, "jev-latest")
        self.assertTrue(bool(jev.JEV_MODEL))
        self.assertEqual(jev.JEV_MODEL_ENV, "JEV_MODEL")
        self.assertEqual(jev.JEV_USAGE_LOG_ENV, "JEV_USAGE_LOG")

        for bad_model in ("", "   ", "jev-latest", "latest"):
            with self.assertRaises(jev.JevError):
                jev.call_jev("hello", {"q": {"type": "noul", "instructions": "ok?"}}, model=bad_model)

    def test_endpoint_https_and_loopback_enforcement(self):
        with mock.patch.dict(os.environ, {jev.JEV_ENDPOINT_ENV: "https://api.typesafe.ai/v1/systemone"}):
            self.assertEqual(jev.endpoint(), "https://api.typesafe.ai/v1/systemone")
        for ok_loopback in ("http://127.0.0.1:8080/v1", "http://localhost:9000/v1", "http://[::1]:8080/v1"):
            with mock.patch.dict(os.environ, {jev.JEV_ENDPOINT_ENV: ok_loopback}):
                self.assertEqual(jev.endpoint(), ok_loopback)
        for bad_url in ("http://api.typesafe.ai/v1/systemone", "http://example.com/v1", "ftp://api.typesafe.ai/v1", "file:///etc/passwd"):
            with mock.patch.dict(os.environ, {jev.JEV_ENDPOINT_ENV: bad_url}):
                with self.assertRaises(jev.JevError):
                    jev.endpoint()

    def test_no_redirect_refuses_3xx(self):
        handler = jev._NoRedirect()
        req = urllib.request.Request("https://api.typesafe.ai/v1/systemone", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
        self.assertEqual(ctx.exception.code, 302)

    def test_call_jev_scrubs_both_state_and_questions_and_isolates_usage_log(self):
        captured = {}
        state_secret = "AKIA" + "IOSFODNN7EXAMPLE"
        question_secret = "ghp_" + ("A1b2C3d4E5f6G7h8I9j0K1L2M3N4")
        fake_reply = {
            "model": "jev-1.13.0",
            "answers": {"q1": {"noul": 0.92}},
            "usage": {"input_tokens": 120, "output_tokens": 12},
        }

        def fake_open(request, timeout):
            captured["body"] = json.loads(request.data.decode("utf-8"))
            captured["auth"] = request.get_header("Authorization")
            return _FakeResponse(fake_reply)

        with _make_scratch_dir() as tmp:
            log_file = pathlib.Path(tmp) / "nested" / "sub" / "jev-usage.jsonl"
            env = {
                jev.API_KEY_ENV: "test-key-never-logged",
                jev.JEV_USAGE_LOG_ENV: str(log_file),
                jev.JEV_MODEL_ENV: "jev-1.13.0",
            }
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(jev, "open_url", side_effect=fake_open):
                answers = jev.call_jev(
                    {"log": "aws=" + state_secret},
                    {"q1": {"type": "noul", "instructions": "Check token " + question_secret}},
                    tag="unit-test",
                    saved_bytes=4096,
                )

            self.assertEqual(answers, {"q1": {"noul": 0.92}})
            sent_text = json.dumps(captured["body"])
            self.assertNotIn(state_secret, sent_text)
            self.assertNotIn(question_secret, sent_text)
            self.assertIn(jev_ci_class.REDACTED, captured["body"]["state"]["log"])
            self.assertIn(jev_ci_class.REDACTED, captured["body"]["questions"]["q1"]["instructions"])
            self.assertEqual(captured["body"]["model"], "jev-1.13.0")

            self.assertTrue(log_file.is_file())
            lines = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["v"], jev.USAGE_SCHEMA_VERSION)
            self.assertEqual(rec["kind"], jev.KIND_CALL)
            self.assertEqual(rec["tag"], "unit-test")
            self.assertEqual(rec["outcome"], jev.OUTCOME_OK)
            self.assertEqual(rec["input_tokens"], 120)
            self.assertEqual(rec["output_tokens"], 12)
            self.assertEqual(rec["saved_bytes"], 4096)
            self.assertNotIn("test-key-never-logged", lines[0])
            self.assertNotIn(state_secret, lines[0])
            self.assertNotIn(question_secret, lines[0])

    def test_gzip_response_decompression_and_compact_json_request(self):
        captured = {}
        fake_reply = {
            "model": "jev-1.13.0",
            "answers": {"q1": {"noul": 0.91}},
            "usage": {"input_tokens": 50, "output_tokens": 5},
        }

        def fake_open_gzip(request, timeout):
            captured["raw_data"] = request.data
            captured["accept_encoding"] = request.get_header("Accept-encoding")
            return _FakeResponse(fake_reply, headers={"Content-Encoding": "gzip"}, compress=True)

        with _make_scratch_dir() as tmp:
            log_file = pathlib.Path(tmp) / "jev-usage.jsonl"
            env = {
                jev.API_KEY_ENV: "test-key",
                jev.JEV_USAGE_LOG_ENV: str(log_file),
                jev.JEV_MODEL_ENV: "jev-1.13.0",
            }
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(jev, "open_url", side_effect=fake_open_gzip):
                answers = jev.call_jev({"a": 1, "b": [2, 3]}, {"q1": {"type": "noul", "instructions": "ok?"}}, tag="gzip-test")
            self.assertEqual(answers, {"q1": {"noul": 0.91}})
            self.assertEqual(captured["accept_encoding"], "gzip")
            # Compact JSON uses separators=(",", ":") with no extra spaces around ":" or ","
            raw_text = captured["raw_data"].decode("utf-8")
            self.assertIn('{"state":{"a":1,"b":[2,3]},"model":"jev-1.13.0","questions":', raw_text)

            # Explicit headers=None test double still works cleanly
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                jev, "open_url", return_value=_FakeResponse(fake_reply, headers=None)
            ):
                self.assertEqual(jev.call_jev("plain", {"q1": {"type": "noul", "instructions": "ok?"}}), {"q1": {"noul": 0.91}})

            # Corrupt gzip payload fails closed
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                jev, "open_url", return_value=_FakeResponse(None, headers={"Content-Encoding": "gzip"}, raw_bytes=b"not-gzip")
            ):
                with self.assertRaises(jev.JevError):
                    jev.call_jev("bad", {"q1": {"type": "noul", "instructions": "ok?"}})

            # Oversized raw response (> MAX_RESPONSE_BYTES) fails closed
            oversized_raw = b" " * (jev.MAX_RESPONSE_BYTES + 64)
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                jev, "open_url", return_value=_FakeResponse(None, headers={}, raw_bytes=oversized_raw)
            ):
                with self.assertRaises(jev.JevError):
                    jev.call_jev("big", {"q1": {"type": "noul", "instructions": "ok?"}})

            # Gzip zip-bomb (tiny compressed payload expanding past MAX_RESPONSE_BYTES) fails closed
            zip_bomb = gzip.compress(b"0" * (jev.MAX_RESPONSE_BYTES + 1024))
            self.assertLess(len(zip_bomb), 32 * 1024)
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                jev, "open_url", return_value=_FakeResponse(None, headers={"Content-Encoding": "gzip"}, raw_bytes=zip_bomb)
            ):
                with self.assertRaises(jev.JevError):
                    jev.call_jev("bomb", {"q1": {"type": "noul", "instructions": "ok?"}})

    def test_concurrent_append_record_and_cached_opener_refuses_3xx(self):
        opener1 = jev._get_opener()
        opener2 = jev._get_opener()
        self.assertIs(opener1, opener2)
        redirect_handlers = [h for h in opener1.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertTrue(redirect_handlers)
        req = urllib.request.Request("https://api.typesafe.ai/v1/systemone", method="POST")
        for code in (301, 302, 307, 308):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                redirect_handlers[0].redirect_request(req, None, code, "Redirect", {}, "https://evil.example/steal")
            self.assertEqual(ctx.exception.code, code)

        with _make_scratch_dir() as tmp:
            log_file = pathlib.Path(tmp) / "concurrent-usage.jsonl"
            env = {jev.JEV_USAGE_LOG_ENV: str(log_file)}
            with mock.patch.dict(os.environ, env, clear=False):
                def worker(tid):
                    for idx in range(25):
                        ok = jev.append_record({"tid": tid, "idx": idx, "pad": "x" * 120})
                        if not ok:
                            raise AssertionError("append_record returned False")

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    futs = [pool.submit(worker, t) for t in range(8)]
                    for fut in futs:
                        fut.result()

            lines = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 200)
            parsed = [json.loads(line) for line in lines]
            pairs = {(rec["tid"], rec["idx"]) for rec in parsed}
            self.assertEqual(len(pairs), 200)

    def test_lazy_imports_keep_heavy_modules_out_of_cold_import(self):
        code = (
            f"import sys; sys.path.insert(0, {str(SRC_DIR)!r}); import jev; "
            "heavy = [m for m in ('urllib.request', 'urllib.error', 'http.client', 'ssl', 'subprocess', 'argparse', 'gzip') "
            "if m in sys.modules]; "
            "print(','.join(heavy))"
        )
        out = subprocess.check_output([sys.executable, "-c", code], text=True).strip()
        self.assertEqual(out, "")


class TestToon(unittest.TestCase):
    def test_roundtrip_all_shapes(self):
        doc = {
            "meta": {"version": 2, "active": True, "empty": None, "ratio": 0.875},
            "scalars": [1, 2, 3, "ok", "true", "null", "05", "", " spaced ", "-dash", "a,b:c\"d\ne"],
            "rows": [
                {"id": "m-1", "status": "ok", "ms": 94, "score": 0.95},
                {"id": "m-2", "status": "ok", "ms": 112, "score": 0.88},
                {"id": "m-3", "status": "below_floor", "ms": 103, "score": 0.62},
            ],
            "mixed": [{"k": [1, 2]}, "plain", {}],
            "empty_list": [],
            "empty_obj": {},
        }
        encoded = toon.encode(doc)
        self.assertEqual(toon.decode(encoded), doc)

    def test_uniform_records_smaller_than_65_percent_of_json(self):
        records = [
            {
                "id": "cve-2026-%04d" % i,
                "package": "example-pkg-%d" % (i % 7),
                "severity": "medium",
                "reachable": False,
                "confidence": 0.91,
                "action": "defer",
            }
            for i in range(40)
        ]
        toon_bytes = len(toon.encode({"findings": records}).encode("utf-8"))
        json_bytes = len(json.dumps({"findings": records}, separators=(",", ":")).encode("utf-8"))
        self.assertLess(toon_bytes / json_bytes, 0.65)
        self.assertEqual(toon.decode(toon.encode({"findings": records})), {"findings": records})

    def test_strict_errors(self):
        with self.assertRaises(toon.ToonError):
            toon.encode({"bad": float("nan")})
        with self.assertRaises(toon.ToonError):
            toon.decode("a: 1\na: 2")
        with self.assertRaises(toon.ToonError):
            toon.decode("xs[3]: 1,2")
        with self.assertRaises(toon.ToonError):
            toon.decode("a: \"unterminated")

    def test_encode_decode_parity_quotes_numbers_leading_zeros_control_chars(self):
        edge_strings = [
            "",
            "plain",
            " spaced",
            "spaced ",
            "true",
            "false",
            "null",
            "-",
            "-flag",
            "0",
            "42",
            "-42",
            "3.14",
            "1e5",
            "00",
            "05",
            "-07",
            "007.5",
            "a,b",
            "a:b",
            'a"b',
            "a\\b",
            "a[b]c",
            "a{b}c",
            "line1\nline2",
            "tab\there",
            "cr\rhere",
            "nul\x00byte",
            "ctrl\x1fend",
            "del\x7fchar",
            "0x1234",
            "123abc",
            "ok-value_1.2",
        ]
        doc = {
            "edges": edge_strings,
            "tabular_plain": [
                {"id": "r1", "val": "alpha", "n": 1},
                {"id": "r2", "val": "beta", "n": 2},
            ],
            "tabular_quoted": [
                {"id": "r1", "val": "a,b", "note": 'say "hi"'},
                {"id": "r2", "val": "05", "note": "line1\nline2"},
            ],
        }
        encoded = toon.encode(doc)
        self.assertEqual(toon.decode(encoded), doc)
        # Verify _split_cells fast path (no quotes) and quote-aware path match
        self.assertEqual(toon._split_cells("a,b,c"), ["a", "b", "c"])
        self.assertEqual(toon._split_cells("a\\,b"), ["a\\", "b"])
        self.assertEqual(toon._split_cells(""), [""])
        self.assertEqual(toon._split_cells('"a,b",c,"d\\"e"'), ['"a,b"', "c", '"d\\"e"'])
        # Verify control chars and leading zeros are quoted
        for must_quote in ("05", "-07", "nul\x00byte", "ctrl\x1fend", "del\x7fchar", "a,b", "true"):
            self.assertTrue(toon._needs_quote(must_quote), must_quote)
        for no_quote in ("plain", "0x1234", "123abc", "ok-value_1.2"):
            self.assertFalse(toon._needs_quote(no_quote), no_quote)


class TestRedaction(unittest.TestCase):
    def test_pem_aws_jwt_gh_pat_bearer_and_url_redaction(self):
        pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        gh_pat = "ghp_" + "1234567890abcdefghij1234567890"
        gh_fine = "github_pat_" + "11ABCDEFG_0123456789abcdef"
        bearer = "superSecretBearerToken12345"
        url_pw = "s3cr3tPass"
        sample = "\n".join([
            "start ok",
            "-----BEGIN RSA PRIVATE KEY-----",
            pem_body,
            "-----END RSA PRIVATE KEY-----",
            "aws=" + aws_key,
            "jwt=" + jwt_tok,
            "pat=" + gh_pat,
            "fine=" + gh_fine,
            "Authorization: Bearer " + bearer,
            "postgres://alice:" + url_pw + "@db.internal:5432/app",
            "end ok",
        ])
        clean = jev_ci_class.redact(sample)
        for secret in (pem_body, aws_key, jwt_tok, gh_pat, gh_fine, bearer, url_pw):
            self.assertNotIn(secret, clean)
        self.assertIn("start ok", clean)
        self.assertIn("end ok", clean)

    def test_truncated_pem_without_begin_redacted(self):
        tail_chunk = "MIIEowIBAAKCAQEAt1234567890abcdefghijklmnopqrstuvwxyzABCDEF+/=="
        sample = "status: ok!\n" + tail_chunk + "\nABCD1234==\n-----END PRIVATE KEY-----\nafter"
        clean = jev_ci_class.redact(sample)
        self.assertNotIn(tail_chunk, clean)
        self.assertNotIn("ABCD1234==", clean)
        self.assertIn("status: ok!", clean)
        self.assertIn("after", clean)

    def test_straddling_cut_drops_split_token(self):
        # Cutting mid-token must drop the whole split token and end with <redacted>.
        text = "prefix verylongsensitivetokenvalue suffix"
        cut = jev_ci_class.redact_then_cut(text, 14)
        self.assertEqual(cut, "prefix " + jev_ci_class.REDACTED)
        self.assertNotIn("verylong", cut)

        # cut_at_end drops trailing partial token even when text is shorter than limit.
        cut_end = jev_ci_class.redact_then_cut("ok partialtok", 100, cut_at_end=True)
        self.assertEqual(cut_end, "ok " + jev_ci_class.REDACTED)
        self.assertNotIn("partialtok", cut_end)

    def test_fail_closed_on_internal_redactor_error(self):
        with mock.patch.object(jev_ci_class, "_key_material_pass", side_effect=RuntimeError("boom")):
            with mock.patch.object(sys, "stderr", io.StringIO()) as err:
                out = jev_ci_class.redact("secret=topsecret123")
            self.assertEqual(out, jev_ci_class.REDACTION_FAILED)
            self.assertNotIn("topsecret123", out)
            self.assertIn("RuntimeError", err.getvalue())

    def test_load_log_sized_refuses_symlink(self):
        with _make_scratch_dir() as tmp:
            real_file = pathlib.Path(tmp) / "real.log"
            real_file.write_text("error: test failed\n", encoding="utf-8")
            link_file = pathlib.Path(tmp) / "link.log"
            link_file.symlink_to(real_file)

            text_real, tag_real, size_real = jev_ci_class.load_log_sized(str(real_file), "")
            self.assertIn("error: test failed", text_real)
            self.assertEqual(tag_real, "file")
            self.assertGreater(size_real, 0)

            text_link, _, size_link = jev_ci_class.load_log_sized(str(link_file), "")
            self.assertEqual(text_link, "")
            self.assertEqual(size_link, 0)

    def test_ascii_fast_path_byte_for_byte_parity_with_non_ascii_fallback(self):
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        corpus = "\n".join([
            "2026-12-31T12:00:00Z INFO build step=compile status=ok elapsed=120ms",
            "Authorization: Bearer mixedCaseBearerSecret999",
            "authorization: bEaReR lowerUpperBearer888",
            "Authorization: Basic dXNlcjpwYXNz",
            "Authorization=Token tokSecretValue",
            "Authorization: Digest digestSecretValue",
            "api_token=tok12345",
            "API_KEY: key12345",
            "client_secret=sec12345",
            "db_password=pw12345",
            "user_passwd=pw67890",
            "admin_pwd=pw00000",
            "service_auth=auth9999",
            "vault_credential=cred1111",
            "cli --password=flagsecret --api-key=flagkey --token flagtok --secret flagsec --credential-file flagcred",
            "mysql -u root -pmySecretPass123 -P3306",
            "slack xoxb-1234567890-abcdefghij xoxp-0987654321-zyxwvutsrq",
            "openai sk-1234567890abcdefghij12345 anthropic sk-ant-1234567890abcdefghij12345",
            "jwt=" + jwt_tok,
            "postgres://alice:s3cr3tPass@db.internal:5432/app",
            "gh tokens: ghp_1234567890abcdefghij1234 gho_1234567890abcdefghij1234 ghu_1234567890abcdefghij1234 "
            "ghs_1234567890abcdefghij1234 ghr_1234567890abcdefghij1234 github_pat_11ABCDEF_0123456789",
            "aws=AKIAIOSFODNN7EXAMPLE",
            "clean line with no triggers whatsoever 1234567890",
        ])
        self.assertTrue(corpus.isascii())
        fast_out = jev_ci_class.redact(corpus)
        # Appending a non-ASCII line forces _lines_patterns_pass onto the verbatim regex fallback path
        fallback_with_marker = jev_ci_class.redact(corpus + "\nnon-ascii-marker-\u00e9")
        fallback_out = fallback_with_marker.rsplit("\n", 1)[0]
        self.assertEqual(fast_out, fallback_out)
        # Confirm case-sensitive -P3306 was NOT redacted while -pmySecretPass123 WAS redacted
        self.assertIn("-P3306", fast_out)
        self.assertNotIn("mySecretPass123", fast_out)


class TestJevLogcutConcurrency(unittest.TestCase):
    def test_score_windows_concurrent_batches_deterministic_and_saved_bytes_once(self):
        texts = {str(i): f"window {i} text" for i in range(6)}
        seen_saved = []
        active = 0
        max_active = 0
        lock = threading.Lock()
        barrier = threading.Barrier(2, timeout=5)

        def fake_score_batch(batch_texts, question, saved_bytes=None):
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
                seen_saved.append((tuple(batch_texts.keys()), saved_bytes))
            try:
                barrier.wait()
                return {k: 0.1 * (int(k) + 1) for k in batch_texts}
            finally:
                with lock:
                    active -= 1

        with mock.patch.object(jev_logcut, "score_batch", side_effect=fake_score_batch):
            scores = jev_logcut.score_windows(texts, "what failed", per_call=3, saved_bytes=12345)

        self.assertEqual(max_active, 2)
        self.assertEqual(list(scores.keys()), ["0", "1", "2", "3", "4", "5"])
        self.assertAlmostEqual(scores["5"], 0.6)
        saved_map = dict(seen_saved)
        self.assertEqual(saved_map[("0", "1", "2")], 12345)
        self.assertIsNone(saved_map[("3", "4", "5")])

    def test_score_windows_tokens_exceeded_halving_and_budget_enforcement(self):
        texts = {str(i): f"window {i}" for i in range(4)}
        calls = []

        def fake_score_batch(batch_texts, question, saved_bytes=None):
            keys = tuple(batch_texts.keys())
            calls.append((keys, saved_bytes))
            if len(keys) == 4:
                err_resp = io.BytesIO(b'{"error": "max_tokens_exceeded"}')
                http_err = urllib.error.HTTPError("https://api.typesafe.ai/v1/systemone", 400, "Bad Request", {}, err_resp)
                raise jev.JevError("request failed (HTTPError)") from http_err
            return {k: 0.9 for k in keys}

        with mock.patch.object(jev_logcut, "score_batch", side_effect=fake_score_batch):
            scores = jev_logcut.score_windows(texts, "what failed", per_call=4, saved_bytes=9999)

        self.assertEqual(scores, {"0": 0.9, "1": 0.9, "2": 0.9, "3": 0.9})
        self.assertEqual(calls, [
            (("0", "1", "2", "3"), 9999),
            (("0", "1"), 9999),
            (("2", "3"), None),
        ])

        with self.assertRaises(jev.JevError):
            jev_logcut.score_windows(texts, "what failed", per_call=1, saved_bytes=100)


class TestJevUsage(unittest.TestCase):
    def test_usage_aggregation_marks_measure_and_percentiles(self):
        now = time.time()
        ts = time.strftime(jev.UTC_TIME_FORMAT, time.gmtime(now - 60))
        lines = [
            json.dumps({
                "v": 2, "kind": "call", "ts": ts, "node": "build-1", "agent": "coder-1", "session": "s1",
                "tag": "logcut", "outcome": "ok", "latency_ms": 100, "n_questions": 10,
                "input_tokens": 500, "output_tokens": 50, "saved_bytes": 40000,
            }),
            json.dumps({
                "v": 2, "kind": "call", "ts": ts, "node": "build-1", "agent": "coder-1", "session": "s1",
                "tag": "logcut", "outcome": "below_floor", "latency_ms": 200, "n_questions": 8,
                "input_tokens": None, "output_tokens": None, "saved_bytes": 20000,
            }),
            json.dumps({
                "v": 2, "kind": "mark", "ts": ts, "node": "build-1", "agent": "coder-1", "session": "s1",
                "tag": "logcut", "decision": "followed", "reason": "kept top 3 windows",
            }),
            json.dumps({
                "v": 2, "kind": "measure", "ts": ts, "node": "build-1", "agent": "coder-1", "session": "s1",
                "tag": "recall", "saved_bytes": 8000,
            }),
            "not valid json {{{",
        ]
        with _make_scratch_dir() as tmp:
            log_file = pathlib.Path(tmp) / "jev-usage.jsonl"
            log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
            summary, rows, _ = jev_usage.report(str(log_file), ("days=7", 7 * 86400), now)

        self.assertIn("calls=2", summary)
        self.assertIn("unreported=1", summary)
        self.assertIn("skipped=1", summary)
        self.assertIn("saved_tokens_est=17000", summary)  # (40000 + 20000 + 8000) // 4
        by_tag = {r["tag"]: r for r in rows}
        self.assertEqual(by_tag["logcut"]["calls"], 2)
        self.assertEqual(by_tag["logcut"]["ok"], 1)
        self.assertEqual(by_tag["logcut"]["below_floor"], 1)
        self.assertEqual(by_tag["logcut"]["followed"], 1)
        self.assertEqual(by_tag["logcut"]["p50_ms"], 100)
        self.assertEqual(by_tag["logcut"]["p95_ms"], 200)
        self.assertEqual(by_tag["recall"]["saved_tokens_est"], 2000)

    def test_remote_node_and_path_validation(self):
        self.assertTrue(jev_usage.valid_node("ci-runner-01.example.org"))
        self.assertFalse(jev_usage.valid_node("-oProxyCommand=id"))
        self.assertFalse(jev_usage.valid_node("host;rm -rf /"))
        self.assertTrue(jev_usage.valid_remote_path("~/.local/share/jev-kit/jev-usage.jsonl"))
        self.assertFalse(jev_usage.valid_remote_path("~/../../etc/passwd"))
        self.assertFalse(jev_usage.valid_remote_path("~/.env;id"))

    def test_parse_time_strict_utc_parity_and_rejections(self):
        valid = (
            "1970-01-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "2000-02-29T12:00:00Z",
            "2026-12-31T14:25:31Z",
            "2038-01-19T03:14:07Z",
            "9999-12-31T23:59:59Z",
        )
        for ts in valid:
            expected = calendar.timegm(time.strptime(ts, jev.UTC_TIME_FORMAT))
            self.assertEqual(jev_usage.parse_time(ts), expected, ts)

        invalid = (
            None,
            123456,
            "",
            "2026-12-31T14:25:31+00:00",
            "2026-12-31T14:25:31-05:00",
            "2026-12-31 14:25:31Z",
            "2026-12-31T14:25:31",
            "2026-12-31T14:25:31.0Z",
            "2026-12-31T14:25:31Z ",
            "2026-W01-1T03:04:05Z",
            "2026-02-29T00:00:00Z",
            "2026-01-02T24:00:00Z",
            "2026-1-2T3:4:5Z",
            "2026-01-02t03:04:05Z",
            "2026-01-02T03:04:05z",
        )
        for bad in invalid:
            self.assertIsNone(jev_usage.parse_time(bad), repr(bad))


class TestFormalProofJevHooks(unittest.TestCase):
    def test_route_class3_floor_for_formal_specs_audit_and_check_proofs(self):
        class3_paths = (
            "formal/lean/AiMemory/Spec/AuthorityOrigin.lean",
            "formal/lean/AiMemory/Spec/EnvelopeV3.lean",
            "formal/lean/Spec/Kernel.lean",
            "formal/spec/taint.lean",
            "crates/core/formal/lean/AiMemory/Spec/Lattice.lean",
            "formal/lean/AiMemory/Audit.lean",
            "formal/check_proofs.py",
            "formal/lean/check_proofs.py",
        )
        for path in class3_paths:
            cls, reason = jev_route.class_floor([path])
            self.assertEqual(cls, jev_route.CLASS_SECURITY, f"expected class 3 for {path}, got {cls} ({reason})")
        # Proof-tactic files without touching locked Spec/Audit/check_proofs (or security keywords) stay at Class 2.
        proof_cls, _ = jev_route.class_floor(["formal/lean/AiMemory/Proofs/EnvelopeV3.lean"])
        self.assertEqual(proof_cls, jev_route.CLASS_PRODUCT)
        # Proof files whose name itself hits a security glob (e.g. *auth*) still keep the Class 3 floor.
        auth_proof_cls, _ = jev_route.class_floor(["formal/lean/AiMemory/Proofs/AuthorityOrigin.lean"])
        self.assertEqual(auth_proof_cls, jev_route.CLASS_SECURITY)
        # Plain correspondence markdown remains low-risk (floor 0).
        doc_cls, _ = jev_route.class_floor(["formal/CORRESPONDENCE.md"])
        self.assertEqual(doc_cls, 0)

    def test_ci_class_deterministic_formal_proof_rules_and_priority(self):
        cases = (
            ("warning: declaration uses 'sorry'\n'taint_monotonic' depends on axioms: [propext, sorryAx]\n",
             "lean-sorry-or-axiom"),
            ("check_proofs: forbidden axiom in formal/lean/AiMemory/Spec/AuthorityOrigin.lean\n",
             "lean-sorry-or-axiom"),
            ("\x1b[31mCheck 1: foo.unwind.0\n  - Status: FAILURE\n  - Description: \"unwinding assertion loop 0\"\n"
             "VERIFICATION:- FAILED\x1b[0m\n",
             "kani-unwind-timeout"),
            ("SUMMARY:\n ** 1 of 12 failed\nFailed Checks: assertion failed: taint must stay true\n"
             "VERIFICATION:- FAILED\n",
             "kani-counterexample"),
            ("formal/lean/AiMemory/Proofs/EnvelopeV3.lean:42:6: error: unsolved goals\n",
             "lean-build-red"),
        )
        with _make_scratch_dir() as tmp:
            for idx, (body, expected) in enumerate(cases):
                log_path = pathlib.Path(tmp) / f"case_{idx}.log"
                log_path.write_text(body, encoding="utf-8")
                with mock.patch.object(jev, "call_jev", side_effect=AssertionError("must not call LLM")):
                    out = jev_ci_class.run(str(log_path), "owner/repo")
                self.assertEqual(out, f"CI-CLASS: {expected} p=1.0 file")
        # Non-formal logs return None from classify_formal_proof and fall through to Jev as usual.
        self.assertIsNone(jev_ci_class.classify_formal_proof("test result: FAILED. 0 passed; 1 failed"))
        self.assertIsNone(jev_ci_class.classify_formal_proof(jev_ci_class.REDACTION_FAILED))

    def test_logcut_prefilter_and_fallback_capture_kani_and_lean_signals(self):
        lines = [f"cbmc step {i}: routine progress" for i in range(1, 200)]
        lines[75] = "Status: FAILURE"
        lines[76] = "Failed Checks: operator_directive_dominance"
        lines[77] = "Concrete playback unit test generated"
        lines[140] = "formal/lean/AiMemory/Proofs/AuthorityOrigin.lean:18:2: unsolved goals"
        windows = jev_logcut.make_windows(lines, 10)
        selected = jev_logcut.prefilter(lines, windows, "why did kani harness fail")
        # Both windows containing the Kani failure (idx 7) and Lean failure (idx 14) must be kept.
        self.assertIn(7, selected)
        self.assertIn(14, selected)
        # Fallback mode (Jev unavailable) must keep the failing lines too.
        segs = jev_logcut.fallback_numbers(lines)
        kept_line_nos = {n for a, b in segs for n in range(a, b + 1)}
        self.assertTrue({76, 77, 78, 141}.issubset(kept_line_nos))


if __name__ == "__main__":
    unittest.main()
