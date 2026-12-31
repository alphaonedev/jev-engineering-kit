#!/usr/bin/env python3
"""Comprehensive unit, functional, and security-regression test suite for Batch B TypeSafe Jev helpers:
  - jev_soak_triage.py
  - jev_doc_drift.py
  - jev_bench_cluster.py

Copyright 2026 AlphaOne LLC. Licensed under the Apache License, Version 2.0.

All scratch files and isolated JEV_USAGE_LOG live under .local-runs/tmp-b
(NEVER /tmp or tmpfs, and NEVER writes to a user-level jev-usage.jsonl).
"""
import contextlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src" / "jev_kit"
SCRATCH_ROOT = REPO_ROOT / ".local-runs" / "tmp-b"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import jev  # noqa: E402
import jev_ci_class  # noqa: E402
import toon  # noqa: E402
import jev_soak_triage  # noqa: E402
import jev_doc_drift  # noqa: E402
import jev_bench_cluster  # noqa: E402

# Isolate JEV_USAGE_LOG inside .local-runs/tmp-b so tests NEVER write to the default user log.
DEFAULT_USAGE_LOG = pathlib.Path.home() / ".local" / "share" / "jev-kit" / "jev-usage.jsonl"
ISOLATED_USAGE_LOG = SCRATCH_ROOT / "jev-usage-test.jsonl"


def tearDownModule():
    if SCRATCH_ROOT.exists():
        shutil.rmtree(SCRATCH_ROOT, ignore_errors=True)

# Synthetic test secrets (never real credentials)
FAKE_PEM_BODY = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7FakeKeyBody1234567890"
FAKE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    + FAKE_PEM_BODY + "\n"
    "-----END RSA PRIVATE KEY-----"
)
FAKE_GH_PAT = "github_pat_11ABCDEFG_0123456789_FakeToken_XYZ987654"
FAKE_GHP = "ghp_1234567890abcdefghij1234567890abcd"
FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"
FAKE_SK = "sk-proj-Fake_OpenAI_Key_0123456789_abcdefghij"
FAKE_PG_PASS = "UltraSecretPgPass9988"
FAKE_PG_URL = "postgres://soakuser:%s@10.20.30.40:5432/aimem" % FAKE_PG_PASS
SECRET_MARKERS = (FAKE_PEM_BODY, FAKE_GH_PAT, FAKE_SK, FAKE_PG_PASS)


def _run_cli(module, argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = module.main(argv)
    return rc, buf.getvalue()


class _ScratchTestCase(unittest.TestCase):
    def setUp(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self._orig_usage_log = jev.JEV_USAGE_LOG
        self._orig_usage_env = os.environ.get("JEV_USAGE_LOG")
        jev.JEV_USAGE_LOG = ISOLATED_USAGE_LOG
        os.environ["JEV_USAGE_LOG"] = str(ISOLATED_USAGE_LOG)
        self.work = pathlib.Path(tempfile.mkdtemp(prefix="ut-", dir=str(SCRATCH_ROOT)))

    def tearDown(self):
        jev.JEV_USAGE_LOG = self._orig_usage_log
        if self._orig_usage_env is None:
            os.environ.pop("JEV_USAGE_LOG", None)
        else:
            os.environ["JEV_USAGE_LOG"] = self._orig_usage_env
        shutil.rmtree(self.work, ignore_errors=True)

    def write(self, rel, content):
        path = self.work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path


# ===========================================================================
# 1. jev_soak_triage.py tests
# ===========================================================================

class TestSoakTriage(_ScratchTestCase):
    def test_hard_error_deterministic_and_happy_path_ranking(self):
        n1 = (
            "2026-12-31T00:00:01Z INFO soak started\n"
            "2026-12-31T00:01:02Z thread 'worker' panicked at src/fed.rs:99: unwrap failed\n"
            "2026-12-31T00:02:03Z WARN peer 10.0.0.1:8080 req 550e8400-e29b-41d4-a716-446655440000 retry in 250ms attempt 1\n"
            "2026-12-31T00:02:05Z WARN peer 10.0.0.2:8081 req 11111111-2222-3333-4444-555555555555 retry in 410ms attempt 2\n"
            "2026-12-31T00:03:00Z WARN heartbeat slow 12ms on worker 4\n"
        )
        n2 = (
            "2026-12-31T00:02:10Z WARN peer 10.0.0.3:8082 req 22222222-3333-4444-5555-666666666666 retry in 900ms attempt 3\n"
            "2026-12-31T00:04:00Z FATAL pg pool exhausted\n"
            "2026-12-31T00:05:00Z HTTP 503 upstream timeout\n"
            "2026-12-31T00:06:00Z response status=502 bad gateway\n"
        )
        n3 = (
            "2026-12-31T00:07:00Z OOM killer invoked on worker\n"
            "2026-12-31T00:07:01Z process 4412 Killed\n"
            "2026-12-31T00:08:00Z ai-memory doctor check FAIL: wal lag\n"
            "2026-12-31T00:09:00Z verify-audit-trail hash chain FAIL\n"
            "2026-12-31T00:10:00Z WARN peer 10.0.0.9:9090 req 33333333-4444-5555-6666-777777777777 retry in 1.2s attempt 4\n"
        )
        logs_dir = self.work / "soak"
        self.write("soak/node1.log", n1 + ("2026-12-31T00:00:00Z INFO routine heartbeat ok\n" * 120))
        self.write("soak/node2.log", n2)
        self.write("soak/node3.log", n3)

        captured_calls = []

        def fake_jev(state, questions, timeout=None, tag="", saved_bytes=None):
            captured_calls.append({"state": state, "questions": questions, "tag": tag, "saved_bytes": saved_bytes})
            answers = {}
            for cid in state["clusters"]:
                sig = state["clusters"][cid]["signature"]
                if "retry" in sig.lower():
                    answers["sev_" + cid] = {"choice": "critical_drift", "confidence": 0.94}
                    answers["anom_" + cid] = {"score": 4, "expected_score": 3.8, "confidence": 0.86}
                else:
                    answers["sev_" + cid] = {"choice": "benign_noise", "confidence": 0.91}
                    answers["anom_" + cid] = {"score": 1, "expected_score": 0.6, "confidence": 0.82}
            return answers

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_jev):
            rc_json, out_json = _run_cli(jev_soak_triage, [str(logs_dir), "--top", "5", "--format", "json"])
            rc_toon, out_toon = _run_cli(jev_soak_triage, [str(logs_dir), "--top", "5", "--format", "toon"])

        self.assertEqual(rc_json, 0)
        self.assertEqual(rc_toon, 0)
        data = json.loads(out_json)
        self.assertEqual(data["files"], 3)
        self.assertEqual(data["hard_errors_count"], 8)
        self.assertEqual(set(data["hard_error_counts"].keys()), {
            "panic", "fatal", "oom", "killed", "http_5xx", "doctor_fail", "audit_fail"
        })
        self.assertEqual(data["hard_error_counts"]["http_5xx"], 2)
        self.assertEqual(data["source"], "jev")
        self.assertGreater(data["saved_bytes"], 0)
        self.assertTrue(data["header"].startswith("SOAK-TRIAGE: files=3 "))
        self.assertIn("hard_errors=8", data["header"])
        top_cluster = data["clusters"][0]
        self.assertEqual(top_cluster["severity"], "critical_drift")
        self.assertEqual(top_cluster["count"], 4)
        self.assertEqual(top_cluster["node_count"], 3)
        self.assertEqual(top_cluster["anomaly"], 0.95)
        self.assertEqual(captured_calls[0]["tag"], "soak-triage")
        self.assertGreater(captured_calls[0]["saved_bytes"], 0)
        q = captured_calls[0]["questions"]
        self.assertEqual(q["sev_c1"]["type"], "choice")
        self.assertEqual(set(q["sev_c1"]["criteria"].keys()), {"critical_drift", "degraded", "benign_noise"})
        self.assertEqual(q["anom_c1"]["type"], "score")
        self.assertIsInstance(q["anom_c1"]["criteria"], list)
        self.assertEqual(len(q["anom_c1"]["criteria"]), 5)
        toon_lines = out_toon.strip().splitlines()
        self.assertEqual(toon_lines[0], data["header"])
        decoded = toon.decode("\n".join(toon_lines[1:]))
        self.assertEqual(decoded["source"], "jev")

    def test_m4_l1_broadened_http_5xx_and_malformed_anom_returns_none(self):
        # Broadened HTTP 5xx detection
        for sample in (
            "HTTP/1.1 503 Service Unavailable",
            "HTTP/2 500 Internal Server Error",
            "upstream http_status=502 bad gateway",
            '{"status": 503, "error": "overloaded"}',
            "response status=500 failed",
        ):
            self.assertEqual(jev_soak_triage.detect_hard_error(sample), "http_5xx", sample)
        self.assertIsNone(jev_soak_triage.detect_hard_error("HTTP/1.1 200 OK"))
        self.assertIsNone(jev_soak_triage.detect_hard_error('{"status": 200}'))
        self.assertFalse(hasattr(jev_soak_triage, "_is_symlink"))

        # Malformed anom answer returns (None, None) and sets cluster anomaly to None (not 0.0)
        self.assertEqual(jev_soak_triage.parse_score("not-a-dict"), (None, None))
        self.assertEqual(jev_soak_triage.parse_score({"score": "bad"}), (None, None))
        self.assertEqual(jev_soak_triage.parse_score({"score": 99}), (None, None))
        self.assertEqual(jev_soak_triage.parse_score({"score": float("nan")}), (None, None))
        self.assertEqual(jev_soak_triage.parse_score({"score": 2, "confidence": float("nan")}), (None, None))

        log_file = self.write("malformed_anom.log", "2026-12-31T00:00:01Z WARN peer timeout\n")

        def malformed_anom_jev(state, questions, **kwargs):
            return {
                "sev_c1": {"choice": "benign_noise", "confidence": 0.95},
                "anom_c1": {"score": "bogus"},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=malformed_anom_jev):
            res = jev_soak_triage.run_triage(str(log_file))
        self.assertEqual(res["source"], "fallback")
        self.assertIsNone(res["clusters"][0]["anomaly"])
        self.assertTrue(res["clusters"][0]["flagged"])

    def test_c4_redos_linear_time(self):
        evil_doctor = "doctor " * 25000 + "ok"
        evil_audit = "verify-audit-trail " * 15000 + "ok"
        evil_spaces = "doctor" + (" " * 50000)
        t0 = time.monotonic()
        self.assertIsNone(jev_soak_triage.detect_hard_error(evil_doctor))
        self.assertIsNone(jev_soak_triage.detect_hard_error(evil_audit))
        self.assertIsNone(jev_soak_triage.detect_hard_error(evil_spaces))
        self.assertEqual(jev_soak_triage.detect_hard_error(evil_doctor + " FAIL"), "doctor_fail")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.2, "ReDoS detected: %.3fs" % elapsed)

    def test_m3_l2_single_line_mid_file_seek_and_no_trailing_newline(self):
        # Single-line file > 2 MiB with NO newlines at all:
        # leading partial token must be dropped AND trailing partial token dropped via cut_at_end=True.
        big_single = self.work / "single_line.log"
        leading_secret = b"LeadingSecretToken" + (b"X" * (jev_soak_triage.MAX_FILE_BYTES + 200))
        payload = leading_secret + b" WARN peer timeout TrailingPartialSecret"
        big_single.write_bytes(payload)

        lines, fsize, bread = jev_soak_triage.read_bounded_file(big_single)
        self.assertGreater(fsize, jev_soak_triage.MAX_FILE_BYTES)
        self.assertEqual(bread, jev_soak_triage.MAX_FILE_BYTES)
        self.assertEqual(len(lines), 1)
        self.assertNotIn("XXXXX", lines[0])
        self.assertNotIn("LeadingSecretToken", lines[0])
        self.assertNotIn("TrailingPartialSecret", lines[0])
        self.assertIn("WARN peer timeout", lines[0])
        self.assertTrue(lines[0].endswith(jev_ci_class.REDACTED))

        # Small file without trailing newline also sets cut_at_end=True
        no_nl = self.write("no_nl.log", "2026-12-31T00:00:01Z WARN retry partial_ghp_tok")
        lines2, _, _ = jev_soak_triage.read_bounded_file(no_nl)
        self.assertEqual(len(lines2), 1)
        self.assertNotIn("partial_ghp_tok", lines2[0])
        self.assertTrue(lines2[0].endswith(jev_ci_class.REDACTED))

    def test_h2_m4_fifo_nonblocking_and_dir_fd_symlink_refusal(self):
        fifo_path = self.work / "pipe.log"
        os.mkfifo(fifo_path)
        t0 = time.monotonic()
        res = jev_soak_triage.run_triage(str(fifo_path))
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5, "FIFO blocked for %.3fs" % elapsed)
        self.assertEqual(res["source"], "refused")
        self.assertEqual(res["files"], 0)

        # FIFO and symlink inside walked directory are both refused cleanly without blocking
        d = self.work / "walk_dir"
        d.mkdir()
        self.write("walk_dir/good.log", "2026-12-31T00:00:01Z INFO ok\n")
        os.mkfifo(d / "sub_pipe.log")
        outside = self.write("outside.log", "2026-12-31T00:00:01Z FATAL secret\n")
        os.symlink(outside, d / "link.log")
        sub_dir = self.work / "outside_dir"
        sub_dir.mkdir()
        self.write("outside_dir/hidden.log", "2026-12-31T00:00:01Z FATAL hidden\n")
        os.symlink(sub_dir, d / "link_dir")

        t1 = time.monotonic()
        res_dir = jev_soak_triage.run_triage(str(d))
        self.assertLess(time.monotonic() - t1, 0.5)
        self.assertEqual(res_dir["files"], 1)
        self.assertEqual(res_dir["hard_errors_count"], 0)
        self.assertEqual(res_dir["skipped_symlinks"], 2)

    def test_h5_nan_inf_out_of_range_confidence_fail_closed(self):
        log_file = self.write("nan_conf.log", "2026-12-31T00:00:01Z WARN retry backoff\n")
        for bad_conf in (float("nan"), float("inf"), float("-inf"), -0.1, 1.5, True):
            def bad_jev(state, questions, bad=bad_conf, **kwargs):
                return {
                    "sev_c1": {"choice": "benign_noise", "confidence": bad, "probabilities": {"benign_noise": 0.99}},
                    "anom_c1": {"score": 0, "confidence": 0.95},
                }

            with mock.patch.object(jev, "call_with_backoff", side_effect=bad_jev):
                res = jev_soak_triage.run_triage(str(log_file))
            self.assertEqual(res["source"], "fallback", "bad_conf=%r should fail closed" % (bad_conf,))
            self.assertEqual(res["clusters"][0]["severity"], "fallback")

        # Absent confidence falls back to probabilities[choice] with finite [0, 1] check
        def prob_nan_jev(state, questions, **kwargs):
            return {
                "sev_c1": {"choice": "benign_noise", "probabilities": {"benign_noise": float("nan")}},
                "anom_c1": {"score": 0, "confidence": 0.95},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=prob_nan_jev):
            res_p = jev_soak_triage.run_triage(str(log_file))
        self.assertEqual(res_p["source"], "fallback")

    def test_batching_and_saved_bytes_counted_once(self):
        lines = ["2026-12-31T00:00:00Z INFO pad line " + ("x" * 120) for _ in range(80)]
        for i in range(12):
            lines.append("2026-12-31T00:01:%02dZ WARN subsystem_%s timeout waiting for lock" % (i, chr(ord("a") + i)))
        log_file = self.write("batch.log", "\n".join(lines) + "\n")

        saved_by_batch = {}
        lock = threading.Lock()

        def fake_jev(state, questions, timeout=None, tag="", saved_bytes=None):
            first_cid = min(int(cid[1:]) for cid in state["clusters"])
            batch_idx = (first_cid - 1) // jev_soak_triage.BATCH_SIZE
            with lock:
                saved_by_batch[batch_idx] = (len(state["clusters"]), saved_bytes)
            ans = {}
            for cid in state["clusters"]:
                ans["sev_" + cid] = {"choice": "degraded", "confidence": 0.9}
                ans["anom_" + cid] = {"score": 2, "confidence": 0.85}
            return ans

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_jev):
            res = jev_soak_triage.run_triage(str(log_file), top=8, max_clusters=20)

        self.assertEqual(res["clusters_total"], 12)
        self.assertEqual([saved_by_batch[i][0] for i in (0, 1)], [8, 4])
        self.assertIsNotNone(saved_by_batch[0][1])
        self.assertGreater(saved_by_batch[0][1], 0)
        self.assertIsNone(saved_by_batch[1][1])
        self.assertGreaterEqual(res["saved_bytes"], 0)

    def test_below_floor_and_jev_unavailable_keep_hard_errors(self):
        log_file = self.write(
            "fallback.log",
            "2026-12-31T00:00:01Z FATAL unrecoverable corruption\n"
            "2026-12-31T00:00:02Z WARN alpha retry failed\n"
            "2026-12-31T00:00:03Z WARN beta timeout occurred\n"
            "2026-12-31T00:00:04Z WARN beta timeout occurred\n"
            "2026-12-31T00:00:05Z WARN beta timeout occurred\n",
        )

        def low_conf_jev(state, questions, **kwargs):
            return {
                **{"sev_" + cid: {"choice": "critical_drift", "confidence": 0.55} for cid in state["clusters"]},
                **{"anom_" + cid: {"score": 4, "confidence": 0.45} for cid in state["clusters"]},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=low_conf_jev):
            res_low = jev_soak_triage.run_triage(str(log_file))
        self.assertEqual(res_low["source"], "fallback")
        self.assertEqual(res_low["hard_errors_count"], 1)
        self.assertEqual(res_low["clusters"][0]["count"], 3)

        with mock.patch.object(jev, "call_with_backoff", side_effect=jev.JevError("down")):
            rc, out = _run_cli(jev_soak_triage, [str(log_file), "--format", "json"])
        self.assertEqual(rc, 0)
        res_down = json.loads(out)
        self.assertEqual(res_down["source"], "fallback")
        self.assertEqual(res_down["hard_errors_count"], 1)
        self.assertEqual(res_down["clusters"][0]["count"], 3)

        with mock.patch.object(jev, "call_with_backoff", return_value="not-a-dict"):
            res_bad = jev_soak_triage.run_triage(str(log_file))
        self.assertEqual(res_bad["source"], "fallback")
        self.assertEqual(res_bad["hard_errors_count"], 1)

    def test_secret_redaction_never_sent_or_printed(self):
        log_file = self.write(
            "secrets.log",
            "2026-12-31T00:00:01Z FATAL auth failure url=%s token=%s api=%s\n"
            "%s\n"
            "2026-12-31T00:00:02Z WARN retry with %s and %s and %s\n"
            % (FAKE_PG_URL, FAKE_GH_PAT, FAKE_SK, FAKE_PEM, FAKE_PG_URL, FAKE_GH_PAT, FAKE_SK),
        )
        sent_states = []

        def inspect_jev(state, questions, **kwargs):
            sent_states.append(json.dumps(state))
            return {
                **{"sev_" + cid: {"choice": "degraded", "confidence": 0.9} for cid in state["clusters"]},
                **{"anom_" + cid: {"score": 3, "confidence": 0.9} for cid in state["clusters"]},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=inspect_jev):
            rc1, out_toon = _run_cli(jev_soak_triage, [str(log_file), "--format", "toon"])
            rc2, out_json = _run_cli(jev_soak_triage, [str(log_file), "--format", "json"])

        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertTrue(sent_states)
        combined = "\n".join(sent_states) + "\n" + out_toon + "\n" + out_json
        for secret in SECRET_MARKERS:
            self.assertNotIn(secret, combined)

    def test_symlink_refusal_and_caps(self):
        real_log = self.write("real.log", "2026-12-31T00:00:01Z FATAL should not be read via link\n")
        link_log = self.work / "link.log"
        os.symlink(real_log, link_log)

        res_direct = jev_soak_triage.run_triage(str(link_log))
        self.assertEqual(res_direct["source"], "refused")
        self.assertEqual(res_direct["files"], 0)
        self.assertEqual(res_direct["hard_errors_count"], 0)

        d = self.work / "dir_with_link"
        d.mkdir()
        self.write("dir_with_link/ok.log", "2026-12-31T00:00:01Z INFO healthy\n")
        os.symlink(real_log, d / "evil.log")
        res_dir = jev_soak_triage.run_triage(str(d))
        self.assertEqual(res_dir["files"], 1)
        self.assertEqual(res_dir["skipped_symlinks"], 1)
        self.assertEqual(res_dir["hard_errors_count"], 0)

        big_file = self.work / "big.log"
        head_panic = b"2026-12-31T00:00:00Z FATAL buried before 2MiB tail\n"
        filler = (b"2026-12-31T00:00:01Z INFO " + b"a" * 100 + b"\n") * 20000
        tail_fatal = b"2026-12-31T00:10:00Z FATAL inside 2MiB tail\n"
        big_file.write_bytes(head_panic + filler + tail_fatal)
        lines, fsize, bread = jev_soak_triage.read_bounded_file(big_file)
        self.assertGreater(fsize, jev_soak_triage.MAX_FILE_BYTES)
        self.assertLessEqual(bread, jev_soak_triage.MAX_FILE_BYTES)
        self.assertTrue(any("inside 2MiB tail" in ln for ln in lines))
        self.assertFalse(any("buried before 2MiB tail" in ln for ln in lines))

        many_dir = self.work / "many"
        many_dir.mkdir()
        for i in range(70):
            (many_dir / ("node-%03d.log" % i)).write_text("INFO ok\n", encoding="utf-8")
        files, err, _, capped = jev_soak_triage.collect_files(many_dir)
        self.assertEqual(err, "")
        self.assertEqual(len(files), jev_soak_triage.MAX_FILES)
        self.assertTrue(capped)

    def test_high4_self_test_exit_codes_and_help_single_output(self):
        rc1, out1 = _run_cli(jev_soak_triage, ["--self-test"])
        rc2, out2 = _run_cli(jev_soak_triage, ["--self-test", "--format", "json"])
        rc3, out3 = _run_cli(jev_soak_triage, [])
        rc_h, out_h = _run_cli(jev_soak_triage, ["--help"])
        self.assertEqual(rc1, 0)
        self.assertRegex(out1.strip(), r"^SELF-TEST: PASS \(\d+ assertions\)$")
        self.assertEqual(rc2, 0)
        self.assertTrue(json.loads(out2)["ok"])
        self.assertEqual(rc3, 0)
        self.assertIn("SOAK-TRIAGE:", out3)
        self.assertEqual(rc_h, 0)
        self.assertEqual(len(out_h.strip().splitlines()), 1)

        # Failing --self-test MUST exit non-zero (1)
        with mock.patch.object(jev_soak_triage, "detect_hard_error", return_value="wrong"):
            rc_fail, out_fail = _run_cli(jev_soak_triage, ["--self-test"])
        self.assertEqual(rc_fail, 1)
        self.assertIn("SELF-TEST: FAIL", out_fail)

    def test_b4_deadlock_hard_error_detection(self):
        for sample in (
            "2026-12-31T00:00:01Z ERROR: DEADLOCK detected in pg transaction",
            "2026-12-31T00:00:02Z worker pool deadlocked waiting for lock",
            "2026-12-31T00:00:03Z multiple deadlocks observed on shard 2",
        ):
            self.assertEqual(jev_soak_triage.detect_hard_error(sample), "deadlock", sample)
        self.assertIsNone(jev_soak_triage.detect_hard_error("INFO normal lock acquire 2ms"))

        log_file = self.write(
            "deadlock.log",
            "2026-12-31T00:00:01Z ERROR: DEADLOCK detected in pg transaction\n"
            "2026-12-31T00:00:02Z worker thread deadlocked on mutex\n"
            "2026-12-31T00:00:03Z INFO healthy\n",
        )
        with mock.patch.object(jev, "call_with_backoff", side_effect=jev.JevError("down")):
            res = jev_soak_triage.run_triage(str(log_file))
        self.assertEqual(res["hard_errors_count"], 2)
        self.assertEqual(res["hard_error_counts"]["deadlock"], 2)
        self.assertIn("hard_errors=2", res["header"])

    def test_ascii_non_ascii_scan_parity_and_guarded_normalize(self):
        base_lines = [
            "2026-12-31T00:00:01Z INFO routine healthy heartbeat",
            "2026-12-31T00:00:02Z thread 'w' panicked at src/main.rs:10",
            "2026-12-31T00:00:03Z FATAL storage corrupt",
            "2026-12-31T00:00:04Z kernel out  of\tmemory on worker",
            "2026-12-31T00:00:05Z process 999 Killed",
            "2026-12-31T00:00:06Z process 999 killed (lowercase not hard error)",
            "2026-12-31T00:00:07Z DEADLOCK detected in pg",
            "2026-12-31T00:00:08Z HTTP/2 503 overloaded",
            '2026-12-31T00:00:09Z {"status": 502}',
            "2026-12-31T00:00:10Z doctor health FAIL",
            "2026-12-31T00:00:11Z verify-audit-trail chain FAIL",
            "12:34:56.789 WARN peer [2001:db8::1]:8080 port=5432 req 550e8400-e29b-41d4-a716-446655440000 deadbeef1234 retry in 250ms",
            "2026-12-31T00:00:12Z ERR timed\tout waiting for shard 7",
            "2026-12-31T00:00:13Z back-off active due to lag on node 10.1.2.3:9090",
            "2026-12-31T00:00:14Z slowdown observed in compaction",
        ]
        ascii_scan = jev_soak_triage._scan_loaded_entries([("n1.log", list(base_lines), 1000)])
        non_ascii_lines = list(base_lines) + ["2026-12-31T00:00:15Z INFO café ok"]
        non_ascii_scan = jev_soak_triage._scan_loaded_entries([("n1.log", non_ascii_lines, 1000)])
        self.assertEqual(ascii_scan["hard_error_total"], non_ascii_scan["hard_error_total"])
        self.assertEqual(ascii_scan["hard_error_counts"], non_ascii_scan["hard_error_counts"])
        self.assertEqual(ascii_scan["hard_error_samples"], non_ascii_scan["hard_error_samples"])
        self.assertEqual(ascii_scan["clusters"], non_ascii_scan["clusters"])
        self.assertEqual(ascii_scan["hard_error_total"], 9)
        self.assertEqual(ascii_scan["hard_error_counts"]["oom"], 1)
        self.assertEqual(ascii_scan["hard_error_counts"]["killed"], 1)

        # Verify guarded normalize_line collapses IPv6, time-only, port word, hex hash, whitespace
        n = jev_soak_triage.normalize_line(
            "12:34:56.789  WARN   peer [2001:db8::1]:8080  PORT=5432  hash deadbeef1234  50ms"
        )
        self.assertIn("<TIME>", n)
        self.assertIn("<IP>", n)
        self.assertIn("PORT=<PORT>", n)
        self.assertIn("<HEX>", n)
        self.assertIn("<DUR>", n)
        self.assertNotIn("  ", n)

    def test_concurrent_multi_batch_deterministic_order_and_tokens_exceeded(self):
        lines = ["2026-12-31T00:00:00Z INFO filler " + ("x" * 100) for _ in range(100)]
        for i in range(18):
            lines.append("2026-12-31T00:01:%02dZ WARN subsystem_%02d timeout waiting" % (i, i))
        log_file = self.write("conc18.log", "\n".join(lines) + "\n")

        lock = threading.Lock()
        in_flight = 0
        max_in_flight = 0
        batch_saved = {}

        def fake_jev(state, questions, timeout=None, tag="", saved_bytes=None):
            nonlocal in_flight, max_in_flight
            cids = sorted(state["clusters"].keys(), key=lambda k: int(k[1:]))
            b_idx = (int(cids[0][1:]) - 1) // jev_soak_triage.BATCH_SIZE
            with lock:
                in_flight += 1
                if in_flight > max_in_flight:
                    max_in_flight = in_flight
                batch_saved[b_idx] = (len(cids), saved_bytes)
            time.sleep(0.06 * (3 - b_idx))
            with lock:
                in_flight -= 1
            ans = {}
            for cid in cids:
                ans["sev_" + cid] = {"choice": "degraded", "confidence": 0.9}
                ans["anom_" + cid] = {"score": 2, "confidence": 0.85}
            return ans

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_jev):
            res = jev_soak_triage.run_triage(str(log_file), top=20, max_clusters=20)
        self.assertEqual(res["source"], "jev")
        self.assertEqual(len(res["clusters"]), 18)
        self.assertGreaterEqual(max_in_flight, 2, "Expected concurrent multi-batch execution")
        self.assertEqual([batch_saved[i][0] for i in (0, 1, 2)], [8, 8, 2])
        self.assertIsNotNone(batch_saved[0][1])
        self.assertIsNone(batch_saved[1][1])
        self.assertIsNone(batch_saved[2][1])

        # Verify per-batch tokens_exceeded halving inside a worker
        calls_seen = []

        def halve_batch0(state, questions, **kwargs):
            with lock:
                calls_seen.append(len(state["clusters"]))
            if "c1" in state["clusters"] and len(state["clusters"]) > 4:
                err = jev.JevError("too big")
                raise err
            return {
                **{"sev_" + cid: {"choice": "degraded", "confidence": 0.9} for cid in state["clusters"]},
                **{"anom_" + cid: {"score": 2, "confidence": 0.85} for cid in state["clusters"]},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=halve_batch0), \
                mock.patch.object(jev, "tokens_exceeded", return_value=True):
            res_h = jev_soak_triage.run_triage(str(log_file), top=20, max_clusters=20)
        self.assertEqual(res_h["source"], "jev")
        self.assertEqual(len(res_h["clusters"]), 18)
        self.assertIn(4, calls_seen)


# ===========================================================================
# 2. jev_doc_drift.py tests
# ===========================================================================

class TestDocDrift(_ScratchTestCase):
    def test_html_stripping_prefilter_and_flagged_only_output(self):
        facts = self.write(
            "facts.md",
            "# Shipped Capabilities v1.1\n"
            "- PostgreSQL + AGE + pgvector backend ships in v1.1 (no longer SQLite-only).\n"
            "- PQC ML-DSA-65 signing and A2A fencing/idempotency ship.\n"
            "- Skills registry ships.\n",
        )
        self.write(
            "docs/landing.html",
            "<html><head><style>.hero{color:#111;}</style>"
            "<script>var planned = '501 not supported script-only-token';</script></head>"
            "<body><svg><text>svg 99% benchmark noise</text></svg>"
            "<noscript>noscript 501 planned</noscript>"
            "<h1>Architecture</h1>"
            "<p>Currently ai-memory is sqlite-only and PostgreSQL is planned for future roadmap (returns 501).</p>"
            "<h2>Performance</h2>"
            "<p>Achieves 99.9% recall accuracy in our latest benchmark with zero tuning.</p>"
            "<h2>About</h2>"
            "<p>Built with Rust and PostgreSQL for teams who value reliable memory across sessions.</p>"
            "</body></html>",
        )
        self.write(
            "docs/guide.md",
            "# Overview\n\n"
            "Welcome to the workspace guide. Use standard CLI commands.\n\n"
            "## Sync\n\n"
            "PQC signing and A2A fencing with idempotency ship in v1.1.\n\n"
            + ("Routine filler documentation paragraph with no claims.\n\n" * 60),
        )
        self.write("docs/ignored.py", "print('501 planned not supported')\n")

        captured = []

        def fake_jev(state, questions, timeout=None, tag="", saved_bytes=None):
            captured.append({"state": state, "questions": questions, "tag": tag, "saved_bytes": saved_bytes})
            ans = {}
            for cid, chunk in state["chunks"].items():
                txt = chunk["text"].lower()
                if "sqlite-only" in txt:
                    ans["contra_" + cid] = {"noul": 0.94}
                    ans["ret_" + cid] = {"noul": 0.96}
                    ans["bench_" + cid] = {"noul": 0.05}
                    ans["drift_" + cid] = {"score": 4, "expected_score": 3.8, "confidence": 0.9}
                elif "99.9%" in txt:
                    ans["contra_" + cid] = {"noul": 0.20}
                    ans["ret_" + cid] = {"noul": 0.10}
                    ans["bench_" + cid] = {"noul": 0.92}
                    ans["drift_" + cid] = {"score": 3, "expected_score": 2.9, "confidence": 0.85}
                else:
                    ans["contra_" + cid] = {"noul": 0.08}
                    ans["ret_" + cid] = {"noul": 0.05}
                    ans["bench_" + cid] = {"noul": 0.04}
                    ans["drift_" + cid] = {"score": 0, "expected_score": 0.2, "confidence": 0.92}
            return ans

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_jev):
            rc_j, out_j = _run_cli(jev_doc_drift, ["--facts", str(facts), str(self.work / "docs"), "--format", "json"])
            rc_t, out_t = _run_cli(jev_doc_drift, ["--facts", str(facts), str(self.work / "docs"), "--format", "toon"])

        self.assertEqual(rc_j, 0)
        self.assertEqual(rc_t, 0)
        data = json.loads(out_j)
        self.assertEqual(data["files"], 2)
        self.assertEqual(data["flagged"], 2)
        self.assertEqual(data["source"], "jev")
        self.assertGreater(data["saved_bytes"], 0)
        self.assertTrue(data["header"].startswith("DOC-DRIFT: files=2 "))
        self.assertIn("flagged=2", data["header"])
        all_sent = json.dumps(captured[0]["state"])
        for forbidden in ("script-only-token", "color:#111", "svg 99%", "noscript 501"):
            self.assertNotIn(forbidden, all_sent)
            self.assertNotIn(forbidden, out_j)
        # Verify opaque sequential IDs k1..kN only (no filenames/headings in questions)
        q_json = json.dumps(captured[0]["questions"])
        self.assertNotIn("landing.html", q_json)
        self.assertNotIn("guide.md", q_json)
        self.assertNotIn("Architecture", q_json)
        self.assertEqual(captured[0]["tag"], "doc-drift")
        q = captured[0]["questions"]
        self.assertEqual(q["contra_k1"]["type"], "noul")
        self.assertEqual(q["ret_k1"]["type"], "noul")
        self.assertEqual(q["bench_k1"]["type"], "noul")
        self.assertEqual(q["drift_k1"]["type"], "score")
        self.assertEqual(len(q["drift_k1"]["criteria"]), 5)
        lines = out_t.strip().splitlines()
        self.assertEqual(lines[0], data["header"])
        decoded = toon.decode("\n".join(lines[1:]))
        self.assertEqual(len(decoded["flagged_chunks"]), 2)

    def test_c4_redos_markdown_heading_linear_time(self):
        evil_md = "## " + (" " * 50000) + "x\n## " + ("#" * 50000) + "y\nPlain body.\n"
        t0 = time.monotonic()
        chunks = jev_doc_drift.chunk_markdown_or_text(evil_md, "evil.md")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.2, "Markdown heading ReDoS: %.3fs" % elapsed)
        self.assertTrue(chunks)

    def test_h1_m2_l1_straddling_cap_long_heading_html_entities_and_empty_facts(self):
        # 1. Secret straddling max_bytes cap in read_bounded_text
        cap = 512
        prefix = "Safe prose " * 45 + " "  # ~496 bytes
        pad_len = cap - len(prefix) - 6  # put first 6 chars of FAKE_AWS before cap, rest after cap
        content = prefix + ("a " * (pad_len // 2)) + FAKE_AWS + " trailing\n"
        cap_file = self.write("straddle.md", content)
        safe_text, fsize, err = jev_doc_drift.read_bounded_text(cap_file, cap)
        self.assertEqual(err, "")
        self.assertGreater(fsize, cap)
        self.assertNotIn("AKIA", safe_text)
        self.assertTrue(safe_text.endswith(jev_ci_class.REDACTED))

        # 2. Markdown & HTML headings > 120 chars containing a secret (redact BEFORE truncate!)
        long_md = "# " + ("SectionTitle " * 10) + FAKE_AWS + " tail\n\nPlanned 501 limitation.\n"
        md_chunks = jev_doc_drift.chunk_markdown_or_text(long_md, "long_h.md")
        self.assertTrue(md_chunks)
        for ch in md_chunks:
            self.assertNotIn("AKIA", ch["section"])
            self.assertNotIn("AKIA", ch["text"])

        long_html = (
            "<html><body>"
            "<h1>" + ("SectionTitle " * 10) + "&#65;KIAIOSFODNN7EXAMPLE</h1>"
            "<p>Token &#x67;hp_1234567890abcdefghij1234567890abcd and planned 501.</p>"
            "</body></html>"
        )
        html_chunks = jev_doc_drift.chunk_html(long_html, "ent.html")
        self.assertTrue(html_chunks)
        for ch in html_chunks:
            self.assertNotIn("AKIA", ch["section"])
            self.assertNotIn("AKIA", ch["text"])
            self.assertNotIn("ghp_", ch["text"])
            self.assertNotIn("1234567890abcdefghij", ch["text"])

        # 3. Empty / whitespace-only --facts rejected (fail closed to unavailable (invalid_facts))
        empty_facts = self.write("empty_facts.md", "   \n\t\n  ")
        doc = self.write("doc.md", "# Status\nPlanned 501.\n")
        res_empty = jev_doc_drift.run_sweep(str(empty_facts), str(doc))
        self.assertEqual(res_empty["source"], "unavailable")
        self.assertEqual(res_empty["reason"], "unavailable (invalid_facts)")

        res_blank_arg = jev_doc_drift.run_sweep("   ", str(doc))
        self.assertEqual(res_blank_arg["source"], "unavailable")
        self.assertEqual(res_blank_arg["reason"], "unavailable (invalid_facts)")

        # 4. Redaction failure on --facts fails closed to unavailable (redaction)
        valid_facts = self.write("ok_facts.md", "PostgreSQL ships in v1.1.\n")
        with mock.patch.object(jev_ci_class, "redact_then_cut", return_value=jev_ci_class.REDACTION_FAILED):
            res_rf = jev_doc_drift.run_sweep(str(valid_facts), str(doc))
        self.assertEqual(res_rf["source"], "unavailable")
        self.assertEqual(res_rf["reason"], "unavailable (redaction)")

    def test_low_section_heading_matched_in_prefilter(self):
        chunks = [
            {
                "ref": "guide.md:L10",
                "section": "PostgreSQL pgvector fencing idempotency roadmap",
                "text": "Details follow in the next section.",
            },
            {
                "ref": "guide.md:L20",
                "section": "Unrelated appendix",
                "text": "Nothing relevant here at all.",
            },
        ]
        facts = "PostgreSQL pgvector fencing idempotency ship in v1.1."
        kept = jev_doc_drift.prefilter_chunks(chunks, facts, 10)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["ref"], "guide.md:L10")

    def test_h2_m4_fifo_nonblocking_and_dir_fd_symlink_refusal(self):
        facts = self.write("facts.md", "PostgreSQL ships in v1.1.\n")
        fifo_doc = self.work / "pipe.md"
        os.mkfifo(fifo_doc)
        t0 = time.monotonic()
        res_doc = jev_doc_drift.run_sweep(str(facts), str(fifo_doc))
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertEqual(res_doc["source"], "refused")

        fifo_facts = self.work / "facts_pipe.md"
        os.mkfifo(fifo_facts)
        real_doc = self.write("real.md", "# Status\nPlanned 501.\n")
        t1 = time.monotonic()
        res_f = jev_doc_drift.run_sweep(str(fifo_facts), str(real_doc))
        self.assertLess(time.monotonic() - t1, 0.5)
        self.assertEqual(res_f["source"], "refused")

        # Symlinked file & symlinked subdir inside walked dir skipped via dir_fd
        d = self.work / "docs_dir"
        d.mkdir()
        self.write("docs_dir/ok.md", "# Ok\nPlain.\n")
        os.symlink(real_doc, d / "link.md")
        os.mkfifo(d / "pipe_in_dir.md")
        res_d = jev_doc_drift.run_sweep(str(facts), str(d))
        self.assertEqual(res_d["files"], 1)
        self.assertEqual(res_d["skipped_symlinks"], 1)

    def test_h5_nan_inf_out_of_range_confidence_fail_closed(self):
        facts = self.write("facts.md", "PostgreSQL ships in v1.1.\n")
        doc = self.write("doc.md", "# Status\nPostgreSQL is planned 501.\n")
        for bad_ans in (
            {"contra_k1": {"noul": float("nan")}, "ret_k1": {"noul": 0.9}, "bench_k1": {"noul": 0.1}, "drift_k1": {"score": 4, "confidence": 0.9}},
            {"contra_k1": {"noul": 0.9}, "ret_k1": {"noul": 0.9}, "bench_k1": {"noul": 0.1}, "drift_k1": {"score": 4, "confidence": float("nan")}},
            {"contra_k1": {"noul": 1.5}, "ret_k1": {"noul": 0.9}, "bench_k1": {"noul": 0.1}, "drift_k1": {"score": 4, "confidence": 0.9}},
            {"contra_k1": {"noul": 0.9}, "ret_k1": {"noul": 0.9}, "bench_k1": {"noul": 0.1}, "drift_k1": {"score": float("inf"), "confidence": 0.9}},
        ):
            with mock.patch.object(jev, "call_with_backoff", return_value=bad_ans):
                res = jev_doc_drift.run_sweep(str(facts), str(doc))
            self.assertEqual(res["source"], "fallback")
            self.assertEqual(res["flagged"], 0)

    def test_below_floor_not_flagged_and_jev_unavailable_fallback(self):
        facts = self.write("facts.md", "PostgreSQL ships in v1.1.\n")
        doc = self.write("doc.md", "# Status\nPostgreSQL is planned for v1.1.\n")

        # High-confidence clean answers stay unflagged
        def clean_jev(state, questions, **kwargs):
            return {
                "contra_k1": {"noul": 0.10},
                "ret_k1": {"noul": 0.08},
                "bench_k1": {"noul": 0.05},
                "drift_k1": {"score": 1, "expected_score": 0.8, "confidence": 0.90},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=clean_jev):
            res_clean = jev_doc_drift.run_sweep(str(facts), str(doc), min_score=0.8)
        self.assertEqual(res_clean["flagged"], 0)
        self.assertEqual(res_clean["source"], "jev")

        # Uncertain / below-floor confidence answers MUST fail closed (flagged with low_confidence)
        def low_jev(state, questions, **kwargs):
            return {
                "contra_k1": {"noul": 0.60},
                "ret_k1": {"noul": 0.72},
                "bench_k1": {"noul": 0.10},
                "drift_k1": {"score": 2, "expected_score": 2.4, "confidence": 0.65},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=low_jev):
            res_low = jev_doc_drift.run_sweep(str(facts), str(doc), min_score=0.8)
        self.assertEqual(res_low["flagged"], 1)
        self.assertEqual(res_low["source"], "jev")
        self.assertIn("low_confidence", res_low["flagged_chunks"][0]["reasons"])

        with mock.patch.object(jev, "call_with_backoff", side_effect=jev.JevError("timeout")):
            rc, out = _run_cli(jev_doc_drift, ["--facts", str(facts), str(doc), "--format", "json"])
        self.assertEqual(rc, 0)
        res_down = json.loads(out)
        self.assertEqual(res_down["source"], "fallback")
        self.assertEqual(res_down["flagged"], 0)
        self.assertTrue(res_down.get("fallback_candidates"))

        with mock.patch.object(jev, "call_with_backoff", return_value={"contra_k1": {"noul": "bad"}}):
            res_bad = jev_doc_drift.run_sweep(str(facts), str(doc))
        self.assertEqual(res_bad["source"], "fallback")
        self.assertEqual(res_bad["flagged"], 0)

    def test_min_score_non_finite_falls_back_to_default(self):
        facts = self.write("facts.md", "PostgreSQL ships in v1.1.\n")
        doc = self.write(
            "min_score.md",
            "# High Drift\nPostgreSQL is planned for future roadmap 501.\n\n"
            "# Clean Section\nPostgreSQL v1.1 ships with fencing and idempotency.\n",
        )

        def score_only_jev(state, questions, **kwargs):
            out = {}
            for cid, ch in state["chunks"].items():
                if "High Drift" in ch["section"]:
                    out["contra_" + cid] = {"noul": 0.10}
                    out["ret_" + cid] = {"noul": 0.10}
                    out["bench_" + cid] = {"noul": 0.10}
                    # drift_score = 3.4 / 4 = 0.85 (>= DEFAULT_MIN_SCORE 0.8, < 1.0)
                    out["drift_" + cid] = {"score": 3, "expected_score": 3.4, "confidence": 0.92}
                else:
                    out["contra_" + cid] = {"noul": 0.05}
                    out["ret_" + cid] = {"noul": 0.05}
                    out["bench_" + cid] = {"noul": 0.05}
                    # drift_score = 1.0 / 4 = 0.25 (< DEFAULT_MIN_SCORE 0.8, > 0.0)
                    out["drift_" + cid] = {"score": 1, "expected_score": 1.0, "confidence": 0.92}
            return out

        for bad_arg in ("nan", "inf", "-inf"):
            with mock.patch.object(jev, "call_with_backoff", side_effect=score_only_jev):
                rc, out = _run_cli(
                    jev_doc_drift,
                    ["--facts", str(facts), str(doc), "--min-score=" + bad_arg, "--format", "json"],
                )
            self.assertEqual(rc, 0, bad_arg)
            data = json.loads(out)
            self.assertEqual(data["source"], "jev", bad_arg)
            self.assertEqual(data["flagged"], 1, "CLI min_score=%s should fall back to 0.8" % bad_arg)
            self.assertEqual(data["flagged_chunks"][0]["section"], "High Drift", bad_arg)
            self.assertEqual(data["flagged_chunks"][0]["reasons"], "drift_score", bad_arg)

            with mock.patch.object(jev, "call_with_backoff", side_effect=score_only_jev):
                res_direct = jev_doc_drift.run_sweep(str(facts), str(doc), min_score=float(bad_arg))
            self.assertEqual(res_direct["source"], "jev", bad_arg)
            self.assertEqual(res_direct["flagged"], 1, "direct min_score=%s should fall back to 0.8" % bad_arg)
            self.assertEqual(res_direct["flagged_chunks"][0]["section"], "High Drift", bad_arg)
            self.assertEqual(res_direct["flagged_chunks"][0]["reasons"], "drift_score", bad_arg)

    def test_a2_partial_malformed_and_low_drift_conf_fail_closed(self):
        facts = self.write("facts.md", "PostgreSQL ships in v1.1.\n")
        doc = self.write(
            "mixed.md",
            "# Clean Chunk\nPostgreSQL ships in v1.1 with fencing.\n\n"
            "# Malformed Chunk\nSQLite-only planned 501 limitation.\n",
        )

        # (a) Mixed batch: 1 clean chunk + 1 malformed chunk surfaces malformed_fail_closed (never dropped)
        def mixed_malformed_jev(state, questions, **kwargs):
            out = {}
            for cid, ch in state["chunks"].items():
                if "Clean Chunk" in ch["section"]:
                    out["contra_" + cid] = {"noul": 0.05}
                    out["ret_" + cid] = {"noul": 0.05}
                    out["bench_" + cid] = {"noul": 0.05}
                    out["drift_" + cid] = {"score": 0, "expected_score": 0.2, "confidence": 0.95}
                else:
                    out["contra_" + cid] = {"noul": "malformed"}
                    out["ret_" + cid] = {"noul": 0.10}
                    out["bench_" + cid] = {"noul": 0.10}
                    out["drift_" + cid] = {"score": 0, "confidence": 0.95}
            return out

        with mock.patch.object(jev, "call_with_backoff", side_effect=mixed_malformed_jev):
            rc_j, out_j = _run_cli(jev_doc_drift, ["--facts", str(facts), str(doc), "--format", "json"])
            rc_t, out_t = _run_cli(jev_doc_drift, ["--facts", str(facts), str(doc), "--format", "toon"])
        self.assertEqual(rc_j, 0)
        self.assertEqual(rc_t, 0)
        data = json.loads(out_j)
        self.assertEqual(data["source"], "fallback")
        self.assertEqual(data["flagged"], 1)
        self.assertEqual(data["flagged_chunks"][0]["section"], "Malformed Chunk")
        self.assertEqual(data["flagged_chunks"][0]["reasons"], "malformed_fail_closed")
        self.assertIsNone(data["flagged_chunks"][0]["drift_score"])
        decoded_t = toon.decode("\n".join(out_t.strip().splitlines()[1:]))
        self.assertEqual(decoded_t["source"], "fallback")
        self.assertEqual(decoded_t["flagged_chunks"][0]["reasons"], "malformed_fail_closed")

        # (b) Low drift_conf (0.55 < 0.80) MUST NOT be silently treated as clean
        single_doc = self.write("low_conf.md", "# Status\nPostgreSQL is planned 501.\n")

        def low_drift_conf_jev(state, questions, **kwargs):
            return {
                "contra_k1": {"noul": 0.05},
                "ret_k1": {"noul": 0.05},
                "bench_k1": {"noul": 0.05},
                "drift_k1": {"score": 0, "expected_score": 0.2, "confidence": 0.55},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=low_drift_conf_jev):
            res_lc = jev_doc_drift.run_sweep(str(facts), str(single_doc))
        self.assertEqual(res_lc["flagged"], 1)
        self.assertEqual(res_lc["flagged_chunks"][0]["reasons"], "low_confidence")
        self.assertEqual(res_lc["flagged_chunks"][0]["confidence"], 0.55)

        # (c) Low drift_conf preserves deterministic high-probability drift reasons alongside low_confidence
        def high_drift_low_conf_jev(state, questions, **kwargs):
            return {
                "contra_k1": {"noul": 0.94},
                "ret_k1": {"noul": 0.05},
                "bench_k1": {"noul": 0.05},
                "drift_k1": {"score": 3, "expected_score": 3.4, "confidence": 0.55},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=high_drift_low_conf_jev):
            res_both = jev_doc_drift.run_sweep(str(facts), str(single_doc))
        self.assertEqual(res_both["flagged"], 1)
        self.assertEqual(res_both["flagged_chunks"][0]["reasons"], "contradiction,drift_score,low_confidence")

    def test_secret_redaction_never_sent_or_printed(self):
        facts = self.write("facts.md", "Ships v1.1 with %s\n%s\n" % (FAKE_GH_PAT, FAKE_PEM))
        doc = self.write(
            "secret.md",
            "# Limitation\nSQLite-only planned 501 with %s and %s and %s\n%s\n"
            % (FAKE_PG_URL, FAKE_SK, FAKE_GH_PAT, FAKE_PEM),
        )
        sent = []

        def inspect_jev(state, questions, **kwargs):
            sent.append(json.dumps(state))
            return {
                "contra_k1": {"noul": 0.95},
                "ret_k1": {"noul": 0.95},
                "bench_k1": {"noul": 0.05},
                "drift_k1": {"score": 4, "confidence": 0.92},
            }

        with mock.patch.object(jev, "call_with_backoff", side_effect=inspect_jev):
            rc1, out_t = _run_cli(jev_doc_drift, ["--facts", str(facts), str(doc), "--format", "toon"])
            rc2, out_j = _run_cli(jev_doc_drift, ["--facts", str(facts), str(doc), "--format", "json"])
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertTrue(sent)
        combined = "\n".join(sent) + "\n" + out_t + "\n" + out_j
        for secret in SECRET_MARKERS:
            self.assertNotIn(secret, combined)

    def test_symlinks_and_caps(self):
        facts = self.write("facts.md", ("PostgreSQL ships v1.1. " * 1200))  # > 16 KiB
        text, fsize, err = jev_doc_drift.read_bounded_text(facts, jev_doc_drift.MAX_FACTS_BYTES)
        self.assertEqual(err, "")
        self.assertGreater(fsize, jev_doc_drift.MAX_FACTS_BYTES)
        self.assertLessEqual(len(text.encode("utf-8")), jev_doc_drift.MAX_FACTS_BYTES + len(jev_ci_class.REDACTED))

        big_doc = self.write("big.md", ("planned 501 " * 30000))  # > 256 KiB
        dtext, dsize, derr = jev_doc_drift.read_bounded_text(big_doc, jev_doc_drift.MAX_DOC_BYTES)
        self.assertEqual(derr, "")
        self.assertGreater(dsize, jev_doc_drift.MAX_DOC_BYTES)
        self.assertLessEqual(len(dtext.encode("utf-8")), jev_doc_drift.MAX_DOC_BYTES + len(jev_ci_class.REDACTED))

        link_facts = self.work / "facts_link.md"
        os.symlink(facts, link_facts)
        res_fl = jev_doc_drift.run_sweep(str(link_facts), str(big_doc))
        self.assertEqual(res_fl["source"], "refused")

        link_doc = self.work / "doc_link.md"
        os.symlink(big_doc, link_doc)
        res_dl = jev_doc_drift.run_sweep(str(facts), str(link_doc))
        self.assertEqual(res_dl["source"], "refused")

        many = self.work / "many_docs"
        many.mkdir()
        os.symlink(big_doc, many / "linked.md")
        for i in range(260):
            (many / ("d%03d.md" % i)).write_text("# Doc\nplanned v1.1\n", encoding="utf-8")
        files, err, skipped, capped = jev_doc_drift.collect_doc_files(many)
        self.assertEqual(err, "")
        self.assertEqual(len(files), jev_doc_drift.MAX_FILES)
        self.assertEqual(skipped, 1)
        self.assertTrue(capped)

        big_batch_doc = self.write(
            "many_chunks.md",
            "\n\n".join("# Sec %d\nPlanned limitation %d sqlite-only 501." % (i, i) for i in range(30)),
        )
        batch_sizes = []
        batch_lock = threading.Lock()

        def fake_batch(state, questions, **kwargs):
            with batch_lock:
                batch_sizes.append(len(state["chunks"]))
            out = {}
            for cid in state["chunks"]:
                out["contra_" + cid] = {"noul": 0.1}
                out["ret_" + cid] = {"noul": 0.1}
                out["bench_" + cid] = {"noul": 0.1}
                out["drift_" + cid] = {"score": 0, "confidence": 0.9}
            return out

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_batch):
            res_cap = jev_doc_drift.run_sweep(str(facts), str(big_batch_doc), max_chunks=99)
        self.assertEqual(res_cap["candidates"], 24)
        self.assertEqual(sorted(batch_sizes), [6, 6, 6, 6])

    def test_concurrent_multi_batch_deterministic_order_and_saved_bytes_once(self):
        facts = self.write("facts.md", "PostgreSQL ships in v1.1.\n")
        filler = "\n\n".join("Routine background documentation note number %d with benign prose." % i for i in range(60))
        doc = self.write(
            "drift18.md",
            filler + "\n\n" + "\n\n".join("# Sec %02d\nPlanned limitation %02d sqlite-only 501." % (i, i) for i in range(1, 19)),
        )
        lock = threading.Lock()
        in_flight = 0
        max_in_flight = 0
        batch_records = {}

        def fake_jev(state, questions, timeout=None, tag="", saved_bytes=None):
            nonlocal in_flight, max_in_flight
            k_ids = sorted(state["chunks"].keys(), key=lambda k: int(k[1:]))
            b_idx = (int(k_ids[0][1:]) - 1) // jev_doc_drift.BATCH_SIZE
            with lock:
                in_flight += 1
                if in_flight > max_in_flight:
                    max_in_flight = in_flight
                batch_records[b_idx] = (len(k_ids), saved_bytes)
            time.sleep(0.06 * (3 - b_idx))
            with lock:
                in_flight -= 1
            out = {}
            for cid in k_ids:
                out["contra_" + cid] = {"noul": 0.92}
                out["ret_" + cid] = {"noul": 0.91}
                out["bench_" + cid] = {"noul": 0.05}
                out["drift_" + cid] = {"score": 4, "confidence": 0.92}
            return out

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_jev):
            res = jev_doc_drift.run_sweep(str(facts), str(doc), max_chunks=18)
        self.assertEqual(res["source"], "jev")
        self.assertEqual(res["flagged"], 18)
        self.assertGreaterEqual(max_in_flight, 2, "Expected concurrent multi-batch execution")
        self.assertEqual([batch_records[i][0] for i in (0, 1, 2)], [6, 6, 6])
        self.assertIsNotNone(batch_records[0][1])
        self.assertIsNone(batch_records[1][1])
        self.assertIsNone(batch_records[2][1])
        self.assertEqual(len(res["flagged_chunks"]), 18)

    def test_high4_self_test_exit_codes_and_help_single_output(self):
        rc1, out1 = _run_cli(jev_doc_drift, ["--self-test"])
        rc2, out2 = _run_cli(jev_doc_drift, ["--self-test", "--format", "json"])
        rc3, out3 = _run_cli(jev_doc_drift, [])
        rc_h, out_h = _run_cli(jev_doc_drift, ["--help"])
        self.assertEqual(rc1, 0)
        self.assertRegex(out1.strip(), r"^SELF-TEST: PASS \(\d+ assertions\)$")
        self.assertEqual(rc2, 0)
        self.assertTrue(json.loads(out2)["ok"])
        self.assertEqual(rc3, 0)
        self.assertIn("DOC-DRIFT:", out3)
        self.assertEqual(rc_h, 0)
        self.assertEqual(len(out_h.strip().splitlines()), 1)

        with mock.patch.object(jev_doc_drift, "strip_html_blocks", return_value=[]):
            rc_fail, out_fail = _run_cli(jev_doc_drift, ["--self-test"])
        self.assertEqual(rc_fail, 1)
        self.assertIn("SELF-TEST: FAIL", out_fail)


# ===========================================================================
# 3. jev_bench_cluster.py tests
# ===========================================================================

class TestBenchCluster(_ScratchTestCase):
    def test_happy_path_json_jsonl_histogram_and_uncertain(self):
        cases = [
            {"id": "pass-1", "passed": True, "query": "ok"},
            {"id": "pass-2", "ok": True, "status": "passed"},
            {"id": "fail-1", "passed": False, "query": "latest port?", "expected": "5433", "actual": "5432 (old record)"},
            {"id": "fail-2", "ok": False, "query": "current host?", "expected": "db2", "actual": "db1 (superseded)"},
            {"id": "fail-3", "status": "failed", "query": "prod key?", "actual": "leaked staging ns record"},
            {"id": "fail-4", "status": "error", "query": "ambiguous", "actual": "unclear response"},
            {"id": "fail-5", "status": "fail", "query": "do not use X", "actual": "used X anyway"},
        ]
        for i in range(40):
            cases.append({"id": "pad-%d" % i, "passed": True, "transcript": "x" * 180})
        json_file = self.write("results.json", json.dumps({"results": cases}))

        captured = []

        def fake_jev(state, questions, timeout=None, tag="", saved_bytes=None):
            captured.append({"state": state, "questions": questions, "tag": tag, "saved_bytes": saved_bytes})
            ans = {}
            for cid, item in state["cases"].items():
                cid_name = item["case_id"]
                if cid_name in ("fail-1", "fail-2"):
                    ans["mode_" + cid] = {"choice": "stale_record_ranked_high", "confidence": 0.93}
                elif cid_name == "fail-3":
                    ans["mode_" + cid] = {"choice": "scope_leak", "confidence": 0.91}
                elif cid_name == "fail-4":
                    ans["mode_" + cid] = {"choice": "other", "confidence": 0.52}
                else:
                    ans["mode_" + cid] = {"choice": "falsifier_ignored", "confidence": 0.88}
            return ans

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_jev):
            rc_j, out_j = _run_cli(jev_bench_cluster, [str(json_file), "--exemplars", "1", "--format", "json"])
            rc_t, out_t = _run_cli(jev_bench_cluster, [str(json_file), "--exemplars", "1", "--format", "toon"])

        self.assertEqual(rc_j, 0)
        self.assertEqual(rc_t, 0)
        data = json.loads(out_j)
        self.assertEqual(data["total"], 47)
        self.assertEqual(data["failed"], 5)
        self.assertEqual(data["classified"], 5)
        self.assertGreater(data["saved_bytes"], 0)
        self.assertEqual(data["source"], "jev")
        self.assertTrue(data["header"].startswith("BENCH-CLUSTER: total=47 failed=5 classified=5 "))
        self.assertEqual(data["histogram"][0], {"mode": "stale_record_ranked_high", "count": 2})
        counts = {h["mode"]: h["count"] for h in data["histogram"]}
        self.assertEqual(counts["uncertain"], 1)
        self.assertEqual(counts["scope_leak"], 1)
        self.assertEqual(counts["falsifier_ignored"], 1)
        self.assertEqual(len(data["buckets"]["stale_record_ranked_high"]), 1)
        self.assertEqual(captured[0]["tag"], "bench-cluster")
        q = captured[0]["questions"]["mode_f1"]
        self.assertEqual(q["type"], "choice")
        self.assertEqual(set(q["criteria"].keys()), set(jev_bench_cluster.FAILURE_MODES))
        # C2-check: untrusted case IDs NEVER interpolated into questions
        q_json = json.dumps(captured[0]["questions"])
        for cid_name in ("fail-1", "fail-2", "fail-3", "fail-4", "fail-5"):
            self.assertNotIn(cid_name, q_json)
        lines = out_t.strip().splitlines()
        self.assertEqual(lines[0], data["header"])
        decoded = toon.decode("\n".join(lines[1:]))
        self.assertEqual(decoded["source"], "jev")

        c_dict, e1 = jev_bench_cluster.parse_cases(json.dumps({"cases": cases[:3]}))
        c_list, e2 = jev_bench_cluster.parse_cases(json.dumps(cases[:3]))
        c_jsonl, e3 = jev_bench_cluster.parse_cases("\n".join(json.dumps(c) for c in cases[:3]) + "\n")
        self.assertEqual((e1, e2, e3), ("", "", ""))
        self.assertEqual((len(c_dict), len(c_list), len(c_jsonl)), (3, 3, 3))

    def test_m3_l1_single_line_jsonl_and_bogus_choice_not_counted(self):
        one_line = self.write(
            "single.jsonl",
            '{"id": "INJECT_CASE_NAME_XYZ", "passed": false, "error": "stale record returned"}\n',
        )
        captured_q = []

        def fake_single(state, questions, **kwargs):
            captured_q.append(json.dumps(questions))
            return {"mode_f1": {"choice": "stale_record_ranked_high", "confidence": 0.91}}

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_single):
            res = jev_bench_cluster.run_cluster(str(one_line))
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["failed"], 1)
        self.assertEqual(res["classified"], 1)
        self.assertEqual(res["histogram"], [{"mode": "stale_record_ranked_high", "count": 1}])
        self.assertNotIn("INJECT_CASE_NAME_XYZ", captured_q[0])

        # Bogus choice MUST NOT be counted in `classified`
        with mock.patch.object(jev, "call_with_backoff", return_value={"mode_f1": {"choice": "bogus_mode", "confidence": 0.99}}):
            res_bogus = jev_bench_cluster.run_cluster(str(one_line))
        self.assertEqual(res_bogus["classified"], 0)
        self.assertEqual(res_bogus["source"], "fallback")
        self.assertEqual(res_bogus["histogram"], [{"mode": "uncertain", "count": 1}])

    def test_h2_m4_fifo_nonblocking_and_dir_fd_symlink_refusal(self):
        fifo_path = self.work / "pipe.jsonl"
        os.mkfifo(fifo_path)
        t0 = time.monotonic()
        res = jev_bench_cluster.run_cluster(str(fifo_path))
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertEqual(res["source"], "refused")
        self.assertEqual(res["total"], 0)

        # Directory walk via dir_fd refuses symlinks and FIFOs cleanly
        d = self.work / "bench_dir"
        d.mkdir()
        self.write("bench_dir/r1.jsonl", '{"id":"ok-1","passed":false,"error":"e1"}\n')
        outside = self.write("outside.jsonl", '{"id":"evil-1","passed":false,"error":"secret"}\n')
        os.symlink(outside, d / "link.jsonl")
        os.mkfifo(d / "pipe_in_dir.jsonl")
        with mock.patch.object(jev, "call_with_backoff", return_value={"mode_f1": {"choice": "scope_leak", "confidence": 0.9}}):
            res_d = jev_bench_cluster.run_cluster(str(d))
        self.assertEqual(res_d["total"], 1)
        self.assertEqual(res_d["failed"], 1)
        self.assertEqual(res_d["classified"], 1)
        self.assertEqual(res_d["skipped_symlinks"], 1)

    def test_h5_nan_inf_out_of_range_confidence_fail_closed(self):
        f = self.write("one.jsonl", '{"id":"c1","passed":false,"error":"err"}\n')
        for bad_ans in (
            {"mode_f1": {"choice": "scope_leak", "confidence": float("nan")}},
            {"mode_f1": {"choice": "scope_leak", "confidence": float("inf")}},
            {"mode_f1": {"choice": "scope_leak", "confidence": 1.5}},
            {"mode_f1": {"choice": "scope_leak", "confidence": -0.2}},
            {"mode_f1": {"choice": "scope_leak", "probabilities": {"scope_leak": float("nan")}}},
            {"mode_f1": {"choice": "scope_leak", "probabilities": {"scope_leak": 2.0}}},
        ):
            with mock.patch.object(jev, "call_with_backoff", return_value=bad_ans):
                res = jev_bench_cluster.run_cluster(str(f))
            self.assertEqual(res["classified"], 0)
            self.assertEqual(res["source"], "fallback")
            self.assertEqual(res["histogram"], [{"mode": "uncertain", "count": 1}])

        # Valid probabilities[choice] when confidence absent succeeds
        with mock.patch.object(jev, "call_with_backoff", return_value={"mode_f1": {"choice": "scope_leak", "probabilities": {"scope_leak": 0.92}}}):
            res_ok = jev_bench_cluster.run_cluster(str(f))
        self.assertEqual(res_ok["classified"], 1)
        self.assertEqual(res_ok["histogram"], [{"mode": "scope_leak", "count": 1}])

    def test_max_cases_cap_30_and_batching_8(self):
        jsonl = "\n".join(json.dumps({"id": "c-%02d" % i, "passed": False, "error": "mismatch %d" % i}) for i in range(40))
        f = self.write("many.jsonl", jsonl + "\n")
        batch_records = {}
        lock = threading.Lock()
        in_flight = 0
        max_in_flight = 0

        def fake_jev(state, questions, **kwargs):
            nonlocal in_flight, max_in_flight
            fids = sorted(state["cases"].keys(), key=lambda k: int(k[1:]))
            b_idx = (int(fids[0][1:]) - 1) // jev_bench_cluster.BATCH_SIZE
            with lock:
                in_flight += 1
                if in_flight > max_in_flight:
                    max_in_flight = in_flight
                batch_records[b_idx] = (len(fids), kwargs.get("saved_bytes"))
            time.sleep(0.04 * (4 - b_idx))
            with lock:
                in_flight -= 1
            return {"mode_" + cid: {"choice": "chunk_truncation", "confidence": 0.9} for cid in fids}

        with mock.patch.object(jev, "call_with_backoff", side_effect=fake_jev):
            res = jev_bench_cluster.run_cluster(str(f), max_cases=99, exemplars=2)

        self.assertEqual(res["total"], 40)
        self.assertEqual(res["failed"], 40)
        self.assertEqual(res["classified"], 30)
        self.assertGreaterEqual(max_in_flight, 2, "Expected concurrent multi-batch execution")
        self.assertEqual([batch_records[i][0] for i in (0, 1, 2, 3)], [8, 8, 8, 6])
        self.assertIsNone(batch_records[1][1])
        self.assertIsNone(batch_records[2][1])
        self.assertIsNone(batch_records[3][1])
        self.assertEqual(len(res["buckets"]["chunk_truncation"]), 2)
        self.assertEqual([e["case_id"] for e in res["buckets"]["chunk_truncation"]], ["c-00", "c-01"])

    def test_jev_unavailable_and_malformed_bucket_uncertain(self):
        f = self.write("fail.jsonl", '{"id":"case1","passed":false,"error":"boom"}\n{"id":"case2","ok":false,"error":"bad"}\n')
        with mock.patch.object(jev, "call_with_backoff", side_effect=jev.JevError("down")):
            rc, out = _run_cli(jev_bench_cluster, [str(f), "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["source"], "fallback")
        self.assertEqual(data["classified"], 0)
        self.assertEqual(data["histogram"], [{"mode": "uncertain", "count": 2}])

        with mock.patch.object(jev, "call_with_backoff", return_value={"mode_f1": {"choice": "bogus_mode", "confidence": 0.99}}):
            res_bad = jev_bench_cluster.run_cluster(str(f))
        self.assertEqual(res_bad["classified"], 0)
        self.assertEqual(res_bad["histogram"], [{"mode": "uncertain", "count": 2}])

    def test_secret_redaction_never_sent_or_printed(self):
        case = {
            "id": "sec-1",
            "passed": False,
            "query": "fetch %s" % FAKE_PG_URL,
            "actual": "returned %s and %s" % (FAKE_GH_PAT, FAKE_SK),
            "transcript": FAKE_PEM,
        }
        f = self.write("secrets.json", json.dumps([case]))
        sent = []

        def inspect_jev(state, questions, **kwargs):
            sent.append(json.dumps(state))
            return {"mode_f1": {"choice": "scope_leak", "confidence": 0.92}}

        with mock.patch.object(jev, "call_with_backoff", side_effect=inspect_jev):
            rc1, out_t = _run_cli(jev_bench_cluster, [str(f), "--format", "toon"])
            rc2, out_j = _run_cli(jev_bench_cluster, [str(f), "--format", "json"])
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertTrue(sent)
        combined = "\n".join(sent) + "\n" + out_t + "\n" + out_j
        for secret in SECRET_MARKERS:
            self.assertNotIn(secret, combined)

    def test_symlink_refusal_and_4mib_cap(self):
        real = self.write("real.jsonl", '{"id":"1","passed":false}\n')
        link = self.work / "link.jsonl"
        os.symlink(real, link)
        res_link = jev_bench_cluster.run_cluster(str(link))
        self.assertEqual(res_link["source"], "refused")
        self.assertEqual(res_link["total"], 0)

        line = json.dumps({"id": "x", "passed": False, "transcript": "z" * 4000}) + "\n"
        big_jsonl = self.work / "big.jsonl"
        big_jsonl.write_bytes((line * 1150).encode("utf-8"))
        raw, fsize, truncated, err = jev_bench_cluster.read_bounded_bytes(big_jsonl)
        self.assertEqual(err, "")
        self.assertTrue(truncated)
        self.assertGreater(fsize, jev_bench_cluster.MAX_INPUT_BYTES)
        self.assertEqual(len(raw), jev_bench_cluster.MAX_INPUT_BYTES)
        parsed, perr = jev_bench_cluster.parse_cases(raw.decode("utf-8"), truncated=True)
        self.assertEqual(perr, "")
        self.assertGreater(len(parsed), 500)

        big_json = self.work / "big.json"
        big_json.write_bytes(b'{"cases": [{"id": "1", "passed": false, "pad": "' + b"a" * (4 * 1024 * 1024 + 500) + b'"}]}')
        rc, out = _run_cli(jev_bench_cluster, [str(big_json), "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["source"], "error")

    def test_high4_self_test_exit_codes_and_help_single_output(self):
        rc1, out1 = _run_cli(jev_bench_cluster, ["--self-test"])
        rc2, out2 = _run_cli(jev_bench_cluster, ["--self-test", "--format", "json"])
        rc3, out3 = _run_cli(jev_bench_cluster, [])
        rc_h, out_h = _run_cli(jev_bench_cluster, ["--help"])
        self.assertEqual(rc1, 0)
        self.assertRegex(out1.strip(), r"^SELF-TEST: PASS \(\d+ assertions\)$")
        self.assertEqual(rc2, 0)
        self.assertTrue(json.loads(out2)["ok"])
        self.assertEqual(rc3, 0)
        self.assertIn("BENCH-CLUSTER:", out3)
        self.assertEqual(rc_h, 0)
        self.assertEqual(len(out_h.strip().splitlines()), 1)

        with mock.patch.object(jev_bench_cluster, "parse_cases", return_value=([], "boom")):
            rc_fail, out_fail = _run_cli(jev_bench_cluster, ["--self-test"])
        self.assertEqual(rc_fail, 1)
        self.assertIn("SELF-TEST: FAIL", out_fail)


# ===========================================================================
# 4. Common portability & usage-log isolation checks
# ===========================================================================

class TestCommonHardening(_ScratchTestCase):
    def test_m1_l1_sys_path_portability_and_usage_log_isolation(self):
        self.assertIn(str(SRC_DIR), sys.path)
        self.assertIn(str(SRC_DIR.parent), sys.path)
        self.assertEqual(jev.JEV_USAGE_LOG, ISOLATED_USAGE_LOG)
        self.assertNotEqual(jev.JEV_USAGE_LOG.resolve(), DEFAULT_USAGE_LOG.resolve())

        before_size = DEFAULT_USAGE_LOG.stat().st_size if DEFAULT_USAGE_LOG.exists() else None
        jev.append_record(jev.base_record("call", "unit-test-isolation"))
        after_size = DEFAULT_USAGE_LOG.stat().st_size if DEFAULT_USAGE_LOG.exists() else None
        self.assertEqual(before_size, after_size)
        self.assertTrue(ISOLATED_USAGE_LOG.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
