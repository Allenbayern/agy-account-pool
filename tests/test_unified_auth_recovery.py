# -*- coding: utf-8 -*-
"""Isolated regression tests for unified agy-swap / agy-account-pool auth recovery.

Covers:
  - Core 401 / UNAUTHENTICATED / invalid_grant / Authentication expired triggers
  - Plugin / MCP / prompt / quoted / third-party API / bare number 401 non-triggers
  - Core login read-only verification (healthy veto, invalid confirm, unverified hold)
  - Dynamic top-3 soonest-resetting Gemini weekly quota priority + fallthrough + health floor
  - Anti-double-hop (expected-current, expected-alias, debounce)
  - Work lease block & circuit breaker L1/L2 (including cross-account invalid_grant)
  - Anti-replay, model preservation, no sensitive logging
  - End-to-end sandboxed ~/.local/libexec/agy shim behavior (normal + engineering + skip + subcmd)
"""

import argparse
import datetime as _dt
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agy_follow_lib import (
    auth_guard,
    config,
    cooldown_policy,
    daemon_loop,
    deploy_gate,
    model_entitlement,
    monitor,
    quota,
    switcher,
)


def _acct(aid, email, w5h=1.0, weekly=1.0, wk_off_s=3600, h5_off_s=3600, now=None, has_weekly=True, models_min=None):
    now = int(now if now is not None else time.time())
    h5_iso = _dt.datetime.fromtimestamp(now + h5_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    wk_iso = _dt.datetime.fromtimestamp(now + wk_off_s, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    buckets = []
    if has_weekly:
        buckets.append({"window": "weekly", "remaining_fraction": weekly, "reset_time": wk_iso})
    buckets.append({"window": "5h", "remaining_fraction": w5h, "reset_time": h5_iso})
    m_frac = min(w5h, weekly) if models_min is None else models_min
    return {
        "id": aid,
        "email": email,
        "disabled": False,
        "token": {
            "access_token": "SYNTH_SECRET_ACCESS_%s" % aid,
            "refresh_token": "SYNTH_SECRET_REFRESH_%s" % aid,
            "expiry_timestamp": now + 3600,
            "project_id": "proj-%s" % aid,
        },
        "quota": {
            "last_updated": now,
            "subscription_tier": "PRO",
            "models": [
                {"name": "gemini-4-hydrogen", "percentage": int(round(m_frac * 100)), "reset_time": h5_iso},
                {"name": "gemini-4-neon", "percentage": int(round(m_frac * 100)), "reset_time": h5_iso},
            ],
            "quota_groups": [
                {
                    "display_name": "Gemini Models",
                    "remaining_fraction": min(w5h, weekly),
                    "buckets": buckets,
                }
            ],
        },
    }


class TestUnifiedAuthRecovery(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="agy-auth-rec-")
        self.root = self._tmp.name
        self.home = os.path.join(self.root, "home")
        self.tools_dir = os.path.join(self.home, ".antigravity_tools")
        self.acct_dir = os.path.join(self.tools_dir, "accounts")
        self.gemini_dir = os.path.join(self.home, ".gemini")
        self.cli_dir = os.path.join(self.gemini_dir, "antigravity-cli")
        self.cli_log_dir = os.path.join(self.cli_dir, "log")
        self.state_dir = os.path.join(self.home, ".local", "state", "agy-account-follow")
        for d in (self.acct_dir, self.cli_log_dir, self.state_dir):
            os.makedirs(d, exist_ok=True)
        self.env_patch = patch.dict(
            os.environ,
            {
                "HOME": self.home,
                "AGY_TOOLS_DIR": self.tools_dir,
                "AGY_GEMINI_DIR": self.gemini_dir,
                "AGY_CLI_DIR": self.cli_dir,
                "AGY_FOLLOW_STATE_DIR": self.state_dir,
                "AGY_FOLLOW_CONFIG": os.path.join(self.home, ".config", "agy-account-follow", "config.json"),
                "AGY_FOLLOW_STATE": os.path.join(self.state_dir, "state.json"),
                "AGY_FOLLOW_LOCK": os.path.join(self.state_dir, "lock"),
                "AGY_FOLLOW_LOG": os.path.join(self.state_dir, "agy-account-follow.log"),
                "AGY_WORK_LEASE_PATH": os.path.join(self.cli_dir, "cache", "work_lease.json"),
                "AGY_DUAL_MODEL_GATE_ENABLED": "1",
                "AGY_FOLLOW_SKIP": "0",
                "AGY_POOL_AUTO_SWITCH": "1",
                "AGY_SAFE_TARGET_FLOOR": "0.05",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self._tmp.cleanup()

    def _seed_pool(self, accts, cli_email=None, entitlements=None):
        index = []
        for a in accts:
            p = os.path.join(self.acct_dir, "%s.json" % a["id"])
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(a, fh)
            index.append({"id": a["id"], "email": a["email"], "disabled": bool(a.get("disabled"))})
        with open(os.path.join(self.tools_dir, "accounts.json"), "w", encoding="utf-8") as fh:
            json.dump({"accounts": index, "current_account_id": accts[0]["id"]}, fh)
        if cli_email:
            target = next(a for a in accts if a["email"] == cli_email)
            switcher.sync_cli_only(target, no_reload=True, sync_cursor_flag=False, force=True)
        now = int(time.time())
        state = config.load_state()
        for a in accts:
            em = a["email"].lower()
            st_val = (entitlements or {}).get(em, "verified_dual_ok")
            model_entitlement.record_entitlement_result(
                state,
                a,
                {
                    "status": st_val,
                    "has_hydrogen": st_val == "verified_dual_ok",
                    "has_neon": st_val == "verified_dual_ok",
                    "total_models": 40 if st_val == "verified_dual_ok" else 5,
                    "identity_verified": True,
                    "source": model_entitlement.NATIVE_MODEL_SOURCE,
                    "reason": st_val,
                },
                now=now,
                file_sig=model_entitlement.account_file_signature(a),
            )
        config.save_state(state)

    def _ar_args(self, **kw):
        defaults = {
            "print_alias": False,
            "cli_only": True,
            "exit_code": 1,
            "expected_current": "",
            "expected_alias": "",
            "since": None,
            "stderr_file": "",
            "stderr_stdin": False,
            "verify_mode": "auto",
            "cooldown_seconds": 1800,
            "group": "gemini",
            "threshold": 0.15,
            "stair_thresholds": "0.20,0.10,0.05,0.00",
            "no_reload": True,
            "no_notify": True,
            "dry_run": False,
            "json": True,
        }
        defaults.update(kw)
        return argparse.Namespace(**defaults)

    def _call_recover(self, args, verify_fn=None, now=None):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = auth_guard.handle_auth_recover(args, verify_fn=verify_fn, now=now)
        raw = buf.getvalue().strip()
        return rc, (json.loads(raw) if raw else {})

    def test_01_classifier_core_triggers_and_false_positive_exclusions(self):
        positives = [
            ("Error: Authentication expired. Please sign in again.", "auth_expired", "high"),
            ("rpc error: code = Unauthenticated desc = invalid credentials", "unauthenticated", "high"),
            ("E1225 10:00:00.000 1 server_oauth.go:88] oauth2: invalid_grant", "invalid_grant", "high"),
            ("googleapi: Error 401: Request had invalid authentication credentials.", "http_401", "high"),
            ("HTTP 401 Unauthorized", "http_401", "medium"),
        ]
        for line, kind, conf in positives:
            res = auth_guard.classify_core_auth_failure(line, source="stderr")
            self.assertTrue(res["matched"], line)
            self.assertEqual(res["kind"], kind, line)
            self.assertEqual(res["confidence"], conf, line)

        negatives = [
            "MCP server chrome-devtools returned 401 Unauthorized",
            "mcp_server: UNAUTHENTICATED calling tool",
            "Error: call_mcp_tool failed: Authentication expired",
            "E1225 10:00:00.000 1 rpcs_plugin_auth.go:42] invalid_grant",
            "plugin auth error: invalid_grant",
            "extension host: 401 Unauthorized",
            '"prompt": "explain 401 UNAUTHENTICATED and invalid_grant"',
            "user: why did I get Authentication expired?",
            "assistant: HTTP 401 means unauthorized",
            "api.openai.com returned 401 Unauthorized",
            "api.github.com: 401 Unauthorized",
            "processed 401 lines in 0.2s",
            "line 401: syntax error",
            "+ HTTP 401 Unauthorized",
            "+++ b/foo.py 401",
            "diff --git a/plugin/auth.py 401",
        ]
        for line in negatives:
            res = auth_guard.classify_core_auth_failure(line, source="stderr")
            self.assertFalse(res["matched"], f"should NOT trigger: {line} -> {res}")

        # monitor.classify_fatal_risk_line also ignores plugin/MCP/prompt invalid_grant
        self.assertIsNone(monitor.classify_fatal_risk_line("E1225 10:00:00.000 1 rpcs_plugin_auth.go:42] invalid_grant"))
        self.assertIsNone(monitor.classify_fatal_risk_line("mcp server error: invalid_grant"))
        self.assertIsNone(monitor.classify_fatal_risk_line('"prompt": "invalid_grant"'))
        self.assertEqual(
            monitor.classify_fatal_risk_line("E1225 10:00:00.000 1 server_oauth.go:88] invalid_grant"),
            "invalid_grant",
        )

    def test_02_core_401_triggers_switch_and_mcp_does_not(self):
        now = int(time.time())
        a1 = _acct("a1", "a1@example.com", w5h=1.0, weekly=1.0, wk_off_s=4 * 3600, now=now)
        a2 = _acct("a2", "a2@example.com", w5h=1.0, weekly=1.0, wk_off_s=5 * 3600, now=now)
        self._seed_pool([a1, a2], cli_email="a1@example.com")

        mcp_err = os.path.join(self.root, "mcp.err")
        pathlib.Path(mcp_err).write_text("MCP server github returned HTTP 401 UNAUTHENTICATED\n", encoding="utf-8")
        rc, out = self._call_recover(
            self._ar_args(stderr_file=mcp_err, expected_alias=config.account_alias("a1@example.com")),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out["decision"], "no_core_auth_error")
        self.assertEqual(switcher.cli_identity()[0], "a1@example.com")

        # Exit code 0 never triggers even with core 401 stderr
        core_err = os.path.join(self.root, "core.err")
        pathlib.Path(core_err).write_text(
            "Error: Authentication expired\nSYNTH_SECRET_ACCESS_LEAK_CHECK\n",
            encoding="utf-8",
        )
        rc0, out0 = self._call_recover(
            self._ar_args(exit_code=0, stderr_file=core_err),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now,
        )
        self.assertEqual(rc0, 0)
        self.assertEqual(out0["decision"], "exit_ok_no_recover")
        self.assertEqual(switcher.cli_identity()[0], "a1@example.com")

        # Non-zero core error confirmed by probe switches safely, no secret/email leak
        rc1, out1 = self._call_recover(
            self._ar_args(stderr_file=core_err, expected_alias=config.account_alias("a1@example.com")),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now,
        )
        self.assertEqual(rc1, 0)
        self.assertEqual(out1["action"], "switched")
        self.assertEqual(out1["from_alias"], config.account_alias("a1@example.com"))
        self.assertEqual(out1["to_alias"], config.account_alias("a2@example.com"))
        self.assertFalse(out1["replayed"])
        self.assertEqual(switcher.cli_identity()[0], "a2@example.com")
        blob = json.dumps(out1) + pathlib.Path(os.environ["AGY_FOLLOW_LOG"]).read_text(encoding="utf-8")
        self.assertNotIn("SYNTH_SECRET", blob)
        self.assertNotIn("a1@example.com", blob)
        self.assertNotIn("a2@example.com", blob)

    def test_03_verify_veto_healthy_and_hold_medium_unverified(self):
        now = int(time.time())
        a1 = _acct("a1", "a1@example.com", wk_off_s=3600, now=now)
        a2 = _acct("a2", "a2@example.com", wk_off_s=7200, now=now)
        self._seed_pool([a1, a2], cli_email="a1@example.com")

        err = os.path.join(self.root, "err.txt")
        pathlib.Path(err).write_text("Error: Authentication expired\n", encoding="utf-8")
        rc, out = self._call_recover(
            self._ar_args(stderr_file=err),
            verify_fn=lambda _a: {"status": "verified_dual_ok", "reason": "verified_dual_ok", "total_models": 40},
            now=now,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out["decision"], "core_auth_healthy_veto")
        self.assertEqual(switcher.cli_identity()[0], "a1@example.com")

        med_err = os.path.join(self.root, "med.txt")
        pathlib.Path(med_err).write_text("HTTP 401 Unauthorized\n", encoding="utf-8")
        rc_m, out_m = self._call_recover(
            self._ar_args(stderr_file=med_err),
            verify_fn=lambda _a: {"status": "unknown", "reason": "network_timeout"},
            now=now,
        )
        self.assertEqual(rc_m, 0)
        self.assertEqual(out_m["decision"], "auth_unverified_hold")
        self.assertEqual(switcher.cli_identity()[0], "a1@example.com")

    def test_04_top3_weekly_reset_priority_and_fallthrough_with_health_floor(self):
        now = int(time.time())
        active = _acct("cur", "cur@example.com", w5h=1.0, weekly=1.0, wk_off_s=50 * 3600, now=now)
        t1_quarantined = _acct("t1", "t1@example.com", w5h=1.0, weekly=1.0, wk_off_s=1 * 3600, now=now)
        t2_low_floor = _acct("t2", "t2@example.com", w5h=1.0, weekly=0.04, wk_off_s=2 * 3600, now=now, models_min=0.04)
        t3_bad_ent = _acct("t3", "t3@example.com", w5h=1.0, weekly=1.0, wk_off_s=3 * 3600, now=now)
        t4_ok = _acct("t4", "t4@example.com", w5h=0.90, weekly=0.90, wk_off_s=4 * 3600, now=now)
        t5_ok = _acct("t5", "t5@example.com", w5h=0.95, weekly=0.95, wk_off_s=5 * 3600, now=now)
        t6_ok = _acct("t6", "t6@example.com", w5h=1.0, weekly=1.0, wk_off_s=6 * 3600, now=now)
        self._seed_pool(
            [active, t6_ok, t5_ok, t4_ok, t3_bad_ent, t2_low_floor, t1_quarantined],
            cli_email="cur@example.com",
            entitlements={"t3@example.com": "confirmed_missing_required"},
        )
        state = config.load_state()
        quota.set_account_cooldown(state, "t1@example.com", now + 3600, "auth_error_401", now=now, group=None)
        config.save_state(state)

        err = os.path.join(self.root, "401.err")
        pathlib.Path(err).write_text("Error: Authentication expired\n", encoding="utf-8")

        # Falls through t1 (quarantined), t2 (4% < 5% floor), t3 (dual-model ineligible) -> picks t4
        rc1, out1 = self._call_recover(
            self._ar_args(stderr_file=err, expected_current="cur@example.com"),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now,
        )
        self.assertEqual(rc1, 0)
        self.assertEqual(out1["to_alias"], config.account_alias("t4@example.com"))

        # Next failure on t4 (after debounce) rotates to t5, then t6 in ascending weekly reset order
        rc2, out2 = self._call_recover(
            self._ar_args(stderr_file=err, expected_current="t4@example.com"),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now + 30,
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(out2["to_alias"], config.account_alias("t5@example.com"))

        rc3, out3 = self._call_recover(
            self._ar_args(stderr_file=err, expected_current="t5@example.com"),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now + 60,
        )
        self.assertEqual(rc3, 0)
        self.assertEqual(out3["to_alias"], config.account_alias("t6@example.com"))

    def test_05_anti_double_hop_lease_block_and_l2_invalid_grant(self):
        now = int(time.time())
        a1 = _acct("a1", "a1@example.com", wk_off_s=3600, now=now)
        a2 = _acct("a2", "a2@example.com", wk_off_s=7200, now=now)
        a3 = _acct("a3", "a3@example.com", wk_off_s=10800, now=now)
        self._seed_pool([a1, a2, a3], cli_email="a2@example.com")

        err = os.path.join(self.root, "ig.err")
        pathlib.Path(err).write_text("E1225 10:00:00.000 1 server_oauth.go:88] invalid_grant\n", encoding="utf-8")

        # Anti-double-hop: expected_alias/expected_current was a1, daemon already rotated to a2
        rc_hop, out_hop = self._call_recover(
            self._ar_args(stderr_file=err, expected_alias=config.account_alias("a1@example.com")),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now,
        )
        self.assertEqual(rc_hop, 0)
        self.assertEqual(out_hop["decision"], "already_rotated")
        self.assertEqual(switcher.cli_identity()[0], "a2@example.com")

        # Work lease block prevents switching (rc=5)
        with patch.object(auth_guard, "gate_switch_locked", return_value={"allowed": False, "reason": "ACTIVE"}):
            rc_wl, out_wl = self._call_recover(
                self._ar_args(stderr_file=err, expected_current="a2@example.com"),
                verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
                now=now,
            )
        self.assertEqual(rc_wl, 5)
        self.assertEqual(out_wl["decision"], "work_lease_blocked")
        self.assertEqual(switcher.cli_identity()[0], "a2@example.com")

        # First invalid_grant cools down a2 & switches to a1 (soonest weekly reset 1h < 3h);
        # second cross-account invalid_grant trips L2 freeze without switching
        rc_ig1, out_ig1 = self._call_recover(
            self._ar_args(stderr_file=err, expected_current="a2@example.com"),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now,
        )
        self.assertEqual(rc_ig1, 0)
        self.assertEqual(out_ig1["action"], "switched")
        self.assertEqual(out_ig1["to_alias"], config.account_alias("a1@example.com"))

        rc_ig2, out_ig2 = self._call_recover(
            self._ar_args(stderr_file=err, expected_current="a1@example.com"),
            verify_fn=lambda _a: {"status": "unknown", "reason": "http_401_unauthorized"},
            now=now + 30,
        )
        self.assertEqual(rc_ig2, 0)
        self.assertEqual(out_ig2["decision"], "circuit_breaker_l2_frozen")
        self.assertTrue(cooldown_policy.get_circuit_breaker_status(config.load_state(), now=now + 30)["l2_frozen"])
        self.assertEqual(switcher.cli_identity()[0], "a1@example.com")

    def test_06_shim_end_to_end_streaming_no_replay_and_gates(self):
        real_shim = pathlib.Path.home() / ".local" / "libexec" / "agy"
        if not real_shim.is_file():
            self.skipTest("~/.local/libexec/agy not present")

        # Contract check with deploy_gate.py
        adapter = pathlib.Path(self.root) / "adapter.py"
        adapter.write_text(
            "def build_env(env):\n"
            '    env["AGY_SWAP_NO_AUTO"] = "1"\n'
            '    env["AGY_SWAP_SKIP_SYNC"] = "1"\n'
            '    env["AGY_FOLLOW_SKIP"] = "1"\n'
            '    env["AGY_DISPATCH_NO_ROTATE"] = "1"\n'
            "    return env\n",
            encoding="utf-8",
        )
        single_bin = pathlib.Path(self.root) / "bin_agy"
        single_bin.write_text(
            '#!/bin/sh\nexport AGY_CLI_FORCE_FILE_TOKEN_STORAGE="${AGY_CLI_FORCE_FILE_TOKEN_STORAGE:-1}"\n'
            'exec "$HOME/.local/libexec/agy" "$@"\n',
            encoding="utf-8",
        )
        audit = deploy_gate.audit_wrappers_and_timers(
            wrapper_bin=single_bin,
            wrapper_libexec=real_shim,
            adapter_py=adapter,
            shim_template=real_shim,
        )
        self.assertTrue(audit["wrappers_honor_suppression"], audit)

        # Build isolated sandbox HOME executing a copy of the deployed shim
        sb_home = pathlib.Path(self.root) / "sb_home"
        sb_real_dir = sb_home / ".local" / "libexec" / "agy-real"
        sb_bin_dir = sb_home / ".local" / "bin"
        sb_tmp = pathlib.Path(self.root) / "sb_tmp"
        sb_real_dir.mkdir(parents=True)
        sb_bin_dir.mkdir(parents=True)
        sb_tmp.mkdir(parents=True)
        sb_shim = sb_home / ".local" / "libexec" / "agy"
        shutil.copy2(real_shim, sb_shim)
        sb_shim.chmod(0o755)

        calls_log = pathlib.Path(self.root) / "calls.log"
        real_calls = pathlib.Path(self.root) / "real_calls.log"
        fake_real = sb_real_dir / "agy"
        fake_real.write_text(
            "#!/usr/bin/env bash\n"
            'echo "REAL|$AGY_SWAP_NO_AUTO|$AGY_SWAP_SKIP_SYNC|$*" >> "$FAKE_REAL_LOG"\n'
            'printf "stream-line-1\\n"\n'
            'printf "stream-line-2\\n"\n'
            'if [ -n "${FAKE_ERR:-}" ]; then printf "%s\\n" "$FAKE_ERR" >&2; fi\n'
            'exit "${FAKE_RC:-0}"\n',
            encoding="utf-8",
        )
        fake_real.chmod(0o755)

        fake_follow = sb_bin_dir / "agy-account-follow"
        fake_follow.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "auth-recover" ] && [ "${2:-}" = "--print-alias" ]; then echo "acct-11111111"; exit 0; fi\n'
            'echo "FOLLOW|$*" >> "$FAKE_FOLLOW_LOG"\n'
            'exit 0\n',
            encoding="utf-8",
        )
        fake_follow.chmod(0o755)

        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(sb_home),
            "TMPDIR": str(sb_tmp),
            "FAKE_REAL_LOG": str(real_calls),
            "FAKE_FOLLOW_LOG": str(calls_log),
        }

        def _run_shim(args, extra_env=None):
            if calls_log.exists():
                calls_log.unlink()
            if real_calls.exists():
                real_calls.unlink()
            env = dict(base_env)
            if extra_env:
                env.update(extra_env)
            p = subprocess.run([str(sb_shim)] + args, env=env, capture_output=True, text=True, check=False)
            flog = calls_log.read_text(encoding="utf-8") if calls_log.exists() else ""
            rlog = real_calls.read_text(encoding="utf-8") if real_calls.exists() else ""
            return p, flog, rlog

        # A) Engineering call (AGY_SWAP_NO_AUTO=1 AGY_SWAP_SKIP_SYNC=1) + 401 failure:
        #    streaming stdout/stderr preserved, exit code 7 preserved, no replay, JIT + auth-recover both called
        p, flog, rlog = _run_shim(
            ["--model", "gemini-4-hydrogen", "-p", "auth login invalid_grant"],
            {"AGY_SWAP_NO_AUTO": "1", "AGY_SWAP_SKIP_SYNC": "1", "FAKE_RC": "7", "FAKE_ERR": "Error: Authentication expired"},
        )
        self.assertEqual(p.returncode, 7)
        self.assertEqual(p.stdout, "stream-line-1\nstream-line-2\n")
        self.assertIn("Error: Authentication expired", p.stderr)
        self.assertEqual(len(rlog.splitlines()), 1, "must NOT replay task")
        self.assertIn("REAL|1|1|--model gemini-4-hydrogen -p auth login invalid_grant", rlog)
        self.assertIn("--jit", flog)
        self.assertIn("auth-recover --cli-only --exit-code 7", flog)
        self.assertIn("--expected-alias acct-11111111", flog)
        # Temp stderr capture directory must be cleaned up
        self.assertEqual(list(sb_tmp.iterdir()), [])

        # B) Normal agy exports AGY_SWAP_NO_AUTO=1 and AGY_SWAP_SKIP_SYNC=1 to children
        p, flog, rlog = _run_shim(["-p", "hi"], {"FAKE_RC": "0", "FAKE_ERR": "Error: Authentication expired"})
        self.assertEqual(p.returncode, 0)
        self.assertIn("REAL|1|1|-p hi", rlog)
        self.assertIn("--jit", flog)
        self.assertNotIn("auth-recover", flog)

        # C) Explicit disable AGY_FOLLOW_SKIP=1 skips both JIT and auth-recover
        p, flog, rlog = _run_shim(["-p", "hi"], {"AGY_FOLLOW_SKIP": "1", "FAKE_RC": "7", "FAKE_ERR": "Error: Authentication expired"})
        self.assertEqual(p.returncode, 7)
        self.assertEqual(flog, "")
        self.assertEqual(len(rlog.splitlines()), 1)

        # D) Account management commands bypass JIT and auth-recover
        for sub in (["auth", "status"], ["login"], ["logout"], ["config"], ["mcp"], ["plugin"], ["--help"], ["-h"], ["--version"]):
            p, flog, rlog = _run_shim(sub, {"FAKE_RC": "1", "FAKE_ERR": "Error: Authentication expired"})
            self.assertEqual(p.returncode, 1)
            self.assertEqual(flog, "", f"subcmd {sub} must bypass pool")


if __name__ == "__main__":
    unittest.main()
