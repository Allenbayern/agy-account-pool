# -*- coding: utf-8 -*-
"""Tests for quota snapshot, rollback guard/audit, 0.15 threshold, and hardened stale ACP 429 breaker."""

import base64
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agy_follow_lib import config, engine, low_quota_refresh, switcher, work_lease  # noqa: E402

ACP_RELOAD_PATH = Path("/home/allen/.local/bin/agy-acp-reload")


def _load_acp_reload():
    loader = importlib.machinery.SourceFileLoader("agy_acp_reload_mod", str(ACP_RELOAD_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _acct_payload(acct_id, email, w5h=0.80, weekly=0.90, gem_pct=80, now=None, w5h_in_s=3600, wk_in_s=4 * 86400):
    now = int(now if now is not None else time.time())
    r5h = datetime.fromtimestamp(now + w5h_in_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rwk = datetime.fromtimestamp(now + wk_in_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "id": acct_id,
        "email": email,
        "disabled": False,
        "validation_blocked": False,
        "proxy_disabled": True,
        "token": {
            "access_token": "tok-" + acct_id,
            "refresh_token": "ref-" + acct_id,
            "id_token": "",
            "token_type": "Bearer",
            "expires_in": 3600,
            "expiry_timestamp": now + 3600,
            "email": email,
        },
        "quota": {
            "last_updated": now,
            "models": [
                {"name": "gemini-4-hydrogen-high", "percentage": int(gem_pct), "reset_time": r5h},
            ],
            "quota_groups": [
                {
                    "display_name": "Gemini",
                    "buckets": [
                        {"window": "weekly", "remaining_fraction": float(weekly), "reset_time": rwk},
                        {"window": "5h", "remaining_fraction": float(w5h), "reset_time": r5h},
                    ],
                }
            ],
        },
    }


class TestPoolThresholdAndRollbackGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="agy-fix2-"))
        self.home = self.tmp / "home"
        self.gemini = self.home / ".gemini"
        self.tools = self.home / ".antigravity_tools"
        self.accounts_dir = self.tools / "accounts"
        self.state_dir = self.home / ".local" / "state" / "agy-account-follow"
        self.accounts_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.gemini / "antigravity-cli" / "cache").mkdir(parents=True, exist_ok=True)
        (self.gemini / "antigravity").mkdir(parents=True, exist_ok=True)
        self.snap_path = self.state_dir / "active-quota-snapshot.json"
        self.log_path = self.state_dir / "agy-account-follow.log"
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "AGY_FOLLOW_HOME": str(self.home),
                "AGY_FOLLOW_LOG_PATH": str(self.log_path),
                "AGY_ACTIVE_QUOTA_SNAPSHOT_PATH": str(self.snap_path),
                "AGY_DUAL_MODEL_GATE": "0",
                "AGY_WORK_LEASE_ENABLED": "0",
                "AGY_NO_NOTIFY": "1",
                "AGY_FOLLOW_QUIET": "1",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_pool(self, accounts, cursor_id):
        idx = {
            "current_agy_account_id": cursor_id,
            "accounts": [{"id": a["id"], "email": a["email"]} for a in accounts],
        }
        (self.tools / "accounts.json").write_text(json.dumps(idx), encoding="utf-8")
        for a in accounts:
            (self.accounts_dir / f"{a['id']}.json").write_text(json.dumps(a), encoding="utf-8")

    def _args(self, **overrides):
        base = {
            "mode": "pool",
            "source": "classic",
            "group": "gemini",
            "threshold": 0.15,
            "urgent_threshold": 0.05,
            "stair_thresholds": "off",
            "burn_through_seconds": 7200,
            "weekly_reset_upgrade": False,
            "idle_seconds": 15.0,
            "idle_max_wait": 120.0,
            "sync_cursor": True,
            "no_reload": True,
            "no_notify": True,
            "cli_only": True,
            "force": False,
            "extra_log": [],
        }
        base.update(overrides)
        return engine.argparse.Namespace(**base)

    def test_defaults_tightened(self):
        svc = Path("/home/allen/.config/systemd/user/agy-account-follow.service").read_text(encoding="utf-8")
        self.assertIn("--threshold 0.15", svc)
        self.assertIn("--stair-thresholds off", svc)
        settings = json.loads(Path("/home/allen/.config/agy-account-follow/settings.json").read_text(encoding="utf-8"))
        self.assertEqual(settings["threshold"], 0.15)
        self.assertEqual(settings["stair_thresholds"], "off")
        self.assertEqual(config.DEFAULT_LOW_QUOTA_REFRESH["threshold"], 0.30)
        self.assertEqual(config.DEFAULT_LOW_QUOTA_REFRESH["interval_seconds"], 60)

    def test_proactive_switch_at_015_even_near_5h_reset(self):
        now = int(time.time())
        a_low = _acct_payload("id-low", "low@example.com", w5h=0.04, weekly=0.50, gem_pct=4, now=now, w5h_in_s=3600)
        a_hi = _acct_payload("id-hi", "hi@example.com", w5h=0.89, weekly=0.89, gem_pct=89, now=now, w5h_in_s=10800)
        self._write_pool([a_low, a_hi], cursor_id="id-low")
        switcher.sync_cli_only(a_low, no_reload=True, sync_cursor_flag=False, force=True)

        res = engine.evaluate_pool_once(self._args(threshold=0.15, stair_thresholds="off"), {}, now=now, dry_run=False)
        self.assertEqual(res["decision"], "threshold_urgent")
        self.assertEqual(res["target_account"], "hi@example.com")

        # Snapshot must reflect the NEW active account (hi@example.com) and contain no email plaintext
        raw_snap = self.snap_path.read_text(encoding="utf-8")
        self.assertNotIn("@", raw_snap)
        self.assertEqual(stat.S_IMODE(self.snap_path.stat().st_mode), 0o600)
        snap = json.loads(raw_snap)
        self.assertEqual(snap["schema_version"], 1)
        self.assertEqual(snap["active_acct"], config.account_alias("hi@example.com"))
        self.assertAlmostEqual(snap["effective_frac"], 0.89, places=3)
        self.assertAlmostEqual(snap["gemini_5h_frac"], 0.89, places=3)
        self.assertEqual(snap["source"], "pool_eval")
        self.assertEqual(snap["switch_epoch"], float(now))
        self.assertIsNotNone(snap["switch_ts"])
        self.assertIsNotNone(snap["sampled_at"])

        # At 0.14 (just under 0.15), also switches proactively
        a_14 = _acct_payload("id-14", "fourteen@example.com", w5h=0.14, weekly=0.50, gem_pct=14, now=now, w5h_in_s=3600)
        self._write_pool([a_14, a_hi], cursor_id="id-14")
        switcher.sync_cli_only(a_14, no_reload=True, sync_cursor_flag=False, force=True)
        res14 = engine.evaluate_pool_once(self._args(threshold=0.15, stair_thresholds="off"), {}, now=now, dry_run=False)
        self.assertEqual(res14["decision"], "threshold_cli")
        self.assertEqual(res14["target_account"], "hi@example.com")

        # At 0.25 (above 0.15), stays put
        a_25 = _acct_payload("id-25", "twentyfive@example.com", w5h=0.25, weekly=0.50, gem_pct=25, now=now, w5h_in_s=3600)
        self._write_pool([a_25, a_hi], cursor_id="id-25")
        switcher.sync_cli_only(a_25, no_reload=True, sync_cursor_flag=False, force=True)
        res25 = engine.evaluate_pool_once(self._args(threshold=0.15, stair_thresholds="off"), {}, now=now, dry_run=False)
        self.assertEqual(res25["decision"], "pool_keep")

    def test_low_quota_refresh_writes_redacted_snapshot(self):
        now = int(time.time())
        a_20 = _acct_payload("id-20", "refresh20@example.com", w5h=0.20, weekly=0.60, gem_pct=20, now=now, w5h_in_s=3600)
        self._write_pool([a_20], cursor_id="id-20")
        switcher.sync_cli_only(a_20, no_reload=True, sync_cursor_flag=False, force=True)
        score = {"effective_frac": 0.20, "w5h_frac": 0.20, "known": True, "stale": False, "group_name": "Gemini"}

        def _fake_refresh(aid, api_base="", timeout_seconds=10.0):
            updated = _acct_payload("id-20", "refresh20@example.com", w5h=0.77, weekly=0.80, gem_pct=77, now=now, w5h_in_s=7200)
            (self.accounts_dir / f"{aid}.json").write_text(json.dumps(updated), encoding="utf-8")
            return True, "http_200"

        refresher = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "threshold": 0.30, "interval_seconds": 60},
            refresh_fn=_fake_refresh,
            state_path=str(self.state_dir / "refresh-state.json"),
            clock=lambda: float(now),
        )
        ok = refresher.maybe_trigger(a_20, score, 0.15, now=now, async_run=False, group="gemini")
        self.assertTrue(ok)
        raw = self.snap_path.read_text(encoding="utf-8")
        self.assertNotIn("@", raw)
        self.assertEqual(stat.S_IMODE(self.snap_path.stat().st_mode), 0o600)
        snap = json.loads(raw)
        self.assertEqual(snap["active_acct"], config.account_alias("refresh20@example.com"))
        self.assertAlmostEqual(snap["effective_frac"], 0.77, places=3)
        self.assertAlmostEqual(snap["gemini_5h_frac"], 0.77, places=3)
        self.assertEqual(snap["source"], "quota_refresh")

    def test_stale_low_quota_refresh_after_switch_dropped(self):
        now = int(time.time())
        a_old = _acct_payload("id-old", "old20@example.com", w5h=0.20, weekly=0.60, gem_pct=20, now=now, w5h_in_s=3600)
        a_new = _acct_payload("id-new", "new88@example.com", w5h=0.88, weekly=0.90, gem_pct=88, now=now, w5h_in_s=10800)
        self._write_pool([a_old, a_new], cursor_id="id-old")
        switcher.sync_cli_only(a_old, no_reload=True, sync_cursor_flag=False, force=True)
        config.save_state({
            "last_switch_ts": now - 60,
            "last_switch": {"from": "init@example.com", "to": "old20@example.com", "ts": now - 60, "cli_only": True},
        })
        score = {"effective_frac": 0.20, "w5h_frac": 0.20, "known": True, "stale": False, "group_name": "Gemini"}
        entered = threading.Event()
        release = threading.Event()

        def _blocking_refresh(aid, api_base="", timeout_seconds=10.0):
            entered.set()
            release.wait(timeout=5.0)
            updated = _acct_payload("id-old", "old20@example.com", w5h=0.77, weekly=0.80, gem_pct=77, now=now + 5, w5h_in_s=7200)
            (self.accounts_dir / f"{aid}.json").write_text(json.dumps(updated), encoding="utf-8")
            return True, "http_200"

        refresher = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "threshold": 0.30, "interval_seconds": 60},
            refresh_fn=_blocking_refresh,
            state_path=str(self.state_dir / "refresh-state.json"),
            clock=lambda: float(now + 5),
        )
        ok = refresher.maybe_trigger(a_old, score, 0.15, now=now, async_run=True, group="gemini")
        self.assertTrue(ok)
        self.assertTrue(entered.wait(timeout=2.0))

        # Switch A -> B while A's refresh is in flight
        self._write_pool([a_old, a_new], cursor_id="id-new")
        switcher.sync_cli_only(a_new, no_reload=True, sync_cursor_flag=False, force=True)
        new_state = {
            "last_switch_ts": now + 2,
            "last_switch": {"from": "old20@example.com", "to": "new88@example.com", "ts": now + 2, "cli_only": True},
        }
        config.save_state(new_state)
        config.write_active_quota_snapshot(
            "new88@example.com",
            {"effective_frac": 0.88, "w5h_frac": 0.88, "group_name": "Gemini"},
            work_state=new_state,
            now=now + 2,
            source="pool_eval",
        )

        # Let stale refresh for A finish
        release.set()
        refresher._last_thread.join(timeout=3.0)

        snap = json.loads(self.snap_path.read_text(encoding="utf-8"))
        self.assertEqual(snap["active_acct"], config.account_alias("new88@example.com"))
        self.assertAlmostEqual(snap["effective_frac"], 0.88, places=3)
        self.assertEqual(snap["switch_epoch"], float(now + 2))
        log_txt = self.log_path.read_text(encoding="utf-8")
        self.assertIn("SNAPSHOT_STALE_REFRESH_DROPPED", log_txt)
        self.assertNotIn("@", log_txt)

    def test_stale_low_quota_refresh_aba_generation_dropped(self):
        now = int(time.time())
        a_same = _acct_payload("id-same", "same20@example.com", w5h=0.20, weekly=0.60, gem_pct=20, now=now, w5h_in_s=3600)
        self._write_pool([a_same], cursor_id="id-same")
        switcher.sync_cli_only(a_same, no_reload=True, sync_cursor_flag=False, force=True)
        config.save_state({
            "last_switch_ts": now - 30,
            "last_switch": {"from": "x@example.com", "to": "same20@example.com", "ts": now - 30, "cli_only": True},
        })
        score = {"effective_frac": 0.20, "w5h_frac": 0.20, "known": True, "stale": False, "group_name": "Gemini"}
        entered = threading.Event()
        release = threading.Event()

        def _aba_refresh(aid, api_base="", timeout_seconds=10.0):
            entered.set()
            release.wait(timeout=5.0)
            updated = _acct_payload("id-same", "same20@example.com", w5h=0.45, weekly=0.60, gem_pct=45, now=now + 10, w5h_in_s=7200)
            (self.accounts_dir / f"{aid}.json").write_text(json.dumps(updated), encoding="utf-8")
            return True, "http_200"

        refresher = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "threshold": 0.30, "interval_seconds": 60},
            refresh_fn=_aba_refresh,
            state_path=str(self.state_dir / "refresh-state.json"),
            clock=lambda: float(now + 10),
        )
        self.assertTrue(refresher.maybe_trigger(a_same, score, 0.15, now=now, async_run=True, group="gemini"))
        self.assertTrue(entered.wait(timeout=2.0))

        # ABA: active account is still same20@example.com, but switch_epoch advanced
        aba_state = {
            "last_switch_ts": now + 5,
            "last_switch": {"from": "other@example.com", "to": "same20@example.com", "ts": now + 5, "cli_only": True},
        }
        config.save_state(aba_state)
        config.write_active_quota_snapshot(
            "same20@example.com",
            {"effective_frac": 0.91, "w5h_frac": 0.91, "group_name": "Gemini"},
            work_state=aba_state,
            now=now + 5,
            source="pool_eval",
        )
        release.set()
        refresher._last_thread.join(timeout=3.0)

        snap = json.loads(self.snap_path.read_text(encoding="utf-8"))
        self.assertAlmostEqual(snap["effective_frac"], 0.91, places=3)
        self.assertEqual(snap["switch_epoch"], float(now + 5))
        log_txt = self.log_path.read_text(encoding="utf-8")
        self.assertIn("SNAPSHOT_STALE_REFRESH_DROPPED", log_txt)
        self.assertIn("reason=switch_epoch_advanced", log_txt)

    def test_write_active_quota_snapshot_anti_rollback_and_concurrency(self):
        now = int(time.time())
        ws_new = {"last_switch_ts": now + 20, "last_switch": {"to": "newer@example.com", "ts": now + 20}}
        ws_old = {"last_switch_ts": now + 10, "last_switch": {"to": "older@example.com", "ts": now + 10}}

        res_new = config.write_active_quota_snapshot(
            "newer@example.com",
            {"effective_frac": 0.82, "w5h_frac": 0.82, "group_name": "Gemini"},
            work_state=ws_new,
            now=now + 20,
            source="pool_eval",
        )
        self.assertIsNotNone(res_new)
        # Unguarded write from older switch generation must be dropped
        res_old = config.write_active_quota_snapshot(
            "older@example.com",
            {"effective_frac": 0.12, "w5h_frac": 0.12, "group_name": "Gemini"},
            work_state=ws_old,
            now=now + 25,
            source="pool_eval",
        )
        self.assertIsNone(res_old)
        snap = json.loads(self.snap_path.read_text(encoding="utf-8"))
        self.assertEqual(snap["active_acct"], config.account_alias("newer@example.com"))
        self.assertEqual(snap["switch_epoch"], float(now + 20))

        # Concurrent writes from mixed generations preserve highest switch_epoch and valid 0600 JSON
        errors = []
        def _writer(i):
            try:
                ep = now + 20 + (i % 5)
                em = "gen%d@example.com" % (i % 5)
                config.write_active_quota_snapshot(
                    em,
                    {"effective_frac": 0.50, "w5h_frac": 0.50, "group_name": "Gemini"},
                    work_state={"last_switch_ts": ep, "last_switch": {"to": em, "ts": ep}},
                    now=ep,
                    source="pool_eval",
                )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_writer, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(errors, [])
        raw = self.snap_path.read_text(encoding="utf-8")
        self.assertNotIn("@", raw)
        self.assertEqual(stat.S_IMODE(self.snap_path.stat().st_mode), 0o600)
        snap_after = json.loads(raw)
        self.assertEqual(snap_after["switch_epoch"], float(now + 24))
        self.assertEqual(snap_after["active_acct"], config.account_alias("gen4@example.com"))

    def test_write_active_quota_snapshot_self_heals_future_epoch_poison(self):
        now = int(time.time())
        # Simulate a fake-clock smoke test that poisoned the real state path.
        self.snap_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "active_acct": "acct-deadbeef",
                    "effective_frac": 0.8,
                    "gemini_5h_frac": 0.8,
                    "sampled_at": "2027-01-15T08:01:35Z",
                    "sampled_epoch": 1800000095.0,
                    "switch_ts": "2027-01-15T08:01:35Z",
                    "switch_epoch": 1800000095.0,
                    "source": "pool_eval",
                }
            ),
            encoding="utf-8",
        )
        res = config.write_active_quota_snapshot(
            "real@example.com",
            {"effective_frac": 0.42, "w5h_frac": 0.42, "group_name": "Gemini"},
            work_state={"last_switch_ts": now - 30, "last_switch": {"to": "real@example.com", "ts": now - 30}},
            now=now,
            source="pool_eval",
        )
        self.assertIsNotNone(res)
        snap = json.loads(self.snap_path.read_text(encoding="utf-8"))
        self.assertEqual(snap["active_acct"], config.account_alias("real@example.com"))
        self.assertEqual(snap["switch_epoch"], float(now - 30))
        self.assertEqual(snap["sampled_epoch"], float(now))

        # A fake/future clock write must be rejected and must not touch the file.
        before = self.snap_path.read_text(encoding="utf-8")
        bad = config.write_active_quota_snapshot(
            "fake@example.com",
            {"effective_frac": 0.9, "w5h_frac": 0.9, "group_name": "Gemini"},
            work_state={"last_switch_ts": now + 99999, "last_switch": {"to": "fake@example.com", "ts": now + 99999}},
            now=now + 99999,
            source="pool_eval",
        )
        self.assertIsNone(bad)
        self.assertEqual(self.snap_path.read_text(encoding="utf-8"), before)

    def _write_fake_credentials(self, email, refresh="refresh-1", access="access-1", exp=111):
        def _jwt(em, expiry):
            hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode("ascii").rstrip("=")
            pay = base64.urlsafe_b64encode(
                json.dumps({"email": em, "exp": expiry}).encode("utf-8")
            ).decode("ascii").rstrip("=")
            return "%s.%s.sig" % (hdr, pay)

        token = {
            "token": {
                "access_token": access,
                "token_type": "Bearer",
                "refresh_token": refresh,
                "expiry": "2026-01-01T00:00:00Z",
                "expires_in": 3600,
            },
            "auth_method": "consumer",
            "id_token_email": email,
            "id_token": _jwt(email, exp),
        }
        (self.gemini / "oauth_creds.json").write_text(
            json.dumps(
                {
                    "access_token": access,
                    "refresh_token": refresh,
                    "token_type": "Bearer",
                    "expiry_date": exp,
                    "id_token": _jwt(email, exp),
                    "scope": "s",
                }
            ),
            encoding="utf-8",
        )
        (self.gemini / "google_accounts.json").write_text(
            json.dumps({"active": email, "old": []}), encoding="utf-8"
        )
        for rel in (
            "antigravity-cli/antigravity-oauth-token",
            "jetski-standalone-oauth-token",
            "antigravity/antigravity-oauth-token",
        ):
            (self.gemini / rel).write_text(json.dumps(token), encoding="utf-8")

    def test_credentials_digest_ignores_access_token_rotation(self):
        self._write_fake_credentials("stable@example.com", refresh="r-1", access="a-1", exp=111)
        d1 = work_lease.compute_cli_credentials_digest()
        self.assertIsNotNone(d1)
        # Normal hourly OAuth refresh: only volatile access tokens / expiry rotate.
        self._write_fake_credentials("stable@example.com", refresh="r-1", access="a-2", exp=999)
        self.assertEqual(work_lease.compute_cli_credentials_digest(), d1)
        # Identity change (refresh token rotation or account switch) must change the digest.
        self._write_fake_credentials("stable@example.com", refresh="r-2", access="a-3", exp=999)
        self.assertNotEqual(work_lease.compute_cli_credentials_digest(), d1)
        self._write_fake_credentials("other@example.com", refresh="r-2", access="a-3", exp=999)
        self.assertNotEqual(work_lease.compute_cli_credentials_digest(), d1)

    def test_cursor_rollback_guard_blocks_external_overwrite_and_audits(self):
        now = int(time.time())
        a_89 = _acct_payload("id-89", "healthy89@example.com", w5h=0.89, weekly=0.89, gem_pct=89, now=now, w5h_in_s=10800)
        a_21 = _acct_payload("id-21", "low21@example.com", w5h=0.21, weekly=0.50, gem_pct=21, now=now, w5h_in_s=10800)
        self._write_pool([a_89, a_21], cursor_id="id-89")
        # Simulate external process overwriting CLI credentials with the 21% account 34s after switching to 89%
        switcher.sync_cli_only(a_21, no_reload=True, sync_cursor_flag=False, force=True)
        state = {
            "last_switch_ts": now - 34,
            "last_switch": {
                "from": "old@example.com",
                "to": "healthy89@example.com",
                "trigger": "quota_error_429",
                "ts": now - 34,
                "cli_only": True,
            },
        }
        res = engine.evaluate_pool_once(self._args(threshold=0.15, stair_thresholds="off"), state, now=now, dry_run=False)
        self.assertEqual(res["decision"], "cursor_rollback_blocked")
        self.assertEqual(res["target_account"], "healthy89@example.com")
        idx = json.loads((self.tools / "accounts.json").read_text(encoding="utf-8"))
        self.assertEqual(idx["current_agy_account_id"], "id-89")
        cli_email, _ = switcher.cli_identity()
        self.assertEqual(cli_email.lower(), "healthy89@example.com")

        # Audit log must capture EXTERNAL_CRED_CHANGE in redacted structured JSON
        log_txt = self.log_path.read_text(encoding="utf-8")
        self.assertNotIn("@", log_txt)
        ext_lines = [ln for ln in log_txt.splitlines() if "EXTERNAL_CRED_CHANGE " in ln]
        self.assertEqual(len(ext_lines), 1)
        audit = json.loads(ext_lines[0].split("EXTERNAL_CRED_CHANGE ", 1)[1])
        self.assertEqual(audit["prev"], config.account_alias("healthy89@example.com"))
        self.assertEqual(audit["curr"], config.account_alias("low21@example.com"))
        self.assertTrue(audit["in_guard_window"])
        self.assertFalse(audit["manual_pin"])
        self.assertFalse(audit["explicit_intent"])
        self.assertTrue(audit["guard_blocked"])
        self.assertEqual(audit["rollback_action"], "cli_restored")

        # After the guard window expires, normal sync_cursor resumes
        switcher.sync_cli_only(a_21, no_reload=True, sync_cursor_flag=False, force=True)
        expired_state = {
            "last_switch_ts": now - (config.CURSOR_ROLLBACK_GUARD_SECONDS + 30),
            "last_switch": {
                "from": "old@example.com",
                "to": "healthy89@example.com",
                "trigger": "quota_error_429",
                "ts": now - (config.CURSOR_ROLLBACK_GUARD_SECONDS + 30),
                "cli_only": True,
            },
        }
        res_exp = engine.evaluate_pool_once(self._args(threshold=0.15, stair_thresholds="off"), expired_state, now=now, dry_run=False)
        self.assertEqual(res_exp["decision"], "pool_keep")
        idx2 = json.loads((self.tools / "accounts.json").read_text(encoding="utf-8"))
        self.assertEqual(idx2["current_agy_account_id"], "id-21")

    def test_cursor_rollback_restore_failure_logs_explicit_alert(self):
        now = int(time.time())
        a_89 = _acct_payload("id-89", "healthy89@example.com", w5h=0.89, weekly=0.89, gem_pct=89, now=now, w5h_in_s=10800)
        a_21 = _acct_payload("id-21", "low21@example.com", w5h=0.21, weekly=0.50, gem_pct=21, now=now, w5h_in_s=10800)
        self._write_pool([a_89, a_21], cursor_id="id-89")
        switcher.sync_cli_only(a_21, no_reload=True, sync_cursor_flag=False, force=True)
        state = {
            "last_switch_ts": now - 20,
            "last_observed_cli_email": "healthy89@example.com",
            "last_switch": {
                "from": "old@example.com",
                "to": "healthy89@example.com",
                "trigger": "quota_error_429",
                "ts": now - 20,
                "cli_only": True,
            },
        }
        with mock.patch("agy_follow_lib.switch_decision._safe_sync_cli_only", return_value=(False, {"error": "disk_ro"})):
            res = engine.evaluate_pool_once(self._args(threshold=0.15, stair_thresholds="off"), state, now=now, dry_run=False)
        self.assertEqual(res["decision"], "cursor_rollback_blocked")
        self.assertEqual(res["action"], "error")
        self.assertIn("disk_ro", res["note"])
        # Expected account must remain healthy89 so next cycle retries rollback
        self.assertEqual(state["last_observed_cli_email"], "healthy89@example.com")
        log_txt = self.log_path.read_text(encoding="utf-8")
        self.assertIn("CURSOR_ROLLBACK_RESTORE_FAILED", log_txt)
        self.assertIn("disk_ro", log_txt)
        self.assertNotIn("@", log_txt)

    def test_explicit_manual_switch_intent_skips_rollback(self):
        now = int(time.time())
        a_89 = _acct_payload("id-89", "healthy89@example.com", w5h=0.89, weekly=0.89, gem_pct=89, now=now, w5h_in_s=10800)
        a_21 = _acct_payload("id-21", "low21@example.com", w5h=0.21, weekly=0.50, gem_pct=21, now=now, w5h_in_s=10800)
        self._write_pool([a_89, a_21], cursor_id="id-89")
        switcher.sync_cli_only(a_21, no_reload=True, sync_cursor_flag=False, force=True)
        state = {
            "last_switch_ts": now - 20,
            "last_observed_cli_email": "healthy89@example.com",
            "last_switch": {
                "from": "old@example.com",
                "to": "healthy89@example.com",
                "trigger": "quota_error_429",
                "ts": now - 20,
                "cli_only": True,
            },
            "manual_switch_intent": {
                "email": "low21@example.com",
                "ts": now - 5,
                "expires_at": now + 120,
            },
        }
        res = engine.evaluate_pool_once(self._args(threshold=0.15, stair_thresholds="off"), state, now=now, dry_run=False)
        self.assertEqual(res["decision"], "pool_keep")
        log_txt = self.log_path.read_text(encoding="utf-8")
        ext_lines = [ln for ln in log_txt.splitlines() if "EXTERNAL_CRED_CHANGE " in ln]
        self.assertEqual(len(ext_lines), 1)
        audit = json.loads(ext_lines[0].split("EXTERNAL_CRED_CHANGE ", 1)[1])
        self.assertTrue(audit["explicit_intent"])
        self.assertFalse(audit["guard_blocked"])


class TestAcpReloadStale429(unittest.TestCase):
    def setUp(self):
        self.mod = _load_acp_reload()
        self.tmp = Path(tempfile.mkdtemp(prefix="acp-reload-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fmt_ts(self, epoch):
        return datetime.fromtimestamp(epoch).strftime("%Y-%m-%dT%H:%M:%S+0800")

    def test_active_acct_prefers_fresh_snapshot_then_falls_back(self):
        now = time.time()
        snap_path = self.tmp / "active-quota-snapshot.json"
        follow_state = self.tmp / "agy-follow-state.json"
        snap_alias = self.mod.account_alias("snap@example.com")
        state_alias = self.mod.account_alias("state@example.com")

        follow_state.write_text(
            json.dumps({"last_switch_ts": now - 100, "last_switch": {"to": "state@example.com", "ts": now - 100}}),
            encoding="utf-8",
        )
        snap_path.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": snap_alias,
                "effective_frac": 0.72,
                "sampled_epoch": now - 15,
                "switch_epoch": now - 40,
            }),
            encoding="utf-8",
        )
        acct, sw, src = self.mod._read_active_acct_context(snap_path, follow_state, now=now)
        self.assertEqual(acct, snap_alias)
        self.assertEqual(src, "active_quota_snapshot")
        self.assertAlmostEqual(sw, now - 40, places=2)

        # Stale snapshot falls back to follow_state
        snap_path.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": snap_alias,
                "effective_frac": 0.72,
                "sampled_epoch": now - 900,
                "switch_epoch": now - 900,
            }),
            encoding="utf-8",
        )
        acct2, sw2, src2 = self.mod._read_active_acct_context(snap_path, follow_state, now=now)
        self.assertEqual(acct2, state_alias)
        self.assertEqual(src2, "follow_state")
        self.assertAlmostEqual(sw2, now - 100, places=2)

    def test_parse_stale_acp_429_binds_pid_start_old_acct_and_generation(self):
        now = time.time()
        old_alias = self.mod.account_alias("old@example.com")
        other_old = self.mod.account_alias("other@example.com")
        prev_act = self.mod.account_alias("prev_active@example.com")
        act_alias = self.mod.account_alias("new@example.com")
        txt = "\n".join(
            [
                # PID 111: valid 2 tight hits after start and switch_epoch
                f"{self._fmt_ts(now - 30)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=111 group=gemini q=5000s",
                f"{self._fmt_ts(now - 10)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=111 group=gemini q=4980s",
                # PID 222: only 1 hit
                f"{self._fmt_ts(now - 20)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=222 group=gemini q=4990s",
                # PID 333: matches active account
                f"{self._fmt_ts(now - 15)} STALE_ACP_429_ISOLATED old={act_alias} active={act_alias} source=acp pid=333 group=gemini q=4985s",
                f"{self._fmt_ts(now - 10)} STALE_ACP_429_ISOLATED old={act_alias} active={act_alias} source=acp pid=333 group=gemini q=4980s",
                # PID 444: 1 hit before restart, 1 hit after restart (PID reuse!)
                f"{self._fmt_ts(now - 50)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=444 group=gemini q=4970s",
                f"{self._fmt_ts(now - 10)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=444 group=gemini q=4930s",
                # PID 555: mixed old accounts (1 each)
                f"{self._fmt_ts(now - 25)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=555 group=gemini q=4990s",
                f"{self._fmt_ts(now - 10)} STALE_ACP_429_ISOLATED old={other_old} active={act_alias} source=acp pid=555 group=gemini q=4975s",
                # PID 666: previous switch generation active account
                f"{self._fmt_ts(now - 25)} STALE_ACP_429_ISOLATED old={old_alias} active={prev_act} source=acp pid=666 group=gemini q=4990s",
                f"{self._fmt_ts(now - 10)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=666 group=gemini q=4975s",
                # PID 777: gap > 180s (non-consecutive)
                f"{self._fmt_ts(now - 250)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=777 group=gemini q=4990s",
                f"{self._fmt_ts(now - 10)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=777 group=gemini q=4750s",
            ]
        )
        proc_starts = {
            111: now - 300,
            222: now - 300,
            333: now - 300,
            444: now - 25,  # restarted after first hit
            555: now - 300,
            666: now - 300,
            777: now - 300,
        }
        res = self.mod.parse_stale_acp_429_hits(
            txt,
            act_alias,
            now,
            proc_starts=proc_starts,
            switch_epoch=now - 280,
        )
        self.assertEqual(list(res.keys()), [111])
        self.assertEqual(res[111]["hits"], 2)
        self.assertEqual(res[111]["old_acct"], old_alias)
        self.assertEqual(res[111]["active_acct"], act_alias)

    def test_reverify_and_exit_confirmation(self):
        now = time.time()
        snap_path = self.tmp / "active-quota-snapshot.json"
        follow_state = self.tmp / "agy-follow-state.json"
        old_alias = self.mod.account_alias("old@example.com")
        act_alias = self.mod.account_alias("new@example.com")
        snap_path.write_text(
            json.dumps({"schema_version": 1, "active_acct": act_alias, "effective_frac": 0.8, "sampled_epoch": now - 5, "switch_epoch": now - 30}),
            encoding="utf-8",
        )

        # PID start changed -> reject
        ok1, _, r1 = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias, snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: (now - 10, 1, 1),
        )
        self.assertFalse(ok1)
        self.assertEqual(r1, "proc_start_changed")

        # PID gone -> reject
        ok2, _, r2 = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias, snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: None,
        )
        self.assertFalse(ok2)
        self.assertEqual(r2, "pid_gone")

        # Active flipped back to old_acct -> reject
        snap_path.write_text(
            json.dumps({"schema_version": 1, "active_acct": old_alias, "effective_frac": 0.8, "sampled_epoch": now - 2, "switch_epoch": now - 30}),
            encoding="utf-8",
        )
        ok3, _, r3 = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias, snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: (now - 300, 1, 1),
        )
        self.assertFalse(ok3)
        self.assertEqual(r3, "old_acct_matches_active")

        # Exit confirmation returns True when gone, False when still alive
        exit_true = self.mod._wait_for_pids_exit(
            {9001: now - 300}, timeout_seconds=0.05, poll_seconds=0.01,
            proc_meta_fn=lambda _p: None, proc_stat_fn=lambda _p: None,
        )
        self.assertEqual(exit_true, {9001: True})
        exit_false = self.mod._wait_for_pids_exit(
            {9001: now - 300}, timeout_seconds=0.05, poll_seconds=0.01,
            proc_meta_fn=lambda _p: (now - 300, 1, 1), proc_stat_fn=lambda _p: ("S", 10),
        )
        self.assertEqual(exit_false, {9001: False})

    def test_main_breaks_only_confirmed_stale_429_pid_and_preserves_orca_turn_open(self):
        now = time.time()
        old_alias = self.mod.account_alias("old@example.com")
        act_alias = self.mod.account_alias("new@example.com")
        log_file = self.tmp / "agy-account-follow.log"
        state_file = self.tmp / "acp-reload.state"
        follow_state = self.tmp / "agy-follow-state.json"
        snap_file = self.tmp / "active-quota-snapshot.json"
        out_log = self.tmp / "agy-acp-reload.log"

        log_file.write_text(
            "\n".join(
                [
                    f"{self._fmt_ts(now - 60)} CLI_SYNC {old_alias} -> {act_alias} (trigger=quota_error_429, cli_only=True)",
                    f"{self._fmt_ts(now - 30)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=9001 group=gemini q=4000s",
                    f"{self._fmt_ts(now - 15)} STALE_ACP_429_ISOLATED old={old_alias} active={act_alias} source=acp pid=9001 group=gemini q=3985s",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        follow_state.write_text(
            json.dumps({"last_switch": {"from": "old@example.com", "to": "new@example.com", "ts": now - 60}}),
            encoding="utf-8",
        )
        snap_file.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": act_alias,
                "effective_frac": 0.85,
                "sampled_epoch": now - 10,
                "switch_epoch": now - 60,
            }),
            encoding="utf-8",
        )
        state_file.write_text(json.dumps({"last_switch_epoch": now - 120, "pending_pids": []}), encoding="utf-8")

        fake_procs = [
            {"pid": 9001, "ppid": 1, "pgid": 9001, "proxy_pid": None, "start": now - 300, "session_dir": self.tmp / "s1"},
            {"pid": 9002, "ppid": 1, "pgid": 9002, "proxy_pid": None, "start": now - 300, "session_dir": self.tmp / "s2"},
        ]

        # Dry-run JSON mode must not kill or write logs
        buf = io.StringIO()
        with (
            mock.patch.object(self.mod, "LOG", log_file),
            mock.patch.object(self.mod, "STATE", state_file),
            mock.patch.object(self.mod, "FOLLOW_STATE", follow_state),
            mock.patch.object(self.mod, "ACTIVE_QUOTA_SNAPSHOT", snap_file),
            mock.patch.object(self.mod, "OUT", out_log),
            mock.patch.object(self.mod, "discover_orca_acp_procs", return_value=fake_procs),
            mock.patch.object(self.mod, "classify_active_pids", return_value={9002: "orca_turn_open"}),
            mock.patch.object(self.mod, "_proc_meta", return_value=(now - 300, 1, 9001)),
            mock.patch.object(self.mod.os, "kill") as m_kill,
            redirect_stdout(buf),
        ):
            rc = self.mod.main(["--dry-run", "--json"])
        self.assertEqual(rc, 0)
        m_kill.assert_not_called()
        self.assertFalse(out_log.exists())
        data = json.loads(buf.getvalue())
        self.assertTrue(data["ok"])
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["mode"], "gentle_idle")
        self.assertEqual(data["active_acct"], act_alias)
        self.assertEqual(data["active_acct_source"], "active_quota_snapshot")
        self.assertEqual(data["immediate_killed"], [9001])
        self.assertEqual(len(data["broken_stale_429"]), 1)
        self.assertEqual(data["broken_stale_429"][0]["pid"], 9001)
        self.assertEqual(data["broken_stale_429"][0]["old_acct"], old_alias)
        self.assertEqual(data["broken_stale_429"][0]["active_acct"], act_alias)
        self.assertIsNone(data["broken_stale_429"][0]["exited_after_signal"])
        self.assertEqual(data["deferred_busy"], ["9002(orca_turn_open)"])

        # Live run kills ONLY 9001, protects 9002, confirms exit, and writes broken_stale_429 to OUT log
        buf2 = io.StringIO()
        with (
            mock.patch.object(self.mod, "LOG", log_file),
            mock.patch.object(self.mod, "STATE", state_file),
            mock.patch.object(self.mod, "FOLLOW_STATE", follow_state),
            mock.patch.object(self.mod, "ACTIVE_QUOTA_SNAPSHOT", snap_file),
            mock.patch.object(self.mod, "OUT", out_log),
            mock.patch.object(self.mod, "discover_orca_acp_procs", return_value=fake_procs),
            mock.patch.object(self.mod, "classify_active_pids", return_value={9002: "orca_turn_open"}),
            mock.patch.object(self.mod, "_proc_meta", return_value=(now - 300, 1, 9001)),
            mock.patch.object(self.mod, "_wait_for_pids_exit", return_value={9001: True}),
            mock.patch.object(self.mod.os, "kill") as m_kill,
            redirect_stdout(buf2),
        ):
            rc2 = self.mod.main(["--json"])
        self.assertEqual(rc2, 0)
        m_kill.assert_called_once_with(9001, self.mod.signal.SIGTERM)
        data2 = json.loads(buf2.getvalue())
        self.assertTrue(data2["exited_after_signal"])
        self.assertTrue(data2["broken_stale_429"][0]["exited_after_signal"])
        out_txt = out_log.read_text(encoding="utf-8")
        self.assertIn("broken_stale_429=[9001(", out_txt)
        self.assertIn("exited=True", out_txt)
        self.assertIn("exited_after_signal=True", out_txt)
        self.assertIn(old_alias, out_txt)
        self.assertIn(act_alias, out_txt)
        self.assertIn("9002(orca_turn_open)", out_txt)


    def test_reverify_checks_expected_active_acct_and_generation(self):
        now = time.time()
        snap_path = self.tmp / "active-quota-snapshot.json"
        follow_state = self.tmp / "agy-follow-state.json"
        old_alias = self.mod.account_alias("old@example.com")
        act_b = self.mod.account_alias("acctb@example.com")
        act_c = self.mod.account_alias("acctc@example.com")
        sw_expected = round(now - 60, 3)

        snap_path.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": act_b,
                "effective_frac": 0.8,
                "sampled_epoch": now - 5,
                "switch_epoch": sw_expected,
            }),
            encoding="utf-8",
        )
        follow_state.write_text(
            json.dumps({"last_switch_ts": sw_expected, "last_switch": {"to": "acctb@example.com", "ts": sw_expected}}),
            encoding="utf-8",
        )

        # Exact match passes
        ok_ok, cur_ok, r_ok = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias,
            expected_active_acct=act_b, expected_switch_epoch=sw_expected,
            snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: (now - 300, 1, 1),
        )
        self.assertTrue(ok_ok)
        self.assertEqual(cur_ok, act_b)
        self.assertEqual(r_ok, "ok")

        # Active switched B -> C (still != old_alias) -> rejected as active_acct_changed
        snap_path.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": act_c,
                "effective_frac": 0.9,
                "sampled_epoch": now - 2,
                "switch_epoch": sw_expected,
            }),
            encoding="utf-8",
        )
        ok_ac, _, r_ac = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias,
            expected_active_acct=act_b, expected_switch_epoch=sw_expected,
            snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: (now - 300, 1, 1),
        )
        self.assertFalse(ok_ac)
        self.assertEqual(r_ac, "active_acct_changed")

        # Same active B, snapshot switch_epoch advanced -> rejected as generation_changed
        snap_path.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": act_b,
                "effective_frac": 0.8,
                "sampled_epoch": now - 2,
                "switch_epoch": round(sw_expected + 20, 3),
            }),
            encoding="utf-8",
        )
        ok_gen, _, r_gen = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias,
            expected_active_acct=act_b, expected_switch_epoch=sw_expected,
            snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: (now - 300, 1, 1),
        )
        self.assertFalse(ok_gen)
        self.assertEqual(r_gen, "generation_changed")

        # Snapshot switch_epoch regressed -> rejected as generation_changed
        snap_path.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": act_b,
                "effective_frac": 0.8,
                "sampled_epoch": now - 2,
                "switch_epoch": round(sw_expected - 20, 3),
            }),
            encoding="utf-8",
        )
        ok_reg, _, r_reg = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias,
            expected_active_acct=act_b, expected_switch_epoch=sw_expected,
            snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: (now - 300, 1, 1),
        )
        self.assertFalse(ok_reg)
        self.assertEqual(r_reg, "generation_changed")

        # Snapshot still at sw_expected, but follow_state already moved ahead -> rejected as generation_changed
        snap_path.write_text(
            json.dumps({
                "schema_version": 1,
                "active_acct": act_b,
                "effective_frac": 0.8,
                "sampled_epoch": now - 2,
                "switch_epoch": sw_expected,
            }),
            encoding="utf-8",
        )
        follow_state.write_text(
            json.dumps({"last_switch_ts": sw_expected + 15, "last_switch": {"to": "acctc@example.com", "ts": sw_expected + 15}}),
            encoding="utf-8",
        )
        ok_fs, _, r_fs = self.mod._reverify_broken_stale_429_target(
            9001, now - 300, old_alias,
            expected_active_acct=act_b, expected_switch_epoch=sw_expected,
            snapshot_path=snap_path, follow_state_path=follow_state, now=now,
            proc_meta_fn=lambda _p: (now - 300, 1, 1),
        )
        self.assertFalse(ok_fs)
        self.assertEqual(r_fs, "generation_changed")

    def test_main_skips_sigterm_when_generation_or_active_changes_before_signal(self):
        now = time.time()
        old_alias = self.mod.account_alias("old@example.com")
        act_b = self.mod.account_alias("acctb@example.com")
        act_c = self.mod.account_alias("acctc@example.com")
        sw_initial = round(now - 60, 3)

        log_file = self.tmp / "agy-account-follow.log"
        state_file = self.tmp / "acp-reload.state"
        follow_state = self.tmp / "agy-follow-state.json"
        snap_file = self.tmp / "active-quota-snapshot.json"
        out_log = self.tmp / "agy-acp-reload.log"

        log_file.write_text(
            "\n".join(
                [
                    f"{self._fmt_ts(now - 60)} CLI_SYNC {old_alias} -> {act_b} (trigger=quota_error_429, cli_only=True)",
                    f"{self._fmt_ts(now - 30)} STALE_ACP_429_ISOLATED old={old_alias} active={act_b} source=acp pid=9001 group=gemini q=4000s",
                    f"{self._fmt_ts(now - 15)} STALE_ACP_429_ISOLATED old={old_alias} active={act_b} source=acp pid=9001 group=gemini q=3985s",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        follow_state.write_text(
            json.dumps({"last_switch_ts": sw_initial, "last_switch": {"from": "old@example.com", "to": "acctb@example.com", "ts": sw_initial}}),
            encoding="utf-8",
        )
        snap_file.write_text(
            json.dumps({"schema_version": 1, "active_acct": act_b, "effective_frac": 0.85, "sampled_epoch": now - 10, "switch_epoch": sw_initial}),
            encoding="utf-8",
        )
        state_file.write_text(json.dumps({"last_switch_epoch": now - 120, "pending_pids": []}), encoding="utf-8")
        fake_procs = [{"pid": 9001, "ppid": 1, "pgid": 9001, "proxy_pid": None, "start": now - 300, "session_dir": self.tmp / "s1"}]

        for second_ctx, expected_reason in (
            ((act_b, round(sw_initial + 25, 3), "active_quota_snapshot"), "generation_changed"),
            ((act_c, sw_initial, "active_quota_snapshot"), "active_acct_changed"),
        ):
            buf = io.StringIO()
            if out_log.exists():
                out_log.unlink()
            ctx_seq = [(act_b, sw_initial, "active_quota_snapshot"), second_ctx]
            with (
                mock.patch.object(self.mod, "LOG", log_file),
                mock.patch.object(self.mod, "STATE", state_file),
                mock.patch.object(self.mod, "FOLLOW_STATE", follow_state),
                mock.patch.object(self.mod, "ACTIVE_QUOTA_SNAPSHOT", snap_file),
                mock.patch.object(self.mod, "OUT", out_log),
                mock.patch.object(self.mod, "discover_orca_acp_procs", return_value=fake_procs),
                mock.patch.object(self.mod, "classify_active_pids", return_value={}),
                mock.patch.object(self.mod, "_proc_meta", return_value=(now - 300, 1, 9001)),
                mock.patch.object(self.mod, "_read_active_acct_context", side_effect=ctx_seq),
                mock.patch.object(self.mod.os, "kill") as m_kill,
                redirect_stdout(buf),
            ):
                rc = self.mod.main(["--json"])
            self.assertEqual(rc, 0)
            m_kill.assert_not_called()
            data = json.loads(buf.getvalue())
            self.assertEqual(data["immediate_killed"], [])
            self.assertEqual(data["broken_stale_429"], [])
            self.assertEqual(len(data["stale_429_skipped"]), 1)
            self.assertEqual(data["stale_429_skipped"][0]["pid"], 9001)
            self.assertEqual(data["stale_429_skipped"][0]["reason"], expected_reason)
            self.assertIn(f"stale_429_skipped=['9001({expected_reason})']", out_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
