#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Astra Q6 regression suite (T1-T8) for post-5h-reset refresh, weekly_reset_upgrade guardrails, and false-429 heal."""

import base64
import datetime as _dt
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agy_follow_lib import (  # noqa: E402
    config,
    cooldown_policy,
    engine,
    low_quota_refresh,
    model_entitlement,
    quota,
    switch_decision,
    switcher,
    work_lease,
)


def _iso(ts):
    return _dt.datetime.fromtimestamp(int(ts), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}.sig"


def _mk_acct(
    aid,
    email,
    *,
    w5h=0.80,
    weekly=0.80,
    h5_reset_ts=None,
    wk_reset_ts=None,
    h5_obs_ts=None,
    wk_obs_ts=None,
    mod_pct=None,
    has_weekly=True,
    has_5h=True,
    include_models=True,
    extra_h5_buckets=None,
    now=None,
    disabled=False,
):
    now_ts = int(now if now is not None else time.time())
    r5h = int(h5_reset_ts if h5_reset_ts is not None else now_ts + 7200)
    rwk = int(wk_reset_ts if wk_reset_ts is not None else now_ts + 4 * 86400)
    obs5 = int(h5_obs_ts if h5_obs_ts is not None else now_ts)
    obsw = int(wk_obs_ts if wk_obs_ts is not None else now_ts)
    pct = int(round(min(w5h, weekly) * 100)) if mod_pct is None else int(mod_pct)

    buckets = []
    if has_weekly:
        buckets.append(
            {
                "window": "weekly",
                "remaining_fraction": float(weekly),
                "reset_time": _iso(rwk),
                "observed_at": obsw * 1000,
            }
        )
    if has_5h:
        buckets.append(
            {
                "window": "5h",
                "remaining_fraction": float(w5h),
                "reset_time": _iso(r5h),
                "observed_at": obs5 * 1000,
            }
        )
    if extra_h5_buckets:
        buckets.extend(extra_h5_buckets)

    models = []
    if include_models:
        models = [
            {"name": "gemini-4-hydrogen", "percentage": pct, "reset_time": _iso(r5h)},
            {"name": "gemini-4-neon", "percentage": pct, "reset_time": _iso(r5h)},
        ]

    return {
        "id": aid,
        "email": email,
        "disabled": disabled,
        "proxy_disabled": True,
        "token": {
            "access_token": "ya29.tok_" + aid,
            "refresh_token": "1//ref_" + aid,
            "id_token": _make_jwt(email),
            "expiry_timestamp": now_ts + 7200,
        },
        "quota": {
            "last_updated": max(obs5, obsw),
            "models": models,
            "quota_groups": [
                {
                    "display_name": "Gemini",
                    "remaining_fraction": float(min(w5h, weekly)),
                    "buckets": buckets,
                },
                {
                    "display_name": "Claude",
                    "remaining_fraction": 1.0,
                    "buckets": [
                        {"window": "weekly", "remaining_fraction": 1.0, "reset_time": _iso(rwk), "observed_at": obsw * 1000},
                        {"window": "5h", "remaining_fraction": 1.0, "reset_time": _iso(r5h), "observed_at": obs5 * 1000},
                    ],
                },
            ],
        },
    }


class TestWeeklyResetGuardrailsT1ToT8(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="agy-wrg-test-")
        self.tools = os.path.join(self.root, "tools")
        self.gemini = os.path.join(self.root, "gemini")
        self.cli_logs = os.path.join(self.root, "cli_logs")
        os.makedirs(os.path.join(self.tools, "accounts"), exist_ok=True)
        os.makedirs(os.path.join(self.gemini, "antigravity-cli", "cache"), exist_ok=True)
        os.makedirs(self.cli_logs, exist_ok=True)
        self.old_env = dict(os.environ)
        os.environ.update(
            {
                "AGY_FOLLOW_TOOLS_DIR": self.tools,
                "AGY_FOLLOW_GEMINI_DIR": self.gemini,
                "AGY_CLI_LOG_DIR": self.cli_logs,
                "AGY_FOLLOW_CONFIG": os.path.join(self.root, "config.json"),
                "AGY_FOLLOW_LOG_PATH": os.path.join(self.root, "follow.log"),
                "AGY_STATE_PATH": os.path.join(self.root, "state.json"),
                "AGY_ACTIVE_QUOTA_SNAPSHOT_PATH": os.path.join(self.root, "active-quota-snapshot.json"),
                "AGY_REFRESH_STATE_PATH": os.path.join(self.root, "refresh-state.json"),
                "AGY_LOCK_PATH": os.path.join(self.root, "follow.lock"),
                "AGY_WORK_LEASE_PATH": os.path.join(self.root, "work_lease.json"),
                "AGY_FOLLOW_QUIET": "1",
                "AGY_NO_NOTIFY": "1",
                "AGY_NO_RELOAD_SIGNAL": "1",
                "AGY_NO_ACP_RELOAD": "1",
                "AGY_DUAL_MODEL_GATE": "0",
                "AGY_WORK_LEASE_ENABLED": "0",
            }
        )

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        shutil.rmtree(self.root, ignore_errors=True)

    def _seed(self, accounts, active_email=None):
        idx = {
            "current_account_id": accounts[0]["id"],
            "current_agy_account_id": accounts[0]["id"],
            "accounts": [],
        }
        by_em = {}
        for a in accounts:
            self._write_acct(a)
            idx["accounts"].append({"id": a["id"], "email": a["email"]})
            by_em[a["email"]] = a
        with open(os.path.join(self.tools, "accounts.json"), "w", encoding="utf-8") as fh:
            json.dump(idx, fh)
        if active_email:
            switcher.sync_cli_only(by_em[active_email], no_reload=True, sync_cursor_flag=False, force=True)

    def _write_acct(self, a):
        with open(os.path.join(self.tools, "accounts", f"{a['id']}.json"), "w", encoding="utf-8") as fh:
            json.dump(a, fh)

    def _write_cli_log(self, name, mtime):
        p = os.path.join(self.cli_logs, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("cli log line\n")
        os.utime(p, (float(mtime), float(mtime)))
        return p

    def _args(self, **kw):
        base = dict(
            mode="pool",
            source=None,
            group="gemini",
            threshold=0.0,
            urgent_threshold=0.0,
            stair_thresholds="off",
            weekly_reset_upgrade=True,
            burn_through_seconds=7200,
            idle_seconds=60.0,
            idle_max_wait=300.0,
            sync_cursor=True,
            no_reload=True,
            no_notify=True,
            cli_only=True,
            extra_log=[],
            force=False,
            pin_ttl=7200,
            expected_current="",
            rotate_reason="manual",
            quarantine_seconds=None,
            respect_busy=False,
            force_desktop=False,
            json=True,
        )
        base.update(kw)
        return engine.argparse.Namespace(**base)

    def _read_log(self):
        lp = os.environ["AGY_FOLLOW_LOG_PATH"]
        if not os.path.exists(lp):
            return ""
        with open(lp, "r", encoding="utf-8") as fh:
            return fh.read()

    # T1: Weekly reset advantage boundary (21599s vs 21600s), untrusted active, target <=5%
    def test_t1_weekly_reset_upgrade_boundaries(self):
        now = 1_800_000_000
        a_act = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.80, wk_reset_ts=now + 40000, now=now)
        sc_act = quota.quota_score(a_act, now=now, group="gemini", threshold=0.0)

        # 21599s advantage -> reject
        c_21599 = _mk_acct("id-b", "b@example.com", w5h=0.80, weekly=0.80, wk_reset_ts=now + 40000 - 21599, now=now)
        ok, reason = switch_decision.evaluate_weekly_reset_upgrade(sc_act, quota.quota_score(c_21599, now=now, group="gemini", threshold=0.0))
        self.assertFalse(ok)
        self.assertEqual(reason, "insufficient_weekly_advantage")

        # 21600s advantage -> allow
        c_21600 = _mk_acct("id-c", "c@example.com", w5h=0.80, weekly=0.80, wk_reset_ts=now + 40000 - 21600, now=now)
        ok, reason = switch_decision.evaluate_weekly_reset_upgrade(sc_act, quota.quota_score(c_21600, now=now, group="gemini", threshold=0.0))
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

        sc_good_cand = quota.quota_score(c_21600, now=now, group="gemini", threshold=0.0)

        # Active missing weekly bucket -> reject (R4 fix)
        a_nowk = _mk_acct("id-nw", "nw@example.com", has_weekly=False, now=now)
        self.assertFalse(switch_decision.evaluate_weekly_reset_upgrade(quota.quota_score(a_nowk, now=now, group="gemini", threshold=0.0), sc_good_cand)[0])

        # Active expired weekly -> reject
        a_exp = _mk_acct("id-ex", "ex@example.com", wk_reset_ts=now - 60, now=now)
        self.assertFalse(switch_decision.evaluate_weekly_reset_upgrade(quota.quota_score(a_exp, now=now, group="gemini", threshold=0.0), sc_good_cand)[0])

        # Active stale -> reject
        a_stale = _mk_acct("id-st", "st@example.com", wk_reset_ts=now + 40000, h5_obs_ts=now - 13 * 3600, wk_obs_ts=now - 13 * 3600, now=now)
        self.assertFalse(switch_decision.evaluate_weekly_reset_upgrade(quota.quota_score(a_stale, now=now, group="gemini", threshold=0.0), sc_good_cand)[0])

        # Active projected_reset -> reject
        a_proj = _mk_acct("id-pr", "pr@example.com", w5h=0.0, weekly=0.80, h5_reset_ts=now - 300, wk_reset_ts=now + 40000, h5_obs_ts=now - 600, wk_obs_ts=now - 600, now=now)
        sc_proj = quota.quota_score(a_proj, now=now, group="gemini", threshold=0.0)
        self.assertTrue(sc_proj["projected_reset"])
        self.assertFalse(switch_decision.evaluate_weekly_reset_upgrade(sc_proj, sc_good_cand)[0])

        # Candidate eff == 0.05 (not > 0.05) -> reject
        c_low = _mk_acct("id-lo", "lo@example.com", w5h=0.05, weekly=0.50, wk_reset_ts=now + 40000 - 25000, mod_pct=5, now=now)
        ok, reason = switch_decision.evaluate_weekly_reset_upgrade(sc_act, quota.quota_score(c_low, now=now, group="gemini", threshold=0.0))
        self.assertFalse(ok)
        self.assertEqual(reason, "cand_below_safe_floor")

    # T2: Two accounts both near weekly reset (grace 45m, garmeryolanda 47m) -> refresh only, no preempt
    def test_t2_dual_imminent_weekly_no_preempt_stair_on_and_off(self):
        now = 1_800_000_000
        # grace active (wk left 45m = 2700s), garmeryolanda recovered (wk left 47m = 2820s)
        grace = _mk_acct("id-grace", "grace@example.com", w5h=0.60, weekly=0.49, wk_reset_ts=now + 2700, now=now)
        garmer = _mk_acct("id-garmer", "garmer@example.com", w5h=0.90, weekly=0.56, wk_reset_ts=now + 2820, now=now)
        self._seed([grace, garmer], active_email="grace@example.com")

        for stairs in ("off", "0.20,0.10,0.05,0.00"):
            with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
                res = engine.evaluate_pool_once(
                    self._args(stair_thresholds=stairs, weekly_reset_upgrade=True, burn_through_seconds=7200),
                    {},
                    now=now,
                    dry_run=False,
                )
            self.assertEqual(res["decision"], "pool_keep", f"stairs={stairs}")
            self.assertEqual(switcher.cli_identity()[0], "grace@example.com")

        # Even if a candidate had a much earlier weekly reset, independent imminent burn protection
        # holds active when 0 < active_wk_left <= burn_through_seconds with stairs="off"
        ok, reason = switch_decision.evaluate_weekly_reset_upgrade(
            quota.quota_score(grace, now=now, group="gemini", threshold=0.0),
            quota.quota_score(_mk_acct("id-x", "x@example.com", wk_reset_ts=now + 300, now=now), now=now, group="gemini", threshold=0.0),
            min_advantage_s=0,
            burn_through_seconds=7200,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "active_weekly_imminent_burn")

        # Meanwhile garmer (5h depleted, weekly healthy, wk left < 4h) IS eligible for post-5h refresh after reset+90s
        garmer_dep = _mk_acct(
            "id-garmer",
            "garmer@example.com",
            w5h=0.0,
            weekly=0.56,
            h5_reset_ts=now - 100,
            wk_reset_ts=now + 2820,
            h5_obs_ts=now - 600,
            wk_obs_ts=now - 600,
            mod_pct=0,
            now=now,
        )
        elig, reason, _info = low_quota_refresh.evaluate_post_5h_reset_candidate(
            garmer_dep,
            quota.quota_score(grace, now=now, group="gemini", threshold=0.0),
            now,
            active_email="grace@example.com",
        )
        self.assertTrue(elig, reason)

    # T3: Session protection, real WorkLeaseManager integration & CLI busy guard
    def test_t3_protections_breakers_busy_and_cli_guard(self):
        now = 1_800_000_000
        a_act = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.80, wk_reset_ts=now + 5 * 86400, now=now)
        a_cand = _mk_acct("id-b", "b@example.com", w5h=0.80, weekly=0.80, wk_reset_ts=now + 12 * 3600, now=now)
        self._seed([a_act, a_cand], active_email="a@example.com")

        # 1a) CLI with NO logs at all (idle cannot be confirmed) -> deferred_busy
        res_cli_nologs = engine.evaluate_pool_once(self._args(cli_only=True), {}, now=now, dry_run=False)
        self.assertEqual(res_cli_nologs["decision"], "deferred_busy")
        self.assertIn("WEEKLY_RESET_UPGRADE_DEFERRED", self._read_log())

        # 1b) Unregistered CLI busy (work_lease_enabled=True, NO lease, recent CLI log) -> STILL deferred_busy
        log_path = self._write_cli_log("cli-active.log", now - 5)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            res_unreg_busy = engine.evaluate_pool_once(self._args(cli_only=True), {}, now=now, dry_run=False)
        self.assertEqual(res_unreg_busy["decision"], "deferred_busy")
        self.assertEqual(res_unreg_busy["action"], "none")

        # 1c) CLI busy with work_lease_enabled=False -> ALSO deferred_busy
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            res_off_busy = engine.evaluate_pool_once(self._args(cli_only=True), {}, now=now, dry_run=False)
        self.assertEqual(res_off_busy["decision"], "deferred_busy")

        # Make CLI log quiet (>= idle_seconds)
        os.utime(log_path, (now - 120, now - 120))

        # 2) manual_pin blocks
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            res_pin = engine.evaluate_pool_once(
                self._args(cli_only=True),
                {"manual_pin": {"email": "a@example.com", "pinned_at": now - 10, "expires_at": now + 3600, "ttl_seconds": 3600, "source": "cli"}},
                now=now,
                dry_run=False,
            )
        self.assertEqual(res_pin["decision"], "manual_pin_hold")

        # 3) recent auto switch inside 600s blocks non-urgent weekly upgrade even if L1 window is shortened to 60s
        st_recent = {}
        cooldown_policy.record_auto_switch(st_recent, now=now - 300, cb_cfg={"l1_window_seconds": 60}, no_notify=True)
        cb_short = cooldown_policy.get_circuit_breaker_status(st_recent, now=now, cb_cfg={"l1_window_seconds": 60})
        self.assertEqual(cb_short["recent_auto_switches"], 0)
        self.assertEqual(cb_short["weekly_upgrade_recent_auto_switches"], 1)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}), patch.object(
            switch_decision, "get_circuit_breaker_status", return_value=cb_short
        ):
            res_recent = engine.evaluate_pool_once(self._args(cli_only=True), st_recent, now=now, dry_run=False)
        self.assertEqual(res_recent["decision"], "pool_keep")

        # 4) L1 open blocks
        st_l1 = {}
        for off in (120, 60, 10):
            cooldown_policy.record_auto_switch(st_l1, now=now - off, no_notify=True)
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            res_l1 = engine.evaluate_pool_once(self._args(cli_only=True), st_l1, now=now, dry_run=False)
        self.assertEqual(res_l1["decision"], "pool_keep")

        # 5) L2 freeze blocks
        st_l2 = {"circuit_breaker": {"l2_freeze_until": now + 3600, "l2_reason": "test_freeze", "auto_switch_timestamps": []}}
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            res_l2 = engine.evaluate_pool_once(self._args(cli_only=True), st_l2, now=now, dry_run=False)
        self.assertEqual(res_l2["decision"], "risk_freeze_hold")

        # 6) Desktop busy > 300s (idle_max_wait) STILL defers weekly_reset_upgrade, never escalates to threshold_max_wait
        args_desk = self._args(cli_only=False, idle_seconds=60, idle_max_wait=300)
        st_busy = {"last_observed_desktop_email": "a@example.com", "pending_switch": {"first_seen_ts": now - 900, "target": "b@example.com", "reason": "streaming"}}
        with patch.object(switch_decision, "is_desktop_busy", return_value=(True, "streaming")):
            res_busy = engine.evaluate_pool_once(args_desk, st_busy, now=now, dry_run=False)
        self.assertEqual(res_busy["decision"], "deferred_busy")
        self.assertEqual(res_busy["action"], "none")

        # 7) REAL WorkLeaseManager integration: active lease blocks, normal release + quiet CLI allows
        import subprocess
        holder = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        try:
            with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
                mgr = work_lease.WorkLeaseManager()
                acq = mgr.acquire(
                    ticket_id="tkt-t3",
                    holder_pid=holder.pid,
                    holder_pgid=holder.pid,
                    ttl_sec=300,
                    require_cgroup_v2=False,
                )
                self.assertTrue(acq.get("ok"), acq)
                res_wl = engine.evaluate_pool_once(self._args(cli_only=True), {}, now=now, dry_run=False)
                self.assertEqual(res_wl["decision"], "work_lease_hold")

                holder.terminate()
                holder.wait(timeout=5)
                rel = mgr.release(acq["lease_id"], acq["lease_token"], acq["generation"])
                self.assertTrue(rel.get("ok"), rel)
                res_released = engine.evaluate_pool_once(self._args(cli_only=True), {}, now=now, dry_run=False)
                self.assertEqual(res_released["decision"], "weekly_reset_upgrade")
                self.assertEqual(res_released["action"], "switched")
                self.assertEqual(res_released["target_account"], "b@example.com")
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=5)

        # Reset active back to a@example.com for dual-model gate assertion
        switcher.sync_cli_only(a_act, no_reload=True, sync_cursor_flag=False, force=True)

        # 8) Dual model gate rejects ineligible candidate with FULL valid records & ZERO real network calls
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1", "AGY_DUAL_MODEL_GATE": "1"}):
            st_dm = {
                "entitlement_gate": {
                    "accounts": {
                        "a@example.com": {
                            "account_id": a_act["id"],
                            "token_fp": model_entitlement.token_fingerprint(a_act),
                            "status": "verified_dual_ok",
                            "last_attempt_at": now,
                            "verified_at": now,
                            "expires_at": now + 3600,
                        },
                        "b@example.com": {
                            "account_id": a_cand["id"],
                            "token_fp": model_entitlement.token_fingerprint(a_cand),
                            "status": "confirmed_missing_required",
                            "last_attempt_at": now,
                            "verified_at": now,
                            "expires_at": now + 3600,
                        },
                    }
                }
            }
            with patch("urllib.request.urlopen") as mock_urlopen:
                res_dm = engine.evaluate_pool_once(self._args(cli_only=True), st_dm, now=now, dry_run=False)
                mock_urlopen.assert_not_called()
        self.assertEqual(res_dm["decision"], "pool_keep")

    # T4: Post-5h-reset raw bucket across 180s projection boundary (+89, +90, +210, +330)
    def test_t4_post_5h_reset_raw_bucket_across_projection_boundary(self):
        reset_ts = 1_800_000_000
        a_act = _mk_acct("id-act", "act@example.com", w5h=0.90, weekly=0.90, wk_reset_ts=reset_ts + 6 * 86400, now=reset_ts)
        # Candidate depleted at reset_ts - 600, weekly reset 1d later (> 6h advantage), NO cooldown entry (already pruned)
        a_dep = _mk_acct(
            "id-dep",
            "dep@example.com",
            w5h=0.0,
            weekly=0.70,
            h5_reset_ts=reset_ts,
            wk_reset_ts=reset_ts + 86400,
            h5_obs_ts=reset_ts - 600,
            wk_obs_ts=reset_ts - 600,
            mod_pct=0,
            now=reset_ts,
            extra_h5_buckets=[
                # Secondary healthy 5h bucket with different obs/reset to prove same-bucket extraction
                {"window": "5h", "remaining_fraction": 0.90, "reset_time": _iso(reset_ts + 9999), "observed_at": (reset_ts + 10) * 1000}
            ],
        )
        self._seed([a_act, a_dep], active_email="act@example.com")

        calls = []
        ref = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda aid, **_kw: (calls.append(aid), (True, "http_200"))[1],
        )
        args = self._args(cli_only=True)

        # +89s -> must NOT trigger
        self.assertFalse(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 89, async_run=False))
        self.assertEqual(len(calls), 0)

        # +90s -> 1st attempt
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
        self.assertEqual(calls, ["id-dep"])

        # +210s: quota_score ALREADY projected to 1.0 after +180s, raw bucket must STILL trigger 2nd attempt
        sc_proj = quota.quota_score(a_dep, now=reset_ts + 210, group="gemini", threshold=0.05)
        self.assertTrue(sc_proj["projected_reset"])
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 210, async_run=False))
        self.assertEqual(len(calls), 2)

        # +330s: 3rd attempt
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 330, async_run=False))
        self.assertEqual(len(calls), 3)

        # +450s: budget exhausted (max 3 attempts per cycle)
        self.assertFalse(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 450, async_run=False))
        self.assertEqual(len(calls), 3)

    # T5: Multi-account simultaneous expiry, shared mutex with active refresh, global >=60s, restart persistence
    def test_t5_multi_account_global_throttle_priority_and_restart(self):
        reset_ts = 1_800_000_000
        # Active account is also low (<= 0.25) so it competes for the shared channel
        a_act = _mk_acct("id-act", "act@example.com", w5h=0.20, weekly=0.20, wk_reset_ts=reset_ts + 6 * 86400, h5_obs_ts=reset_ts - 600, wk_obs_ts=reset_ts - 600, mod_pct=20, now=reset_ts)
        a_later = _mk_acct("id-late", "late@example.com", w5h=0.0, weekly=0.70, h5_reset_ts=reset_ts, wk_reset_ts=reset_ts + 2 * 86400, h5_obs_ts=reset_ts - 600, wk_obs_ts=reset_ts - 600, mod_pct=0, now=reset_ts)
        a_soon = _mk_acct("id-soon", "soon@example.com", w5h=0.0, weekly=0.70, h5_reset_ts=reset_ts, wk_reset_ts=reset_ts + 86400, h5_obs_ts=reset_ts - 600, wk_obs_ts=reset_ts - 600, mod_pct=0, now=reset_ts)
        self._seed([a_act, a_later, a_soon], active_email="act@example.com")

        calls = []
        active_count = [0]
        max_conc = [0]
        entered = threading.Event()
        release = threading.Event()

        def slow_refresh(aid, **_kw):
            active_count[0] += 1
            max_conc[0] = max(max_conc[0], active_count[0])
            calls.append(aid)
            if len(calls) == 1:
                entered.set()
                release.wait(timeout=2.0)
            active_count[0] -= 1
            return True, "http_200"

        ref = low_quota_refresh.ActiveLowQuotaRefresher({"enabled": True, "post_5h_reset_refresh_enabled": True}, refresh_fn=slow_refresh)
        args = self._args(cli_only=True)

        # Shared daemon entrypoint triggers active first, holding inflight
        self.assertTrue(ref.maybe_trigger_for_daemon(args, now=reset_ts + 90, async_run=True))
        self.assertTrue(entered.wait(timeout=2.0))
        self.assertFalse(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 200, async_run=True))
        release.set()
        ref._last_thread.join(timeout=2.0)
        self.assertEqual(calls, ["id-act"])
        self.assertEqual(max_conc[0], 1)

        # Within 60s of active refresh -> global interval blocks post-5h refresh
        self.assertFalse(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 149, async_run=False))
        # At +60s -> earliest weekly reset (id-soon) goes first
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 150, async_run=False))
        self.assertEqual(calls, ["id-act", "id-soon"])
        # +59s later -> blocked
        self.assertFalse(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 209, async_run=False))
        # +60s later -> next candidate (id-late) runs (id-soon still in 120s per-account cooldown)
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 210, async_run=False))
        self.assertEqual(calls, ["id-act", "id-soon", "id-late"])

        # Restart simulation: new refresher instance reloads persisted state and keeps id-soon at attempt 1/3
        ref2 = low_quota_refresh.ActiveLowQuotaRefresher({"enabled": True, "post_5h_reset_refresh_enabled": True}, refresh_fn=slow_refresh)
        self.assertEqual(ref2._cycles["id-soon"]["attempts"], 1)
        self.assertTrue(ref2.maybe_trigger_post_5h_reset(args, now=reset_ts + 270, async_run=False))
        self.assertEqual(ref2._cycles["id-soon"]["attempts"], 2)
        self.assertTrue(ref2.maybe_trigger_post_5h_reset(args, now=reset_ts + 390, async_run=False))
        self.assertEqual(ref2._cycles["id-soon"]["attempts"], 3)
        # Cannot exceed 3 for id-soon even after another restart (next call picks id-late, never id-soon)
        ref3 = low_quota_refresh.ActiveLowQuotaRefresher({"enabled": True, "post_5h_reset_refresh_enabled": True}, refresh_fn=slow_refresh)
        self.assertEqual(ref3._cycles["id-soon"]["attempts"], 3)
        self.assertTrue(ref3.maybe_trigger_post_5h_reset(args, now=reset_ts + 510, async_run=False))
        self.assertEqual(calls[-1], "id-late")
        self.assertEqual(ref3._cycles["id-soon"]["attempts"], 3)
        self.assertEqual(ref3._cycles["id-late"]["attempts"], 2)

        # Write failure at an EFFECTIVE trigger time prevents sending HTTP, rolls back memory, and recovers afterward
        fail_calls = []
        fail_state = os.path.join(self.root, "ref-fail-test.json")
        ref_fail = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda aid, **_kw: (fail_calls.append(aid), (True, "http_200"))[1],
            state_path=fail_state,
        )
        with patch.object(low_quota_refresh, "atomic_write_json", side_effect=OSError("disk full")) as mock_write:
            self.assertFalse(ref_fail.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
            mock_write.assert_called_once()
        self.assertEqual(fail_calls, [])
        self.assertEqual(ref_fail._cycles, {})
        self.assertEqual(ref_fail._last_global_attempt, 0.0)
        # Disk recovers -> next attempt succeeds cleanly
        self.assertTrue(ref_fail.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
        self.assertEqual(fail_calls, ["id-soon"])

        # P1-4 hard safety parameter clamping
        clamped = low_quota_refresh.ActiveLowQuotaRefresher(
            {
                "post_5h_reset_global_min_interval_seconds": 1,
                "post_5h_reset_max_attempts": 99,
                "post_5h_reset_429_backoff_seconds": 60,
                "post_5h_reset_retry_interval_seconds": 30,
            },
            state_path=os.path.join(self.root, "ref-clamped.json"),
        )
        self.assertGreaterEqual(clamped.global_min_interval_s, 60)
        self.assertLessEqual(clamped.post_5h_max_attempts, 3)
        self.assertGreaterEqual(clamped.backoff_429_s, 300)
        self.assertGreaterEqual(clamped.post_5h_retry_interval_s, 120)

    # T6: HTTP 2xx vs measured recovery, timeout/5xx backoff, 429 Retry-After, 401/403 stop
    def test_t6_http_results_and_backoffs(self):
        reset_ts = 1_800_000_000
        a_act = _mk_acct("id-act", "act@example.com", w5h=0.90, weekly=0.90, wk_reset_ts=reset_ts + 6 * 86400, now=reset_ts)
        a_dep = _mk_acct("id-dep", "dep@example.com", w5h=0.0, weekly=0.70, h5_reset_ts=reset_ts, wk_reset_ts=reset_ts + 86400, h5_obs_ts=reset_ts - 600, wk_obs_ts=reset_ts - 600, mod_pct=0, now=reset_ts)
        self._seed([a_act, a_dep], active_email="act@example.com")
        args = self._args(cli_only=True)

        # HTTP 2xx with stale 0% cache -> NOT done; retries after 120s
        resp_mode = {"val": (True, "http_200")}
        ref = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda _aid, **_kw: resp_mode["val"],
        )
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
        self.assertFalse(ref._cycles["id-dep"]["done"])

        # Timeout -> consumes budget & backs off 240s on attempt 2
        resp_mode["val"] = (False, "timeout")
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 210, async_run=False))
        self.assertEqual(ref._cycles["id-dep"]["attempts"], 2)
        self.assertFalse(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 330, async_run=False))
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 450, async_run=False))
        self.assertTrue(ref._cycles["id-dep"]["done"])
        self.assertEqual(ref._cycles["id-dep"]["done_reason"], "max_attempts")

        # Real clock advancement (P1-1): HTTP 429 Retry-After starts from actual completion time
        fake_now = [float(reset_ts + 90)]

        def _slow_429(_aid, **_kw):
            fake_now[0] += 15.0  # Simulate 15s network latency
            return False, "http_429;retry_after=420"

        p429 = os.path.join(self.root, "ref429.json")
        ref429 = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=_slow_429,
            state_path=p429,
            clock=lambda: fake_now[0],
        )
        self.assertTrue(ref429.maybe_trigger_post_5h_reset(args, async_run=False))
        self.assertEqual(ref429._last_global_attempt, float(reset_ts + 90))
        self.assertGreaterEqual(ref429._global_backoff_until, float(reset_ts + 90 + 15 + 420))
        # Restart persistence of 429 backoff
        ref429_restarted = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda _aid, **_kw: (True, "http_200"),
            state_path=p429,
            clock=lambda: fake_now[0],
        )
        self.assertGreaterEqual(ref429_restarted._global_backoff_until, float(reset_ts + 90 + 15 + 420))
        fake_now[0] = float(reset_ts + 90 + 15 + 419)
        self.assertFalse(ref429_restarted.maybe_trigger_post_5h_reset(args, async_run=False))

        # HTTP 5xx backs off exponentially from completion time
        clk_5xx = [float(reset_ts + 90)]

        def _slow_503(_aid, **_kw):
            clk_5xx[0] += 10.0
            return False, "http_503"

        ref503 = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=_slow_503,
            state_path=os.path.join(self.root, "ref503.json"),
            clock=lambda: clk_5xx[0],
        )
        self.assertTrue(ref503.maybe_trigger_post_5h_reset(args, async_run=False))
        self.assertGreaterEqual(ref503._cycles["id-dep"]["next_attempt"], float(reset_ts + 90 + 10 + 120))

        # HTTP 401 and 403 -> stop cycle immediately
        ref401 = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda _aid, **_kw: (False, "http_401"),
            state_path=os.path.join(self.root, "ref401.json"),
        )
        self.assertTrue(ref401.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
        self.assertTrue(ref401._cycles["id-dep"]["done"])
        self.assertEqual(ref401._cycles["id-dep"]["done_reason"], "auth_error_http_401")

        ref403 = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda _aid, **_kw: (False, "http_403"),
            state_path=os.path.join(self.root, "ref403.json"),
        )
        self.assertTrue(ref403.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
        self.assertTrue(ref403._cycles["id-dep"]["done"])
        self.assertEqual(ref403._cycles["id-dep"]["done_reason"], "auth_error_http_403")

        # P1-2: Corrupt state file enters protection mode (no crash, pauses background refresh)
        bad_json_path = os.path.join(self.root, "bad.json")
        with open(bad_json_path, "w", encoding="utf-8") as fh:
            fh.write("{not valid json")
        ref_bad = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda _aid, **_kw: (True, "http_200"),
            state_path=bad_json_path,
        )
        self.assertTrue(ref_bad._state_corrupt)
        self.assertFalse(ref_bad.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))

        bad_fields_path = os.path.join(self.root, "bad_fields.json")
        with open(bad_fields_path, "w", encoding="utf-8") as fh:
            json.dump({"last_global_attempt": 0, "global_backoff_until": 0, "cycles": {"id-dep": {"reset_ts": reset_ts, "attempts": "bad"}}}, fh)
        ref_bad2 = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=lambda _aid, **_kw: (True, "http_200"),
            state_path=bad_fields_path,
        )
        self.assertTrue(ref_bad2._state_corrupt)
        self.assertFalse(ref_bad2.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))

        # HTTP 2xx + fresh post-reset healthy snapshot -> done recovered_measured
        def _recover_refresh(_aid, **_kw):
            a_rec = _mk_acct("id-dep", "dep@example.com", w5h=0.95, weekly=0.70, h5_reset_ts=reset_ts + 18000, wk_reset_ts=reset_ts + 86400, h5_obs_ts=reset_ts + 90, wk_obs_ts=reset_ts + 90, mod_pct=70, now=reset_ts + 90)
            self._write_acct(a_rec)
            return True, "http_200"

        ref_ok = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=_recover_refresh,
            state_path=os.path.join(self.root, "refok.json"),
        )
        self.assertTrue(ref_ok.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
        self.assertTrue(ref_ok._cycles["id-dep"]["done"])
        self.assertEqual(ref_ok._cycles["id-dep"]["done_reason"], "recovered_measured")

        # Verify refresh_single_account_quota parses Retry-After header from HTTPError 429
        cfg_path = os.path.join(self.tools, "gui_config.json")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump({"proxy": {"api_" + "key": "test-val"}}, fh)

        def fake_429(_req, timeout=None):
            raise urllib.error.HTTPError("http://127.0.0.1:8045", 429, "Too Many", {"Retry-After": "420"}, io.BytesIO(b""))

        ok, info = low_quota_refresh.refresh_single_account_quota("id-dep", gui_config_path=cfg_path, urlopen_fn=fake_429)
        self.assertFalse(ok)
        self.assertEqual(info, "http_429;retry_after=420")

    # T7: Real 429 vs strict inferred false-429 heal (observe-only vs one-shot)
    def test_t7_false_429_strict_gate_and_observe_only(self):
        now = 1_800_000_000
        a_lock = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now - 10, wk_obs_ts=now - 10, mod_pct=50, now=now)
        sc_lock = quota.quota_score(a_lock, now=now, group="gemini", threshold=0.0)

        # Reject explicit_429
        q_exp, src_exp = cooldown_policy._quarantine_decision_from_score(sc_lock, now, hit_reset_secs=3600, is_429=True)
        self.assertEqual(src_exp, "explicit_429")
        st_exp = {}
        quota.set_account_cooldown(st_exp, "a@example.com", now + q_exp, "quota_error_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_exp))
        a_f1 = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 60, wk_obs_ts=now + 60, mod_pct=50, now=now + 60)
        a_f2 = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 190, wk_obs_ts=now + 190, mod_pct=50, now=now + 190)
        self.assertEqual(quota.reconcile_cooldowns(st_exp, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 60, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st_exp, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 190, allow_false_429_heal=True), [])

        # Reject legacy entry without reset_source
        st_leg = {}
        quota.set_account_cooldown(st_leg, "a@example.com", now + 7200, "quota_error_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True))
        self.assertEqual(quota.reconcile_cooldowns(st_leg, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 60, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st_leg, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 190, allow_false_429_heal=True), [])

        # Reject non-whitelisted reason containing "429"
        q_inf, src_inf = cooldown_policy._quarantine_decision_from_score(sc_lock, now, hit_reset_secs=None, is_429=True)
        self.assertEqual(src_inf, "inferred")
        st_bad_r = {}
        quota.set_account_cooldown(st_bad_r, "a@example.com", now + q_inf, "custom_note_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf))
        self.assertEqual(quota.reconcile_cooldowns(st_bad_r, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 60, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st_bad_r, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 190, allow_false_429_heal=True), [])

        # Reject missing models or stale weekly bucket
        st_nomod = {}
        quota.set_account_cooldown(st_nomod, "a@example.com", now + q_inf, "quota_error_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf))
        a_nomod = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 190, wk_obs_ts=now + 190, include_models=False, now=now + 190)
        a_oldwk = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 190, wk_obs_ts=now - 10, mod_pct=50, now=now + 190)
        self.assertEqual(quota.reconcile_cooldowns(st_nomod, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 60, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st_nomod, {"a@example.com": a_nomod}, "gemini", 0.0, now=now + 190, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st_nomod, {"a@example.com": a_oldwk}, "gemini", 0.0, now=now + 190, allow_false_429_heal=True), [])

        # Reject missing bucket-level observed_at even when quota.last_updated is fresh (P1-3)
        a_no_bobs = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 190, wk_obs_ts=now + 190, mod_pct=50, now=now + 190)
        del a_no_bobs["quota"]["quota_groups"][0]["buckets"][1]["observed_at"]
        raw_nb = quota.extract_raw_5h_reset_snapshot(a_no_bobs, group="gemini")
        self.assertEqual(raw_nb["h5_observed_ts"], 0.0)
        self.assertFalse(quota.is_raw_5h_bucket_recovered(a_no_bobs, now, group="gemini", now=now + 190))

        # Reject missing locked_observed_ts (P1-3)
        st_nolobs = {}
        meta_nolobs = quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf)
        meta_nolobs.pop("locked_observed_ts", None)
        quota.set_account_cooldown(st_nolobs, "a@example.com", now + q_inf, "quota_error_429", now=now, group="gemini", meta=meta_nolobs)
        self.assertEqual(quota.reconcile_cooldowns(st_nolobs, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 60, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st_nolobs, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 200, allow_false_429_heal=True), [])

        # Reject when only 5h bucket advances twice while weekly bucket stays at 1 observation (P1-3)
        st_wkstuck = {}
        quota.set_account_cooldown(st_wkstuck, "a@example.com", now + q_inf, "quota_error_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf))
        a_wkstuck_2 = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 190, wk_obs_ts=now + 60, mod_pct=50, now=now + 190)
        self.assertEqual(quota.reconcile_cooldowns(st_wkstuck, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 60, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st_wkstuck, {"a@example.com": a_wkstuck_2}, "gemini", 0.0, now=now + 200, allow_false_429_heal=True), [])

        # Explicit 429 deadline must NOT be shortened by 5h zero-quota calibration or stale-long-lock heal (P0-2)
        st_exp_cal = {}
        exp_deadline = now + 7200
        quota.set_account_cooldown(
            st_exp_cal,
            "a@example.com",
            exp_deadline,
            "quota_error_429",
            now=now,
            group="gemini",
            meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source="explicit_429", explicit_until=exp_deadline),
        )
        a_zero_5h = _mk_acct("id-a", "a@example.com", w5h=0.0, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 1800, h5_obs_ts=now + 120, wk_obs_ts=now + 120, mod_pct=0, now=now + 120)
        quota.reconcile_cooldowns(st_exp_cal, {"a@example.com": a_zero_5h}, "gemini", 0.0, now=now + 120, allow_false_429_heal=True)
        self.assertGreaterEqual(st_exp_cal["account_cooldowns"]["a@example.com"]["groups"]["gemini"]["until"], exp_deadline)
        # Even when until > explicit_until and snapshot looks healthy, stale_long_lock_heal must clamp down to explicit_until, NOT delete
        st_exp_cal["account_cooldowns"]["a@example.com"]["groups"]["gemini"]["until"] = now + 10800
        quota.reconcile_cooldowns(st_exp_cal, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 200, allow_false_429_heal=True)
        self.assertEqual(st_exp_cal["account_cooldowns"]["a@example.com"]["groups"]["gemini"]["until"], exp_deadline)

        # Real zero-quota calibration wins over false-429 heal
        st_cal = {}
        quota.set_account_cooldown(st_cal, "a@example.com", now + q_inf, "quota_error_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf))
        a_zero_wk = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.0, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 190, wk_obs_ts=now + 190, mod_pct=0, now=now + 190)
        res_cal = dict(quota.reconcile_cooldowns(st_cal, {"a@example.com": a_zero_wk}, "gemini", 0.0, now=now + 190, allow_false_429_heal=True))
        self.assertEqual(res_cal.get("a@example.com"), "calibrated_weekly_gemini")

        # Strict inferred case: Phase 1 (default False) only logs ELIGIBLE; Phase 2 (True) heals once
        st_ok = {}
        quota.set_account_cooldown(st_ok, "a@example.com", now + q_inf, "quota_error_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf))
        # Only 1 observation -> reject
        self.assertEqual(quota.reconcile_cooldowns(st_ok, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 200, allow_false_429_heal=True), [])
        # 2nd observation >=60s later, Phase 1 observe-only (default False) -> ELIGIBLE logged, stays locked
        self.assertEqual(quota.reconcile_cooldowns(st_ok, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 200, allow_false_429_heal=False), [])
        self.assertIn("FALSE_429_HEAL_ELIGIBLE", self._read_log())
        self.assertGreater(quota.quarantine_left(st_ok, "a@example.com", now=now + 200, group="gemini"), 0)
        # Phase 2 enabled -> heals once
        res_heal = dict(quota.reconcile_cooldowns(st_ok, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 200, allow_false_429_heal=True))
        self.assertEqual(res_heal.get("a@example.com"), "healed_false_429_gemini")
        self.assertEqual(quota.quarantine_left(st_ok, "a@example.com", now=now + 200, group="gemini"), 0)
        self.assertGreaterEqual(st_ok["false_429_heals"]["a@example.com"]["gemini"]["blocked_until"], now + q_inf)

    # T8: Relapse blocks 2nd fast heal, preserves other groups/stronger lock, refresh doesn't clobber main state
    def test_t8_relapse_group_isolation_and_state_isolation(self):
        now = 1_800_000_000
        a_lock = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now - 10, wk_obs_ts=now - 10, mod_pct=50, now=now)
        sc_lock = quota.quota_score(a_lock, now=now, group="gemini", threshold=0.0)
        q_inf, src_inf = cooldown_policy._quarantine_decision_from_score(sc_lock, now, hit_reset_secs=None, is_429=True)

        st = {}
        quota.set_account_cooldown(st, "a@example.com", now + q_inf, "quota_error_429", now=now, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf))
        quota.set_account_cooldown(st, "a@example.com", now + 3600, "quota_error_429", now=now, group="claude", meta={"reset_source": "explicit_429"})

        a_f1 = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 60, wk_obs_ts=now + 60, mod_pct=50, now=now + 60)
        a_f2 = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=now + 190, wk_obs_ts=now + 190, mod_pct=50, now=now + 190)

        self.assertEqual(quota.reconcile_cooldowns(st, {"a@example.com": a_f1}, "gemini", 0.0, now=now + 60, allow_false_429_heal=True), [])
        healed = dict(quota.reconcile_cooldowns(st, {"a@example.com": a_f2}, "gemini", 0.0, now=now + 190, allow_false_429_heal=True))
        self.assertEqual(healed.get("a@example.com"), "healed_false_429_gemini")
        # Claude cooldown untouched
        self.assertGreater(quota.quarantine_left(st, "a@example.com", now=now + 190, group="claude"), 3000)

        # Relapse: 429 happens again -> logs RELAPSE and forbids 2nd fast heal
        t2 = now + 250
        quota.set_account_cooldown(st, "a@example.com", t2 + q_inf, "quota_error_429", now=t2, group="gemini", meta=quota.cooldown_meta_from_score(sc_lock, is_429=True, reset_source=src_inf))
        self.assertIn("FALSE_429_HEAL_RELAPSE", self._read_log())
        self.assertTrue(st["false_429_heals"]["a@example.com"]["gemini"]["relapsed"])
        a_f3 = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=t2 + 60, wk_obs_ts=t2 + 60, mod_pct=50, now=t2 + 60)
        a_f4 = _mk_acct("id-a", "a@example.com", w5h=0.80, weekly=0.50, wk_reset_ts=now + 3 * 86400, h5_reset_ts=now + 7200, h5_obs_ts=t2 + 200, wk_obs_ts=t2 + 200, mod_pct=50, now=t2 + 200)
        self.assertEqual(quota.reconcile_cooldowns(st, {"a@example.com": a_f3}, "gemini", 0.0, now=t2 + 60, allow_false_429_heal=True), [])
        self.assertEqual(quota.reconcile_cooldowns(st, {"a@example.com": a_f4}, "gemini", 0.0, now=t2 + 200, allow_false_429_heal=True), [])
        self.assertGreater(quota.quarantine_left(st, "a@example.com", now=t2 + 200, group="gemini"), 0)

        # R9 merge tests (P0-3): reverse, forward (longer inferred), equal-deadline, and missing metadata
        # 1) Reverse: longer explicit_429 + shorter inferred
        st_mix = {}
        quota.set_account_cooldown(st_mix, "b@example.com", now + 7200, "quota_error_429", now=now, group="gemini", meta={"reset_source": "explicit_429", "explicit_until": now + 7200, "false_429_obs_samples": [now + 10]})
        st_mix["account_cooldowns"]["b@example.com"]["groups"]["gemini"]["false_429_h5_obs_samples"] = [now + 10, now + 80]
        quota.set_account_cooldown(st_mix, "b@example.com", now + 1800, "quota_error_429", now=now + 10, group="gemini", meta={"reset_source": "inferred", "pending_window_confirm": True})
        g_rev = st_mix["account_cooldowns"]["b@example.com"]["groups"]["gemini"]
        self.assertEqual(g_rev["reset_source"], "explicit_429")
        self.assertEqual(g_rev["explicit_until"], now + 7200)
        self.assertEqual(g_rev["until"], now + 7200)
        self.assertTrue(g_rev.get("source_conflict"))
        self.assertNotIn("false_429_h5_obs_samples", g_rev)

        # 2) Forward: shorter explicit_429 (T+3600) + longer inferred (T+7200) MUST NOT overwrite source/explicit_until
        st_fwd = {}
        quota.set_account_cooldown(st_fwd, "c@example.com", now + 3600, "quota_error_429", now=now, group="gemini", meta={"reset_source": "explicit_429", "explicit_until": now + 3600})
        quota.set_account_cooldown(st_fwd, "c@example.com", now + 7200, "quota_error_429", now=now + 10, group="gemini", meta={"reset_source": "inferred", "pending_window_confirm": True})
        g_fwd = st_fwd["account_cooldowns"]["c@example.com"]["groups"]["gemini"]
        self.assertEqual(g_fwd["reset_source"], "explicit_429")
        self.assertEqual(g_fwd["explicit_until"], now + 3600)
        self.assertEqual(g_fwd["until"], now + 7200)
        self.assertTrue(g_fwd.get("source_conflict"))
        self.assertNotIn("pending_window_confirm", g_fwd)

        # 3) Equal-deadline merge & missing metadata merge
        st_eq = {}
        quota.set_account_cooldown(st_eq, "d@example.com", now + 3600, "quota_error_429", now=now, group="gemini", meta={"reset_source": "explicit_429", "explicit_until": now + 3600})
        quota.set_account_cooldown(st_eq, "d@example.com", now + 3600, "quota_error_429", now=now + 5, group="gemini", meta=None)
        g_eq = st_eq["account_cooldowns"]["d@example.com"]["groups"]["gemini"]
        self.assertEqual(g_eq["reset_source"], "explicit_429")
        self.assertEqual(g_eq["explicit_until"], now + 3600)
        self.assertTrue(g_eq.get("source_conflict"))

        # Real concurrent refresh (threading.Event): pin/lease/switch & cycle change mid-flight
        main_state_before = {"manual_pin": {"email": "act@example.com", "expires_at": now + 3600}, "account_cooldowns": {"x@example.com": {"until": now + 3600}}}
        config.atomic_write_json(os.environ["AGY_STATE_PATH"], main_state_before)
        a_act = _mk_acct("id-act", "act@example.com", w5h=0.90, weekly=0.90, wk_reset_ts=now + 6 * 86400, now=now)
        a_dep = _mk_acct("id-dep", "dep@example.com", w5h=0.0, weekly=0.70, h5_reset_ts=now, wk_reset_ts=now + 86400, h5_obs_ts=now - 600, wk_obs_ts=now - 600, mod_pct=0, now=now)
        self._seed([a_act, a_dep], active_email="act@example.com")

        entered = threading.Event()
        release = threading.Event()

        def blocking_refresh(_a, **_k):
            entered.set()
            release.wait(timeout=2.0)
            return True, "http_200"

        ref = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=blocking_refresh,
        )
        self.assertTrue(ref.maybe_trigger_post_5h_reset(self._args(cli_only=True), now=now + 90, async_run=True))
        self.assertTrue(entered.wait(timeout=2.0))

        # Inject concurrent pin + lease + switch changes into main state while HTTP is in flight
        main_state_mid = {
            "manual_pin": {"email": "dep@example.com", "expires_at": now + 7200},
            "last_switch": {"to": "dep@example.com", "ts": now + 95, "trigger": "manual_switch_to"},
            "account_cooldowns": {"act@example.com": {"until": now + 3600}},
        }
        config.atomic_write_json(os.environ["AGY_STATE_PATH"], main_state_mid)
        # Simulate new 5h cycle starting before old HTTP completes
        with ref._lock:
            ref._cycles["id-dep"] = {
                "reset_ts": now + 18000,
                "attempts": 0,
                "last_attempt": 0.0,
                "next_attempt": 0.0,
                "done": False,
                "done_reason": "",
                "last_status": "",
            }
        release.set()
        ref._last_thread.join(timeout=2.0)

        # Main state untouched & stale cycle result discarded
        self.assertEqual(config.read_json(os.environ["AGY_STATE_PATH"]), main_state_mid)
        self.assertEqual(ref._cycles["id-dep"]["reset_ts"], now + 18000)
        self.assertEqual(ref._cycles["id-dep"]["attempts"], 0)
        self.assertTrue(os.path.exists(os.environ["AGY_REFRESH_STATE_PATH"]))

    # T9: Active account (>25%) passing weekly reset triggers proactive refresh -> switches to shortest candidate
    def test_t9_active_weekly_reset_refresh_then_upgrade(self):
        reset_ts = 1_800_000_000
        # Active account is 49% (>25%, no low-quota refresh), weekly reset passed 90s ago with stale pre-reset obs
        a_act = _mk_acct(
            "id-act",
            "act@example.com",
            w5h=0.49,
            weekly=0.49,
            h5_reset_ts=reset_ts + 4 * 3600,
            wk_reset_ts=reset_ts,
            h5_obs_ts=reset_ts - 600,
            wk_obs_ts=reset_ts - 600,
            mod_pct=49,
            now=reset_ts,
        )
        # Candidate has healthy balance and 1d20h left on weekly reset
        cand_wk_left = 86400 + 20 * 3600
        a_cand = _mk_acct(
            "id-cand",
            "cand@example.com",
            w5h=0.80,
            weekly=0.80,
            h5_reset_ts=reset_ts + 4 * 3600,
            wk_reset_ts=reset_ts + 90 + cand_wk_left,
            h5_obs_ts=reset_ts + 90,
            wk_obs_ts=reset_ts + 90,
            mod_pct=80,
            now=reset_ts + 90,
        )
        self._seed([a_act, a_cand], active_email="act@example.com")
        self._write_cli_log("cli-quiet.log", reset_ts - 120)
        args = self._args(cli_only=True, stair_thresholds="0.20,0.10,0.05,0.00", weekly_reset_upgrade=True)

        # Before refresh: R4 blocks weekly_reset_upgrade because active weekly reset is not future
        res_before = engine.evaluate_pool_once(args, {}, now=reset_ts + 90, dry_run=False)
        self.assertEqual(res_before["decision"], "pool_keep")

        calls = []

        def _wk_refresh(aid, **_kw):
            calls.append(aid)
            # Upstream returns refreshed ~7d weekly reset time observed after reset_ts
            a_ref = _mk_acct(
                "id-act",
                "act@example.com",
                w5h=1.0,
                weekly=1.0,
                h5_reset_ts=reset_ts + 5 * 3600,
                wk_reset_ts=reset_ts + 7 * 86400,
                h5_obs_ts=reset_ts + 90,
                wk_obs_ts=reset_ts + 90,
                mod_pct=100,
                now=reset_ts + 90,
            )
            self._write_acct(a_ref)
            return True, "http_200"

        ref = low_quota_refresh.ActiveLowQuotaRefresher(
            {"enabled": True, "post_5h_reset_refresh_enabled": True},
            refresh_fn=_wk_refresh,
            state_path=os.path.join(self.root, "ref-t9.json"),
        )
        self.assertTrue(ref.maybe_trigger_post_5h_reset(args, now=reset_ts + 90, async_run=False))
        self.assertEqual(calls, ["id-act"])
        self.assertTrue(ref._weekly_cycles["id-act"]["done"])
        self.assertEqual(ref._weekly_cycles["id-act"]["done_reason"], "weekly_reset_refreshed")

        # Next evaluation sees active weekly reset ~7d vs candidate 1d20h -> auto switches to candidate
        res_after = engine.evaluate_pool_once(args, {}, now=reset_ts + 95, dry_run=False)
        self.assertEqual(res_after["decision"], "weekly_reset_upgrade")
        self.assertEqual(res_after["action"], "switched")
        self.assertEqual(res_after["target_account"], "cand@example.com")


if __name__ == "__main__":
    unittest.main()
