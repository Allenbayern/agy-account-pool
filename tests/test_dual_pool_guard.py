# -*- coding: utf-8 -*-
"""Offline simulation & unit tests for independent dual-pool (Astra / Neon) guard."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agy_follow_lib.dual_pool_guard import (  # noqa: E402
    DualPoolGuard,
    PoolPolicy,
    classify_429,
    read_live_astra_quota,
    read_live_neon_quota,
    redact_alias,
    redact_text,
)


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, sec: float) -> float:
        self.t += float(sec)
        return self.t


class DualPoolGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        self._tmp = tempfile.TemporaryDirectory(prefix="pool44-test-")
        self.state_root = Path(self._tmp.name)
        self.clock = FakeClock()
        self.guard = DualPoolGuard(state_root=self.state_root, clock=self.clock)
        # Isolate from the live codex-orca-autoswitch hint and provenance files on the host.
        self._old_hint_path = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        self._old_prov_path = dpg.DEFAULT_ORCA_AUTH_PROVENANCE
        dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = self.state_root / "no-such-autoswitch-state.json"
        dpg.DEFAULT_ORCA_AUTH_PROVENANCE = self.state_root / "no-such-auth-provenance.json"

    def tearDown(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = self._old_hint_path
        dpg.DEFAULT_ORCA_AUTH_PROVENANCE = self._old_prov_path
        self._tmp.cleanup()

    def _seed_fresh(self, pool: str, rem: float = 50.0, alias: str = "acct-aaaa1111") -> None:
        self.guard.pool(pool).update_quota(
            remaining_pct=rem,
            sampled_epoch=self.clock(),
            account_alias=alias,
            source="sim",
        )

    def test_dual_pool_4_plus_4_and_5th_queues_independently(self) -> None:
        self._seed_fresh("astra", 60.0, "acct-aaaa1111")
        self._seed_fresh("neon", 60.0, "acct-bbbb2222")

        astra_leases = []
        for i in range(4):
            res = self.guard.astra.acquire(request_id=f"a-{i}", owner_id=f"ow-a-{i}")
            self.assertTrue(res["granted"], f"astra {i} should be granted")
            astra_leases.append(res["lease"])

        # 5th & 6th Astra requests queue FIFO
        r5 = self.guard.astra.acquire(request_id="a-4", owner_id="ow-a-4")
        r6 = self.guard.astra.acquire(request_id="a-5", owner_id="ow-a-5")
        self.assertFalse(r5["granted"])
        self.assertEqual(r5["status"], "queued")
        self.assertEqual(r5["position"], 1)
        self.assertEqual(r6["position"], 2)

        # Neon pool is completely unaffected and grants all 4 independently
        neon_leases = []
        for i in range(4):
            res = self.guard.neon.acquire(request_id=f"n-{i}", owner_id=f"ow-n-{i}")
            self.assertTrue(res["granted"], f"neon {i} should be granted")
            neon_leases.append(res["lease"])
        n5 = self.guard.neon.acquire(request_id="n-4", owner_id="ow-n-4")
        self.assertFalse(n5["granted"])
        self.assertEqual(n5["status"], "queued")
        self.assertEqual(n5["position"], 1)

        # Release 1 Astra lease -> FIFO a-4 promoted immediately, a-5 stays at pos 1
        rel = self.guard.astra.release(
            lease_id=astra_leases[0]["lease_id"], owner_id="ow-a-0"
        )
        self.assertTrue(rel["ok"])
        self.assertEqual(len(rel["promoted"]), 1)
        self.assertEqual(rel["promoted"][0]["request_id"], "a-4")
        self.assertTrue(rel["promoted"][0]["promoted_from_queue"])

        st_a = self.guard.astra.status()
        self.assertEqual(st_a["active_lease_count"], 4)
        self.assertEqual(st_a["queue_depth"], 1)
        self.assertEqual(st_a["wait_queue"][0]["request_id"], "a-5")
        # Neon untouched
        st_n = self.guard.neon.status()
        self.assertEqual(st_n["active_lease_count"], 4)
        self.assertEqual(st_n["queue_depth"], 1)

    def test_tiered_caps_and_manual_6_unlock(self) -> None:
        p = self.guard.astra
        # Default cap is 4 even above 30%
        self._seed_fresh("astra", 80.0, "acct-11111111")
        self.assertEqual(p.status()["effective_cap"], 4)

        # Manual cap 6 requires confirm=True
        denied = p.set_manual_cap(6, confirm=False, reason="test")
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["reason"], "confirm_required_for_cap_6")

        unlocked = p.set_manual_cap(6, confirm=True, reason="manual_6_plus_6")
        self.assertTrue(unlocked["ok"])
        self.assertEqual(unlocked["effective_cap"], 6)

        # (15, 30] -> 4
        p.update_quota(remaining_pct=30.0, sampled_epoch=self.clock(), account_alias="acct-11111111")
        self.assertEqual(p.status()["effective_cap"], 4)
        p.update_quota(remaining_pct=15.1, sampled_epoch=self.clock(), account_alias="acct-11111111")
        self.assertEqual(p.status()["effective_cap"], 4)

        # (10, 15] -> 3
        p.update_quota(remaining_pct=15.0, sampled_epoch=self.clock(), account_alias="acct-11111111")
        self.assertEqual(p.status()["effective_cap"], 3)

        # (5, 10] -> 2
        p.update_quota(remaining_pct=10.0, sampled_epoch=self.clock(), account_alias="acct-11111111")
        self.assertEqual(p.status()["effective_cap"], 2)

        # <= 5% -> 0 (stop new requests)
        p.update_quota(remaining_pct=5.0, sampled_epoch=self.clock(), account_alias="acct-11111111")
        st = p.status()
        self.assertEqual(st["effective_cap"], 0)
        self.assertTrue(st["switch_recommended"])

        # Back to manual 4
        p.set_manual_cap(4, confirm=True, reason="restore_4")
        p.update_quota(remaining_pct=90.0, sampled_epoch=self.clock(), account_alias="acct-11111111")
        self.assertEqual(p.status()["effective_cap"], 4)

    def test_hysteresis_immediate_drop_delayed_recovery_and_reset_clear(self) -> None:
        p = self.guard.neon
        self._seed_fresh("neon", 25.0, "acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 4)

        # Immediate drop to <=5%
        p.update_quota(remaining_pct=4.5, sampled_epoch=self.clock(), account_alias="acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 0)

        # 6.5% is < 5.0 + 2.0 hysteresis -> stays 0
        p.update_quota(remaining_pct=6.5, sampled_epoch=self.clock(), account_alias="acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 0)

        # 7.5% clears 5+2 -> rises to 2, holds below 10+2=12
        p.update_quota(remaining_pct=11.0, sampled_epoch=self.clock(), account_alias="acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 2)

        # 12.5% clears 10+2 -> rises to 3
        p.update_quota(remaining_pct=12.5, sampled_epoch=self.clock(), account_alias="acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 3)

        # 16.5% is < 15+2=17 -> stays 3
        p.update_quota(remaining_pct=16.5, sampled_epoch=self.clock(), account_alias="acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 3)

        # 17.5% clears 15+2 -> rises to 4
        p.update_quota(remaining_pct=17.5, sampled_epoch=self.clock(), account_alias="acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 4)

        # Drop again to 4.5%, then switch account -> latch clears immediately at 16%
        p.update_quota(remaining_pct=4.5, sampled_epoch=self.clock(), account_alias="acct-22222222")
        self.assertEqual(p.status()["effective_cap"], 0)
        p.update_quota(remaining_pct=16.0, sampled_epoch=self.clock(), account_alias="acct-33333333")
        st = p.status()
        self.assertEqual(st["generation"], 2)
        self.assertEqual(st["effective_cap"], 4)

    def test_dynamic_lead_line_triggers_early_stop_above_5pct(self) -> None:
        p = self.guard.astra
        # Simulate fast burn rate: 0.25%/s across 4 samples
        rem = 40.0
        for _ in range(5):
            p.update_quota(remaining_pct=rem, sampled_epoch=self.clock(), account_alias="acct-burn0001")
            self.clock.advance(10.0)
            rem -= 2.5

        # Acquire 2 in-flight requests to contribute inflight_est_pct
        self.assertTrue(p.acquire(request_id="b-1", owner_id="ob-1")["granted"])
        self.assertTrue(p.acquire(request_id="b-2", owner_id="ob-2")["granted"])

        # Lead = 0.25 * (30 + 15 + 15) * 1.25 + 1.0 = 19.75% (cold start delays/switch/drain)
        p.update_quota(remaining_pct=18.0, sampled_epoch=self.clock(), account_alias="acct-burn0001")
        st = p.status()
        self.assertFalse(st["lead_line"]["lead_pct"] <= 5.0)
        self.assertGreaterEqual(st["lead_line"]["lead_pct"], 18.0)
        self.assertTrue(st["lead_stop_active"])
        self.assertTrue(st["switch_recommended"])
        self.assertEqual(st["effective_cap"], 0)
        self.assertIn("dynamic_lead_line_reached", st["reasons"])

        # New 3rd request must queue while existing 2 drain
        r3 = p.acquire(request_id="b-3", owner_id="ob-3")
        self.assertFalse(r3["granted"])
        self.assertEqual(r3["status"], "queued")

    def test_burn_rate_uses_value_hold_span_not_snapshot_rewrite_gap(self) -> None:
        p = self.guard.neon
        # Snapshot writers re-emit the unchanged quota value every few seconds,
        # while the value itself only changes on a ~60s quota refresh.
        rem = 40.0
        p.update_quota(remaining_pct=rem, sampled_epoch=self.clock(), account_alias="acct-burn0002")
        for i in range(60):
            self.clock.advance(3.0)
            if i % 20 == 19:
                rem -= 2.0
            p.update_quota(remaining_pct=rem, sampled_epoch=self.clock(), account_alias="acct-burn0002")

        st = p.status()
        # True burn is 2.0%/60s = 0.0333%/s. The old sampler divided by the ~3s
        # rewrite gap and recorded 0.667%/s, pushing the lead line to ~25%.
        self.assertLess(st["lead_line"]["burn_p95_pct_per_s"], 0.05)
        self.assertEqual(st["lead_line"]["lead_pct"], 5.0)
        self.assertFalse(st["lead_stop_active"])
        self.assertEqual(st["effective_cap"], 4)

    def test_cold_start_stale_invalid_and_corrupted_fail_safe(self) -> None:
        p = self.guard.neon
        # Cold start with no quota -> fail-closed 0
        st0 = p.status()
        self.assertEqual(st0["effective_cap"], 0)
        self.assertIn("quota_missing", st0["reasons"])
        self.assertTrue(st0["lead_line"]["cold_start_priors_active"])

        # Invalid NaN/out-of-range quota
        p.update_quota(remaining_pct=150.0, sampled_epoch=self.clock(), account_alias="acct-44444444")
        self.assertEqual(p.status()["effective_cap"], 0)

        # Fresh quota works, then becomes stale
        p.update_quota(remaining_pct=40.0, sampled_epoch=self.clock(), account_alias="acct-44444444")
        self.assertEqual(p.status()["effective_cap"], 4)
        self.clock.advance(301.0)
        st_stale = p.status()
        self.assertEqual(st_stale["effective_cap"], 0)
        self.assertIn("quota_stale", st_stale["reasons"])

        # Future skew fail-safe
        p.update_quota(remaining_pct=40.0, sampled_epoch=self.clock() + 120.0, account_alias="acct-44444444")
        self.assertEqual(p.status()["effective_cap"], 0)
        self.assertIn("quota_future_skew", p.status()["reasons"])

        # External pause fail-safe
        p.update_quota(
            remaining_pct=80.0,
            sampled_epoch=self.clock(),
            account_alias="acct-44444444",
            external_paused=True,
            external_pause_reason="quota_low",
        )
        self.assertEqual(p.status()["effective_cap"], 0)
        self.assertIn("quota_low", p.status()["reasons"])

        # Corrupt state file -> fail-safe 0 without crash
        p.state_path.write_text("{not valid json", encoding="utf-8")
        st_corr = p.status()
        self.assertEqual(st_corr["effective_cap"], 0)
        self.assertIn("state_corrupted", st_corr["reasons"])

    def test_idempotency_heartbeat_ttl_reclaim_and_switch_lock_expiry(self) -> None:
        self._seed_fresh("astra", 60.0, "acct-55555555")
        p = self.guard.astra

        # Duplicate acquire while active
        r1 = p.acquire(request_id="req-dup", owner_id="ow-1", ttl_sec=30.0)
        r1_dup = p.acquire(request_id="req-dup", owner_id="ow-1", ttl_sec=30.0)
        self.assertTrue(r1["granted"])
        self.assertTrue(r1_dup["deduplicated"])
        self.assertEqual(r1_dup["status"], "already_acquired")
        self.assertEqual(r1["lease"]["lease_id"], r1_dup["lease"]["lease_id"])

        # Fill remaining 3 slots and queue 1 with duplicate check
        for i in range(2, 5):
            self.assertTrue(p.acquire(request_id=f"req-{i}", owner_id=f"ow-{i}", ttl_sec=30.0)["granted"])
        q1 = p.acquire(request_id="req-wait", owner_id="ow-w", ttl_sec=30.0, queue_ttl_sec=100.0)
        q1_dup = p.acquire(request_id="req-wait", owner_id="ow-w", ttl_sec=30.0, queue_ttl_sec=100.0)
        self.assertEqual(q1["status"], "queued")
        self.assertEqual(q1_dup["status"], "already_queued")
        self.assertTrue(q1_dup["deduplicated"])

        # Heartbeat keeps req-dup alive while req-2..4 expire at +30s
        self.clock.advance(20.0)
        hb = p.heartbeat(lease_id=r1["lease"]["lease_id"], owner_id="ow-1", ttl_sec=40.0)
        self.assertTrue(hb["ok"])
        self.assertFalse(hb["stale_generation"])

        # Advance past req-2..4 TTL (t+35) -> auto-reclaim frees slots & promotes req-wait
        self.clock.advance(15.0)
        rec = p.reclaim()
        self.assertEqual(rec["reclaimed"]["reclaimed_leases"], 3)
        self.assertEqual(len(rec["promoted"]), 1)
        self.assertEqual(rec["promoted"][0]["request_id"], "req-wait")

        # Release req-dup, then replay req-dup -> already_completed
        p.release(lease_id=r1["lease"]["lease_id"], owner_id="ow-1")
        replay = p.acquire(request_id="req-dup", owner_id="ow-1")
        self.assertFalse(replay["granted"])
        self.assertEqual(replay["status"], "already_completed")
        self.assertTrue(replay["deduplicated"])

        # Expired switch lock gets reclaimed cleanly
        bs = p.begin_switch(owner_id="crashed-sw", reason="test", switch_lock_ttl_sec=20.0)
        self.assertTrue(bs["ok"])
        self.assertEqual(p.status()["effective_cap"], 0)
        self.clock.advance(25.0)
        rec2 = p.reclaim()
        self.assertEqual(rec2["reclaimed"]["switch_lock_expired"], 1)
        self.assertFalse(p.status()["switch_in_progress"])

    def test_atomic_window_handoff_preserves_slot_no_queue_jump(self) -> None:
        self._seed_fresh("neon", 50.0, "acct-66666666")
        p = self.guard.neon
        leases = [p.acquire(request_id=f"w-{i}", owner_id=f"ow-{i}")["lease"] for i in range(4)]
        queued = p.acquire(request_id="w-queued", owner_id="ow-q")
        self.assertEqual(queued["status"], "queued")

        # Atomic handoff of w-0 -> w-0-next; w-queued must NOT steal the slot!
        ho = p.handoff(
            handoff_id="ho-001",
            old_lease_id=leases[0]["lease_id"],
            old_owner_id="ow-0",
            new_request_id="w-0-next",
            new_owner_id="ow-0-next",
            bump_generation=True,
        )
        self.assertTrue(ho["ok"])
        self.assertEqual(ho["status"], "handed_off")
        self.assertEqual(ho["active_lease_count"], 4)
        self.assertEqual(ho["generation"], 2)

        # Idempotent retry of same handoff_id
        ho_dup = p.handoff(
            handoff_id="ho-001",
            old_lease_id=leases[0]["lease_id"],
            old_owner_id="ow-0",
            new_request_id="w-0-next",
            new_owner_id="ow-0-next",
        )
        self.assertTrue(ho_dup["ok"])
        self.assertTrue(ho_dup["deduplicated"])
        self.assertEqual(ho_dup["status"], "already_handed_off")

        st = p.status()
        active_reqs = {x["request_id"] for x in st["active_leases"]}
        self.assertIn("w-0-next", active_reqs)
        self.assertNotIn("w-0", active_reqs)
        self.assertNotIn("w-queued", active_reqs)
        self.assertEqual(st["queue_depth"], 1)

        # Old lease heartbeat flags stale_generation=True
        hb_old = p.heartbeat(lease_id=leases[1]["lease_id"], owner_id="ow-1")
        self.assertTrue(hb_old["ok"])
        self.assertTrue(hb_old["stale_generation"])

        # Replaying old request_id is rejected
        replay = p.acquire(request_id="w-0", owner_id="ow-0")
        self.assertEqual(replay["status"], "already_completed")

    def test_stale_generation_429_ignored_and_classified_backoff(self) -> None:
        self._seed_fresh("neon", 50.0, "acct-old00001")
        p = self.guard.neon
        # Switch to generation 2
        bs = p.begin_switch(owner_id="sw-1", reason="rotate")
        self.assertTrue(bs["ok"])
        self.assertEqual(bs["switch_mechanism"]["mechanism"], "agy-account-follow")
        self.assertFalse(bs["execute_performed"])
        cs = p.complete_switch(owner_id="sw-1", new_account_alias="acct-new00002", new_remaining_pct=65.0)
        self.assertTrue(cs["ok"])
        self.assertEqual(cs["cap"]["generation"], 2)

        # Old-generation 429 must be ignored
        stale_gen = p.record_429(
            request_generation=1,
            error_kind="quota_exhausted",
            message_hint="RESOURCE_EXHAUSTED",
        )
        self.assertFalse(stale_gen["accepted"])
        self.assertEqual(stale_gen["reason"], "stale_generation_429")
        self.assertEqual(p.status()["effective_cap"], 4)

        # Old-alias 429 must be ignored even if generation matches
        stale_alias = p.record_429(
            request_generation=2,
            account_alias="acct-old00001",
            error_kind="quota_exhausted",
        )
        self.assertFalse(stale_alias["accepted"])
        self.assertEqual(stale_alias["reason"], "stale_account_alias_429")

        # Current-gen rate_limit_rpm escalates 10s -> 20s -> honors Retry-After
        r1 = p.record_429(request_generation=2, error_kind="rate_limit", message_hint="too many requests")
        self.assertTrue(r1["accepted"])
        self.assertEqual(r1["classification"]["error_class"], "rate_limit_rpm")
        self.assertEqual(r1["classification"]["backoff_sec"], 10.0)
        self.assertEqual(p.status()["effective_cap"], 0)

        r2 = p.record_429(request_generation=2, error_kind="rate_limit", retry_after_sec=45.0)
        self.assertEqual(r2["classification"]["backoff_sec"], 45.0)
        self.assertTrue(r2["classification"]["retry_after_applied"])

        # After expiry, cap recovers automatically
        self.clock.advance(46.0)
        self.assertEqual(p.status()["effective_cap"], 4)

        # Classification table checks
        self.assertEqual(classify_429(error_kind="quota_exhausted")["backoff_sec"], 300.0)
        self.assertTrue(classify_429(error_kind="quota_exhausted")["switch_recommended"])
        self.assertEqual(classify_429(http_status=503, message_hint="overloaded")["error_class"], "transient_overload")
        self.assertEqual(classify_429(http_status=401, message_hint="invalid_grant")["error_class"], "auth_or_ineligible")
        self.assertEqual(classify_429(message_hint="mystery")["error_class"], "unknown_429")

    def test_switch_recovery_astra_gap_and_abort(self) -> None:
        self._seed_fresh("astra", 60.0, "acct-a1111111")
        p = self.guard.astra
        # Fill 1 active lease, then begin switch
        l0 = p.acquire(request_id="s-0", owner_id="os-0")["lease"]
        bs = p.begin_switch(owner_id="op-1", reason="manual")
        self.assertTrue(bs["ok"])
        self.assertTrue(bs["drain_required"])
        self.assertFalse(bs["switch_mechanism"]["switch_available"])
        self.assertEqual(bs["switch_mechanism"]["gap"], "no_authorized_astra_switcher")

        # Concurrent switcher denied
        bs2 = p.begin_switch(owner_id="op-2", reason="conflict")
        self.assertFalse(bs2["ok"])
        self.assertEqual(bs2["reason"], "switch_already_in_progress")

        # New request queued during switch
        q = p.acquire(request_id="s-wait", owner_id="os-w")
        self.assertEqual(q["status"], "queued")

        # Abort does NOT bump generation
        ab = p.complete_switch(owner_id="op-1", success=False)
        self.assertTrue(ab["ok"])
        self.assertEqual(ab["cap"]["generation"], 1)
        # Release active lease and verify queued s-wait promoted on recovery
        p.release(lease_id=l0["lease_id"], owner_id="os-0")
        st = p.status()
        self.assertTrue(any(x["request_id"] == "s-wait" for x in st["active_leases"]))

    def test_multithreaded_4_plus_4_no_over_admission(self) -> None:
        self._seed_fresh("astra", 80.0, "acct-mt111111")
        self._seed_fresh("neon", 80.0, "acct-mt222222")
        granted = {"astra": [], "neon": []}
        queued = {"astra": [], "neon": []}
        lock = threading.Lock()

        def worker(pool_name: str, idx: int) -> None:
            res = self.guard.pool(pool_name).acquire(
                request_id=f"{pool_name}-{idx}", owner_id=f"thr-{idx}"
            )
            with lock:
                if res["granted"]:
                    granted[pool_name].append(res["lease"]["lease_id"])
                else:
                    queued[pool_name].append(res["status"])

        threads = [
            threading.Thread(target=worker, args=(pn, i))
            for pn in ("astra", "neon")
            for i in range(10)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(granted["astra"]), 4)
        self.assertEqual(len(queued["astra"]), 6)
        self.assertEqual(len(granted["neon"]), 4)
        self.assertEqual(len(queued["neon"]), 6)

    def test_redaction_and_live_snapshot_adapters(self) -> None:
        self.assertTrue(redact_alias("user@example.com").startswith("acct-"))
        self.assertNotIn("@", redact_alias("user@example.com"))
        self.assertEqual(redact_alias("acct-5dcd2137"), "acct-5dcd2137")
        scrubbed = redact_text("err user@example.com Bearer abc.def.ghi sk-1234567890")
        self.assertNotIn("user@example.com", scrubbed)
        self.assertNotIn("abc.def.ghi", scrubbed)
        self.assertNotIn("sk-1234567890", scrubbed)

        neon_file = self.state_root / "neon-snap.json"
        neon_file.write_text(json.dumps({
            "active_acct": "acct-abcd1234",
            "effective_frac": 0.42,
            "sampled_epoch": self.clock(),
            "source": "pool_eval",
        }))
        nq = read_live_neon_quota(neon_file)
        self.assertTrue(nq["ok"])
        self.assertEqual(nq["remaining_pct"], 42.0)

        astra_file = self.state_root / "astra-state.json"
        astra_file.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "acct-raw",
            "account_5h_remaining_pct": 28.5,
            "account_5h_snapshot_ts": self.clock(),
            "account_5h_is_stale": False,
            "account_quota_paused": False,
            "current_active_astra_count": 3,
        }))
        aq = read_live_astra_quota(astra_file)
        self.assertTrue(aq["ok"])
        self.assertEqual(aq["remaining_pct"], 28.5)
        self.assertFalse(aq["external_paused"])
        self.assertEqual(aq["observed_active_astra_windows"], 3)

    def test_astra_quota_after_orca_account_switch_reads_unknown(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        astra_file = self.state_root / "astra-switch-state.json"
        astra_file.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "aaaa1111",
            "account_5h_remaining_pct": 3.0,
            "account_5h_snapshot_ts": self.clock(),
            "account_5h_resets_at": self.clock() + 3600,
            "account_5h_is_stale": False,
            "account_quota_paused": True,
            "account_quota_pause_reason": "quota_low",
        }))
        hint_file = self.state_root / "autoswitch-state.json"
        hint_file.write_text(json.dumps({
            "last_switch_ts": self.clock() + 30.0,
            "last_switch_to": {"id": "id-new", "short": "bbbb2222", "score": 82.0},
        }))
        old_hint = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        try:
            # Missing provenance file falls back gracefully to trusting the hint.
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = hint_file
            aq = read_live_astra_quota(astra_file, now=self.clock())
            self.assertEqual(aq["source"], "orca_account_switch_pending")
            self.assertIsNone(aq["remaining_pct"])
            self.assertIsNone(aq["sampled_epoch"])
            self.assertFalse(aq["external_paused"])
            # Alias stays pinned to the snapshot account (stable across pending<->trusted).
            self.assertEqual(aq["account_alias"], redact_alias("aaaa1111"))
            self.assertTrue(aq["account_alias"].startswith("acct-"))
        finally:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = old_hint

    def test_astra_quota_old_account_snapshot_after_switch_ts_still_pending(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        switch_ts = self.clock()
        astra_file = self.state_root / "astra-late-old-state.json"
        astra_file.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "4a3d8bc8",
            "account_5h_remaining_pct": 2.0,
            "account_5h_snapshot_ts": switch_ts + 208.7,
            "account_5h_resets_at": switch_ts + 3600,
            "account_5h_is_stale": False,
            "account_quota_paused": True,
            "account_quota_pause_reason": "quota_low",
            "current_active_astra_count": 1,
        }))
        hint_file = self.state_root / "autoswitch-late.json"
        hint_file.write_text(json.dumps({
            "last_active_id": "3a1f6e3d-8fbf-4997-aab8-ef0d3076567e",
            "last_switch_ts": switch_ts,
            "last_switch_to": {
                "id": "3a1f6e3d-8fbf-4997-aab8-ef0d3076567e",
                "short": "ed509e15",
                "score": 82.0,
            },
        }))
        prov_file = self.state_root / "prov-match.json"
        prov_file.write_text(json.dumps({
            "owner": "managed",
            "accountId": "3a1f6e3d-8fbf-4997-aab8-ef0d3076567e",
        }))
        old_hint = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        old_prov = dpg.DEFAULT_ORCA_AUTH_PROVENANCE
        try:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = hint_file
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = prov_file
            aq = read_live_astra_quota(astra_file, now=self.clock())
            self.assertEqual(aq["source"], "orca_account_switch_pending")
            self.assertIsNone(aq["remaining_pct"])
            self.assertIsNone(aq["sampled_epoch"])
            self.assertFalse(aq["external_paused"])
            self.assertEqual(aq["account_alias"], redact_alias("4a3d8bc8"))
            self.assertEqual(aq["observed_active_astra_windows"], 1)

            probe_guard = DualPoolGuard(
                state_root=self.state_root / "probe-root",
                policies={"astra": PoolPolicy(cold_start_unknown_cap=1)},
                clock=self.clock,
            )
            upd = probe_guard.astra.update_quota(
                remaining_pct=aq["remaining_pct"],
                sampled_epoch=aq["sampled_epoch"],
                account_alias=aq["account_alias"],
                resets_at=aq["resets_at"],
                source=aq["source"],
                external_paused=aq["external_paused"],
                external_pause_reason=aq["external_pause_reason"],
            )
            self.assertEqual(upd["effective_cap"], 1)
        finally:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = old_hint
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = old_prov

    def test_astra_quota_fresh_healthy_snapshot_trusted_despite_account_label_mismatch(self) -> None:
        """Resumed sessions keep their original creator_account_id, so the monitor
        label can lag the active account. A fresh, healthy snapshot must still be
        trusted instead of deadlocking every codex turn on the probe cap."""
        from agy_follow_lib import dual_pool_guard as dpg

        switch_ts = self.clock()
        astra_file = self.state_root / "astra-fresh-mismatch.json"
        astra_file.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "4a3d8bc8",
            "account_5h_remaining_pct": 91.0,
            "account_5h_snapshot_ts": switch_ts + 1700.0,
            "account_5h_resets_at": switch_ts + 17000.0,
            "account_5h_is_stale": False,
            "account_quota_paused": False,
            "current_active_astra_count": 1,
        }))
        hint_file = self.state_root / "autoswitch-fresh-mismatch.json"
        hint_file.write_text(json.dumps({
            "last_active_id": "3a1f6e3d-8fbf-4997-aab8-ef0d3076567e",
            "last_switch_ts": switch_ts,
            "last_switch_to": {
                "id": "3a1f6e3d-8fbf-4997-aab8-ef0d3076567e",
                "short": "ed509e15",
                "score": 82.0,
            },
        }))
        prov_file = self.state_root / "prov-fresh-mismatch.json"
        prov_file.write_text(json.dumps({
            "owner": "managed",
            "accountId": "3a1f6e3d-8fbf-4997-aab8-ef0d3076567e",
        }))
        old_hint = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        old_prov = dpg.DEFAULT_ORCA_AUTH_PROVENANCE
        try:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = hint_file
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = prov_file
            aq = read_live_astra_quota(astra_file)
            self.assertTrue(aq["ok"])
            self.assertEqual(aq["source"], "codex-usage-monitor")
            self.assertEqual(aq["remaining_pct"], 91.0)
            self.assertFalse(aq["external_paused"])
            self.assertEqual(aq["account_alias"], redact_alias("4a3d8bc8"))

            self.clock.advance(1710.0)
            guard = DualPoolGuard(
                state_root=self.state_root / "fresh-mismatch-root",
                policies={"astra": PoolPolicy(cold_start_unknown_cap=1)},
                clock=self.clock,
            )
            upd = guard.astra.update_quota(
                remaining_pct=aq["remaining_pct"],
                sampled_epoch=aq["sampled_epoch"],
                account_alias=aq["account_alias"],
                resets_at=aq["resets_at"],
                source=aq["source"],
                external_paused=aq["external_paused"],
                external_pause_reason=aq["external_pause_reason"],
            )
            self.assertEqual(upd["effective_cap"], 4)
        finally:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = old_hint
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = old_prov

    def test_astra_quota_monitor_stale_pause_is_not_hard_pause(self) -> None:
        """Monitor marks account_quota_paused with reason=quota_stale after 600s idle.
        That is not a real quota pause: the guard must fall back to its own
        freshness check (probe cap) instead of zeroing the pool forever."""
        from agy_follow_lib import dual_pool_guard as dpg

        astra_file = self.state_root / "astra-monitor-stale.json"
        astra_file.write_text(json.dumps({
            "account_status": "stale",
            "account_short": "4a3d8bc8",
            "account_5h_remaining_pct": 86.0,
            "account_5h_snapshot_ts": self.clock() - 900.0,
            "account_5h_is_stale": True,
            "account_quota_paused": True,
            "account_quota_pause_reason": "quota_stale",
        }))
        aq = read_live_astra_quota(astra_file)
        self.assertEqual(aq["source"], "codex-usage-monitor")
        self.assertEqual(aq["remaining_pct"], 86.0)
        self.assertFalse(aq["external_paused"])
        self.assertTrue(aq["is_stale"])

        guard = DualPoolGuard(
            state_root=self.state_root / "stale-pause-root",
            policies={"astra": PoolPolicy(cold_start_unknown_cap=1, stale_quota_sec=1800.0)},
            clock=self.clock,
        )
        upd = guard.astra.update_quota(
            remaining_pct=aq["remaining_pct"],
            sampled_epoch=aq["sampled_epoch"],
            account_alias=aq["account_alias"],
            resets_at=aq["resets_at"],
            source=aq["source"],
            external_paused=aq["external_paused"],
            external_pause_reason=aq["external_pause_reason"],
        )
        # 900s old but within the 1800s stale window -> still trusted (cap 4).
        self.assertEqual(upd["effective_cap"], 4)

    def test_astra_stale_status_with_real_pause_reason_is_still_paused(self) -> None:
        """B3: only a staleness-only pause is exempt; a real pause reason wins."""
        astra_file = self.state_root / "astra-stale-real-pause.json"
        astra_file.write_text(json.dumps({
            "account_status": "stale",
            "account_short": "4a3d8bc8",
            "account_5h_remaining_pct": 86.0,
            "account_5h_snapshot_ts": self.clock() - 900.0,
            "account_5h_is_stale": True,
            "account_quota_paused": True,
            "account_quota_pause_reason": "quota_low",
        }))
        aq = read_live_astra_quota(astra_file)
        self.assertTrue(aq["external_paused"])
        self.assertEqual(aq["external_pause_reason"], "quota_low")

    def test_lead_line_does_not_explode_while_idle(self) -> None:
        """B4: an old snapshot with no turns in flight must not zero the cap."""
        from agy_follow_lib import dual_pool_guard as dpg

        guard = DualPoolGuard(
            state_root=self.state_root / "idle-lead-root",
            policies={"astra": PoolPolicy(stale_quota_sec=1800.0, cold_start_unknown_cap=1)},
            clock=self.clock,
        )
        # Snapshot 900s old, 20% remaining, nothing in flight.
        upd = guard.astra.update_quota(
            remaining_pct=20.0,
            sampled_epoch=self.clock() - 900.0,
            account_alias="acct-aaaa1111",
        )
        self.assertEqual(upd["lead_line"]["lead_pct"], 5.0)
        self.assertEqual(upd["effective_cap"], 4)

    def test_create_false_is_strictly_readonly(self) -> None:
        """B6: create=False must not mkdir/chmod/create lock files or audit."""
        from agy_follow_lib import dual_pool_guard as dpg

        missing = self.state_root / "does-not-exist"
        DualPoolGuard(state_root=missing, create=False).status_all(readonly=True)
        self.assertFalse(missing.exists())

        existing = self.state_root / "perm-root"
        existing.mkdir(mode=0o750)
        os.chmod(existing, 0o750)
        before = oct(existing.stat().st_mode & 0o777)
        before_entries = sorted(p.name for p in existing.iterdir())
        DualPoolGuard(state_root=existing, create=False).status_all(readonly=True)
        self.assertEqual(oct(existing.stat().st_mode & 0o777), before)
        self.assertEqual(sorted(p.name for p in existing.iterdir()), before_entries)

    def test_astra_mismatch_pause_after_grace_is_hard_pause(self) -> None:
        """B2: beyond the post-switch grace window a mismatched low/paused snapshot
        must keep its hard-pause signal (no permanent probe allowance)."""
        from agy_follow_lib import dual_pool_guard as dpg

        switch_ts = self.clock() - 2000.0
        astra_file = self.state_root / "astra-late-mismatch.json"
        astra_file.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "4a3d8bc8",
            "account_5h_remaining_pct": 3.0,
            "account_5h_snapshot_ts": self.clock() - 10.0,
            "account_5h_resets_at": self.clock() + 3600,
            "account_5h_is_stale": False,
            "account_quota_paused": True,
            "account_quota_pause_reason": "quota_low",
        }))
        hint_file = self.state_root / "autoswitch-late-mismatch.json"
        hint_file.write_text(json.dumps({
            "last_active_id": "id-new",
            "last_switch_ts": switch_ts,
            "last_switch_to": {"id": "id-new", "short": "ed509e15", "score": 82.0},
        }))
        old_hint = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        old_prov = dpg.DEFAULT_ORCA_AUTH_PROVENANCE
        try:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = hint_file
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = self.state_root / "no-prov.json"
            aq = read_live_astra_quota(astra_file)
            self.assertEqual(aq["source"], "codex-usage-monitor")
            self.assertTrue(aq["external_paused"])
            self.assertEqual(aq["external_pause_reason"], "quota_low")
        finally:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = old_hint
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = old_prov

    def test_lead_line_bounded_after_repeated_old_snapshots(self) -> None:
        """B4: repeated syncs of an old snapshot must not accumulate large delays."""
        guard = DualPoolGuard(
            state_root=self.state_root / "repeat-old-root",
            policies={"astra": PoolPolicy(stale_quota_sec=1800.0, cold_start_unknown_cap=1)},
            clock=self.clock,
        )
        upd = None
        for i in range(5):
            upd = guard.astra.update_quota(
                remaining_pct=20.0,
                sampled_epoch=self.clock() - 900.0 + i,
                account_alias="acct-aaaa1111",
            )
            self.clock.advance(2.0)
        assert upd is not None
        self.assertLessEqual(upd["lead_line"]["lead_pct"], 10.0)
        self.assertEqual(upd["effective_cap"], 4)

    def test_astra_quota_new_account_snapshot_and_same_account_hard_pause(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        switch_ts = self.clock()
        hint_file = self.state_root / "autoswitch-same.json"
        hint_file.write_text(json.dumps({
            "last_active_id": "id-new",
            "last_switch_ts": switch_ts,
            "last_switch_to": {"id": "id-new", "short": "ed509e15", "score": 82.0},
        }))
        prov_file = self.state_root / "prov-same.json"
        prov_file.write_text(json.dumps({"owner": "managed", "accountId": "id-new"}))
        astra_file = self.state_root / "astra-new.json"
        astra_file.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "ed509e15",
            "account_5h_remaining_pct": 82.0,
            "account_5h_snapshot_ts": switch_ts + 25.0,
            "account_5h_is_stale": False,
            "account_quota_paused": False,
        }))
        old_hint = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        old_prov = dpg.DEFAULT_ORCA_AUTH_PROVENANCE
        try:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = hint_file
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = prov_file
            aq = read_live_astra_quota(astra_file)
            self.assertTrue(aq["ok"])
            self.assertEqual(aq["source"], "codex-usage-monitor")
            self.assertEqual(aq["remaining_pct"], 82.0)
            self.assertFalse(aq["external_paused"])
            self.assertEqual(aq["account_alias"], redact_alias("ed509e15"))

            # Same active account hitting quota_low keeps hard-pause contract intact.
            astra_file.write_text(json.dumps({
                "account_status": "ok",
                "account_short": "ed509e15",
                "account_5h_remaining_pct": 3.0,
                "account_5h_snapshot_ts": switch_ts + 60.0,
                "account_5h_is_stale": False,
                "account_quota_paused": True,
                "account_quota_pause_reason": "quota_low",
            }))
            aq_paused = read_live_astra_quota(astra_file)
            self.assertTrue(aq_paused["ok"])
            self.assertEqual(aq_paused["source"], "codex-usage-monitor")
            self.assertTrue(aq_paused["external_paused"])
            self.assertEqual(aq_paused["external_pause_reason"], "quota_low")
        finally:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = old_hint
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = old_prov

    def test_astra_quota_ignores_stale_hint_on_provenance_or_active_id_mismatch(self) -> None:
        from agy_follow_lib import dual_pool_guard as dpg

        switch_ts = self.clock()
        astra_file = self.state_root / "astra-prov-mismatch.json"
        astra_file.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "4a3d8bc8",
            "account_5h_remaining_pct": 64.0,
            "account_5h_snapshot_ts": switch_ts + 10.0,
            "account_5h_is_stale": False,
            "account_quota_paused": False,
        }))
        hint_file = self.state_root / "autoswitch-mismatch.json"
        hint_file.write_text(json.dumps({
            "last_active_id": "id-stale-hint",
            "last_switch_ts": switch_ts,
            "last_switch_to": {"id": "id-stale-hint", "short": "ed509e15", "score": 82.0},
        }))
        prov_file = self.state_root / "prov-mismatch.json"
        prov_file.write_text(json.dumps({
            "owner": "managed",
            "accountId": "id-manual-switch-back",
        }))
        old_hint = dpg.DEFAULT_ORCA_AUTOSWITCH_STATE
        old_prov = dpg.DEFAULT_ORCA_AUTH_PROVENANCE
        try:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = hint_file
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = prov_file
            aq = read_live_astra_quota(astra_file)
            self.assertTrue(aq["ok"])
            self.assertEqual(aq["source"], "codex-usage-monitor")
            self.assertEqual(aq["remaining_pct"], 64.0)
            self.assertEqual(aq["account_alias"], redact_alias("4a3d8bc8"))

            # Autoswitch state with divergent last_active_id vs last_switch_to.id invalidates hint.
            hint_file.write_text(json.dumps({
                "last_active_id": "id-other-active",
                "last_switch_ts": switch_ts,
                "last_switch_to": {"id": "id-stale-hint", "short": "ed509e15", "score": 82.0},
            }))
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = self.state_root / "no-such-auth-provenance.json"
            aq_div = read_live_astra_quota(astra_file)
            self.assertTrue(aq_div["ok"])
            self.assertEqual(aq_div["source"], "codex-usage-monitor")
            self.assertEqual(aq_div["remaining_pct"], 64.0)
        finally:
            dpg.DEFAULT_ORCA_AUTOSWITCH_STATE = old_hint
            dpg.DEFAULT_ORCA_AUTH_PROVENANCE = old_prov


    def _seed_live_clock_pools(self, state_root: Path, rem_pct: float = 50.0) -> None:
        g = DualPoolGuard(state_root=state_root)
        now = time.time()
        g.pool("neon").update_quota(remaining_pct=rem_pct, sampled_epoch=now, account_alias="acct-proc-n1", source="test")
        g.pool("astra").update_quota(remaining_pct=rem_pct, sampled_epoch=now, account_alias="acct-proc-a1", source="test")

    def test_run_cli_concurrent_4_plus_4_and_fifo_queue_independent_processes(self) -> None:
        import subprocess
        import sys

        cli = str(Path(__file__).resolve().parent.parent / "scripts" / "pool-guard")
        state_root = self.state_root / "mp_run"
        self._seed_live_clock_pools(state_root, rem_pct=50.0)
        events_dir = self.state_root / "mp_events"
        events_dir.mkdir(parents=True, exist_ok=True)
        reports_dir = self.state_root / "mp_reports"
        reports_dir.mkdir(parents=True, exist_ok=True)

        worker_code = (
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "ev, pool, idx, dur = Path(sys.argv[1]), sys.argv[2], sys.argv[3], float(sys.argv[4])\n"
            "t0 = time.time()\n"
            "time.sleep(dur)\n"
            "t1 = time.time()\n"
            "(ev / (pool + '-' + idx + '.json')).write_text(json.dumps({\n"
            "    'pool': pool, 'idx': idx, 'start': t0, 'end': t1,\n"
            "    'guard_pool': os.environ.get('POOL_GUARD_POOL'),\n"
            "    'gen': os.environ.get('POOL_GUARD_GENERATION'),\n"
            "}))\n"
        )

        procs = []
        for pool in ("neon", "astra"):
            for i in range(6):
                rp = reports_dir / f"{pool}-{i}.json"
                p = subprocess.Popen(
                    [
                        sys.executable, cli, "--state-dir", str(state_root),
                        "run", "--pool", pool,
                        "--request-id", f"{pool}-req-{i}",
                        "--owner-id", f"{pool}-own-{i}",
                        "--wait-timeout", "15",
                        "--poll-interval", "0.05",
                        "--heartbeat-interval", "0.2",
                        "--no-sync-live",
                        "--report-json", str(rp),
                        "--",
                        sys.executable, "-c", worker_code, str(events_dir), pool, str(i), "0.35",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                procs.append((pool, i, p, rp))

        for pool, i, p, rp in procs:
            out, err = p.communicate(timeout=25)
            self.assertEqual(p.returncode, 0, msg=f"{pool}-{i} failed rc={p.returncode} err={err}")
            rep = json.loads(rp.read_text(encoding="utf-8"))
            self.assertTrue(rep["ok"])
            self.assertTrue(rep["released"])
            self.assertEqual(rep["pool"], pool)

        # Compute peak concurrency per pool and combined from overlapping intervals
        def peak_concurrency(intervals):
            pts = []
            for s, e in intervals:
                pts.append((s, 1))
                pts.append((e, -1))
            pts.sort(key=lambda x: (x[0], x[1]))
            cur = peak = 0
            for _, d in pts:
                cur += d
                if cur > peak:
                    peak = cur
            return peak

        per_pool_iv = {"neon": [], "astra": []}
        queued_counts = {"neon": 0, "astra": 0}
        for pool, i, _, rp in procs:
            ev = json.loads((events_dir / f"{pool}-{i}.json").read_text(encoding="utf-8"))
            self.assertEqual(ev["guard_pool"], pool)
            self.assertEqual(ev["gen"], "1")
            per_pool_iv[pool].append((ev["start"], ev["end"]))
            rep = json.loads(rp.read_text(encoding="utf-8"))
            if rep["was_queued"]:
                queued_counts[pool] += 1

        neon_peak = peak_concurrency(per_pool_iv["neon"])
        astra_peak = peak_concurrency(per_pool_iv["astra"])
        combined_peak = peak_concurrency(per_pool_iv["neon"] + per_pool_iv["astra"])
        self.assertEqual(neon_peak, 4, msg=f"expected neon peak 4, got {neon_peak}")
        self.assertEqual(astra_peak, 4, msg=f"expected astra peak 4, got {astra_peak}")
        self.assertGreaterEqual(combined_peak, 5, msg=f"pools must run concurrently, combined peak={combined_peak}")
        self.assertGreaterEqual(queued_counts["neon"], 2)
        self.assertGreaterEqual(queued_counts["astra"], 2)

        final = DualPoolGuard(state_root=state_root).status_all(readonly=True)
        for pool in ("neon", "astra"):
            self.assertEqual(final["pools"][pool]["active_lease_count"], 0)
            self.assertEqual(final["pools"][pool]["queue_depth"], 0)

    def test_run_cli_heartbeat_and_child_exit_propagation_and_release(self) -> None:
        import subprocess
        import sys

        cli = str(Path(__file__).resolve().parent.parent / "scripts" / "pool-guard")
        state_root = self.state_root / "mp_hb"
        self._seed_live_clock_pools(state_root, rem_pct=45.0)
        rp = self.state_root / "hb_report.json"

        res = subprocess.run(
            [
                sys.executable, cli, "--state-dir", str(state_root),
                "run", "--pool", "neon",
                "--request-id", "hb-req-1",
                "--owner-id", "hb-own-1",
                "--ttl", "10",
                "--heartbeat-interval", "0.12",
                "--no-sync-live",
                "--report-json", str(rp),
                "--",
                sys.executable, "-c", "import os, sys, time; assert os.environ.get('POOL_GUARD_LEASE_ID'); time.sleep(0.55); sys.exit(7)",
            ],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 7)
        rep = json.loads(rp.read_text(encoding="utf-8"))
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["child_exit_code"], 7)
        self.assertEqual(rep["outcome"], "exit_7")
        self.assertTrue(rep["released"])
        self.assertGreaterEqual(rep["heartbeats_sent"], 2)
        self.assertEqual(rep["heartbeat_failures"], 0)
        self.assertEqual(DualPoolGuard(state_root=state_root).pool("neon").status()["active_lease_count"], 0)

    def test_run_cli_sigterm_forwards_and_releases_lease(self) -> None:
        import signal
        import subprocess
        import sys

        cli = str(Path(__file__).resolve().parent.parent / "scripts" / "pool-guard")
        state_root = self.state_root / "mp_sig"
        self._seed_live_clock_pools(state_root, rem_pct=45.0)
        rp = self.state_root / "sig_report.json"
        ready = self.state_root / "sig_ready"

        proc = subprocess.Popen(
            [
                sys.executable, cli, "--state-dir", str(state_root),
                "run", "--pool", "astra",
                "--request-id", "sig-req-1",
                "--owner-id", "sig-own-1",
                "--heartbeat-interval", "0.2",
                "--no-sync-live",
                "--report-json", str(rp),
                "--",
                sys.executable, "-c",
                f"import pathlib, time; pathlib.Path({str(ready)!r}).write_text('1'); time.sleep(30)",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 5.0
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready.exists(), "child did not start")
        self.assertEqual(DualPoolGuard(state_root=state_root).pool("astra").status()["active_lease_count"], 1)

        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=8)
        self.assertIn(proc.returncode, (128 + signal.SIGTERM, 143))
        rep = json.loads(rp.read_text(encoding="utf-8"))
        self.assertTrue(rep["released"])
        self.assertEqual(DualPoolGuard(state_root=state_root).pool("astra").status()["active_lease_count"], 0)
        self.assertEqual(DualPoolGuard(state_root=state_root).pool("astra").status()["queue_depth"], 0)

    def test_run_cli_wait_timeout_cancels_cleanly_and_unknown_quota_fail_closed(self) -> None:
        import subprocess
        import sys

        cli = str(Path(__file__).resolve().parent.parent / "scripts" / "pool-guard")
        state_root = self.state_root / "mp_to"
        self._seed_live_clock_pools(state_root, rem_pct=45.0)
        g = DualPoolGuard(state_root=state_root)
        for i in range(4):
            r = g.pool("neon").acquire(request_id=f"fill-{i}", owner_id="filler")
            self.assertTrue(r["granted"])

        marker = self.state_root / "should_not_exist"
        res = subprocess.run(
            [
                sys.executable, cli, "--state-dir", str(state_root),
                "run", "--pool", "neon",
                "--request-id", "to-req-1",
                "--owner-id", "to-own-1",
                "--wait-timeout", "0.35",
                "--poll-interval", "0.05",
                "--no-sync-live",
                "--",
                sys.executable, "-c", f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')",
            ],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(res.returncode, 124)
        self.assertFalse(marker.exists())
        st = g.pool("neon").status()
        self.assertEqual(st["queue_depth"], 0)
        self.assertEqual(st["active_lease_count"], 4)

        # Fresh empty state root without quota -> fail-closed (cap=0), times out with 124, child never runs
        empty_root = self.state_root / "mp_empty"
        res2 = subprocess.run(
            [
                sys.executable, cli, "--state-dir", str(empty_root),
                "run", "--pool", "neon",
                "--wait-timeout", "0.25",
                "--poll-interval", "0.05",
                "--no-sync-live",
                "--",
                sys.executable, "-c", f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran2')",
            ],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(res2.returncode, 124)
        self.assertFalse(marker.exists())
        self.assertEqual(DualPoolGuard(state_root=empty_root).pool("neon").status()["queue_depth"], 0)

    def test_sync_pool_live_readonly_isolation_and_cancel_or_release_race(self) -> None:
        state_root = self.state_root / "iso_race"
        g = DualPoolGuard(state_root=state_root)
        # Seed neon only, verify cancel_or_release_wait releases a promoted raced lease cleanly
        g.pool("neon").update_quota(remaining_pct=50.0, sampled_epoch=self.clock(), account_alias="acct-n1", now=self.clock())
        for i in range(4):
            self.assertTrue(g.pool("neon").acquire(request_id=f"f-{i}", owner_id="w", now=self.clock())["granted"])
        q = g.pool("neon").acquire(request_id="race-req", owner_id="race-own", now=self.clock())
        self.assertFalse(q["granted"])
        # Release one slot -> race-req gets promoted into active_leases
        g.pool("neon").release(lease_id=g.pool("neon").status(now=self.clock())["active_leases"][0]["lease_id"], owner_id="w", now=self.clock())
        self.assertEqual(g.pool("neon").status(now=self.clock())["active_lease_count"], 4)
        # Now timeout handler calls cancel_or_release_wait -> must release the raced lease!
        cr = g.pool("neon").cancel_or_release_wait(request_id="race-req", owner_id="race-own", outcome="wait_timeout", now=self.clock())
        self.assertTrue(cr["ok"])
        self.assertEqual(cr["action"], "released_raced_lease")
        self.assertEqual(g.pool("neon").status(now=self.clock())["active_lease_count"], 3)
        # Astra directory untouched
        self.assertFalse((state_root / "astra" / "state.json").exists())


if __name__ == "__main__":
    unittest.main()
