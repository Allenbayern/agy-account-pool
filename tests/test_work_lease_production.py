# -*- coding: utf-8 -*-
"""Production unit & isolation tests for agy_follow_lib.work_lease (Pkg-A, I1-I9)."""

from __future__ import annotations

import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
import pathlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from agy_follow_lib import (  # noqa: E402
    config,
    cooldown_policy,
    daemon_loop,
    engine,
    quota_probe,
    switch_decision,
    switcher,
    work_lease,
)


def _make_jwt(email: str) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode("ascii").rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"email": email}).encode("utf-8")).decode("ascii").rstrip("=")
    return "%s.%s.sig" % (hdr, pay)


def _acct(aid: str, email: str, gem_pct: int = 90, now: int = 1800000000) -> dict:
    reset_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + 14400))
    return {
        "id": aid,
        "email": email,
        "disabled": False,
        "proxy_disabled": False,
        "token": {
            "access_token": "SYNTH_SECRET_access_" + aid,
            "refresh_token": "SYNTH_SECRET_refresh_" + aid,
            "id_token": _make_jwt(email),
            "expiry_timestamp": now + 3600,
            "email": email,
        },
        "quota": {
            "is_forbidden": False,
            "last_updated": now - 10,
            "models": [
                {"name": "gemini-3.1-pro-high", "percentage": gem_pct, "reset_time": reset_iso},
                {"name": "gemini-3-flash", "percentage": gem_pct, "reset_time": reset_iso},
                {"name": "claude-sonnet-4-6", "percentage": 80, "reset_time": reset_iso},
            ],
        },
    }


class FakeClock:
    def __init__(self, wall_ts: float = 1800000000.0, mono_ts: float = 1000.0) -> None:
        self.wall_ts = wall_ts
        self.mono_ts = mono_ts

    def wall(self) -> float:
        return self.wall_ts

    def mono(self) -> float:
        return self.mono_ts


class FakeCgroupProbe(work_lease.CgroupV2LivenessProbe):
    """Deterministic cgroup v2 + /proc probe backed by an in-sandbox fake cgroup tree."""

    def __init__(self, cgroup_root: Path) -> None:
        super().__init__(cgroup_root=cgroup_root)
        self.boot_id = "11111111-2222-3333-4444-555555555555"
        self.procs: dict[int, work_lease.ProcStatInfo] = {}
        self.proc_cgroups: dict[int, str] = {}
        self.pgid_alive_override: dict[int, str] = {}
        self.read_events_error: Exception | None = None
        self.read_procs_error: Exception | None = None
        self.root_live: bool = True

    def read_boot_id(self) -> str | None:
        return self.boot_id

    def is_cgroup2_root_live(self) -> bool:
        return self.root_live

    def read_proc_stat(self, pid: int) -> work_lease.ProcStatInfo | None:
        return self.procs.get(pid)

    def read_proc_cgroup_v2(self, pid: int) -> str | None:
        return self.proc_cgroups.get(pid)

    def read_cgroup_events_raw(self, cg_dir: Path) -> str:
        if self.read_events_error is not None:
            raise self.read_events_error
        return super().read_cgroup_events_raw(cg_dir)

    def read_cgroup_procs_raw(self, cg_dir: Path) -> str:
        if self.read_procs_error is not None:
            raise self.read_procs_error
        return super().read_cgroup_procs_raw(cg_dir)

    def _scan_pgid_once(self, pgid: int):
        live = [st for st in self.procs.values() if st.pgrp == pgid and st.state != "Z"]
        zomb = [st for st in self.procs.values() if st.pgrp == pgid and st.state == "Z"]
        return live, zomb

    def killpg_probe(self, pgid: int) -> str:
        if pgid in self.pgid_alive_override:
            return self.pgid_alive_override[pgid]
        live, _ = self._scan_pgid_once(pgid)
        return "ALIVE" if live else "ESRCH"


class WorkLeaseSandboxMixin:
    def _setup_sandbox(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="wl_prod_test_"))
        self.home = self._tmp / "home"
        self.tools = self._tmp / "tools"
        self.gemini = self._tmp / "gemini"
        self.cg_root = self._tmp / "sys_fs_cgroup"
        (self.home).mkdir(parents=True)
        (self.tools / "accounts").mkdir(parents=True)
        (self.gemini / "antigravity").mkdir(parents=True)
        (self.gemini / "antigravity-cli" / "log").mkdir(parents=True)
        (self.cg_root / "user.slice" / "app.slice" / "ruoyu-wl-t1.scope").mkdir(parents=True)

        self.scope_rel = "/user.slice/app.slice/ruoyu-wl-t1.scope"
        self.scope_dir = self.cg_root / "user.slice" / "app.slice" / "ruoyu-wl-t1.scope"
        (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")

        self.env_patcher = patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "AGY_FOLLOW_TOOLS_DIR": str(self.tools),
                "AGY_FOLLOW_GEMINI_DIR": str(self.gemini),
                "AGY_STATE_PATH": str(self._tmp / "state.json"),
                "AGY_LOCK_PATH": str(self._tmp / "follow.lock"),
                "AGY_FOLLOW_LOG_PATH": str(self._tmp / "follow.log"),
                "AGY_FOLLOW_CONFIG": str(self._tmp / "config.json"),
                "AGY_WORK_LEASE_PATH": str(self._tmp / "work_lease.json"),
                "AGY_AT_BIN": str(self._tmp / "nonexistent-at"),
                "AGY_DESKTOP_LS_LOG": str(self._tmp / "desktop.log"),
                "AGY_CLI_LOG_DIR": str(self.gemini / "antigravity-cli" / "log"),
                "AGY_NO_NOTIFY": "1",
                "AGY_ACP_RELOAD_BIN": str(self._tmp / "nonexistent-reload"),
                "AGY_WORK_LEASE_ENABLED": "1",
            },
            clear=False,
        )
        self.env_patcher.start()

        self.a1_low = _acct("a1", "alpha-one@example.invalid", gem_pct=5)
        self.a1_ok = _acct("a1", "alpha-one@example.invalid", gem_pct=90)
        self.a2_ok = _acct("a2", "beta-two@example.invalid", gem_pct=95)
        self._seed_accounts([self.a1_low, self.a2_ok], desktop_acct=self.a1_low, cli_acct=self.a1_low)

        self.clock = FakeClock()
        self.probe = FakeCgroupProbe(self.cg_root)
        self.probe.procs[101] = work_lease.ProcStatInfo(pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000)
        self.probe.proc_cgroups[101] = self.scope_rel
        self.mgr = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe)
        self.prev_mgr = work_lease.set_work_lease_manager_for_test(self.mgr)

    def _teardown_sandbox(self) -> None:
        work_lease.set_work_lease_manager_for_test(self.prev_mgr)
        self.env_patcher.stop()
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _seed_accounts(self, accts: list[dict], desktop_acct: dict, cli_acct: dict, state: dict | None = None) -> None:
        for a in accts:
            config.atomic_write_json(str(self.tools / "accounts" / f"{a['id']}.json"), a)
        config.atomic_write_json(
            str(self.tools / "accounts.json"),
            {
                "current_account_id": desktop_acct["id"],
                "current_classic_account_id": desktop_acct["id"],
                "current_agy_account_id": cli_acct["id"],
                "current_target_ide": "classic",
            },
        )
        switcher.sync_cli_only(cli_acct, no_reload=True, sync_cursor_flag=False, force=True)
        config.atomic_write_json(str(self._tmp / "state.json"), state or {})

    def _cred_digest(self) -> str:
        paths = config.get_paths()
        h = hashlib.sha256()
        for k in ("OAUTH_CREDS", "GOOGLE_ACCOUNTS", "CLI_TOKEN", "JETSKI_TOKEN", "ANTIGRAVITY_TOKEN"):
            p = Path(paths[k])
            h.update(p.name.encode("utf-8") + b"\x00")
            h.update(p.read_bytes() if p.exists() else b"<MISSING>")
            h.update(b"\n")
        return h.hexdigest()

    def _set_scope_empty(self) -> None:
        (self.scope_dir / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="utf-8")
        (self.scope_dir / "cgroup.procs").write_text("", encoding="utf-8")
        self.probe.procs.clear()


class TestWorkLeaseProduction(WorkLeaseSandboxMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._setup_sandbox()

    def tearDown(self) -> None:
        self._teardown_sandbox()

    def test_default_disabled_equivalence_and_toggle_off_no_bypass(self) -> None:
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            self.assertFalse(config.is_work_lease_enabled())
            res = self.mgr.acquire("t-off", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
            self.assertFalse(res["ok"])
            self.assertEqual(res["rc"], 6)
            self.assertEqual(res["reason"], "work_lease_disabled")
            self.assertFalse(Path(config.get_paths()["WORK_LEASE_PATH"]).exists())

            st = quota_probe.probe_pool_status(types.SimpleNamespace(group="gemini", threshold=0.15, cli_only=True, mode="pool"))
            self.assertIn("work_lease", st)
            self.assertFalse(st["work_lease"]["enabled"])
            self.assertEqual(st["work_lease"]["state"], "NONE")

        # Now acquire while enabled, then hot-toggle OFF while cgroup is populated -> MUST NOT bypass!
        acq = self.mgr.acquire("t-hot", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        before_sha = self._cred_digest()
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            gate = work_lease.gate_switch_locked("daemon:evaluate_pool_once")
            self.assertFalse(gate["allowed"])
            self.assertEqual(gate["lease_state"], "DRAINING")
            self.assertEqual(gate["drain_reason"], "feature_toggle_disabled")
            res_eval = switch_decision.evaluate_pool_once(
                types.SimpleNamespace(
                    mode="pool", cli_only=True, extra_log=[], stair_thresholds="0.20,0.10,0.05,0.00",
                    burn_through_seconds=7200, threshold=0.15, urgent_threshold=0.05, group="gemini",
                    sync_cursor=True, no_reload=True, no_notify=True, force=False, source=None,
                ),
                config.load_state(),
                now=1800000000,
                dry_run=False,
            )
            self.assertEqual(res_eval["action"], "none")
            self.assertFalse(res_eval["acp_reload_requested"])
            self.assertEqual(self._cred_digest(), before_sha)

            # Once cgroup empties, lease reclaims cleanly to NONE and normal switching resumes
            self._set_scope_empty()
            gate2 = work_lease.gate_switch_locked("daemon:evaluate_pool_once")
            self.assertTrue(gate2["allowed"])
            self.assertEqual(self.mgr.status()["state"], "NONE")

    def test_i1_i2_concurrent_acquire_mutex_and_file_mode(self) -> None:
        results: list[dict] = []
        barrier = threading.Barrier(6)

        def _worker(idx: int) -> None:
            barrier.wait()
            results.append(
                self.mgr.acquire(
                    f"ticket-{idx}",
                    holder_pid=101,
                    holder_pgid=101,
                    expected_scope_unit="ruoyu-wl-t1.scope",
                )
            )

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        wins = [r for r in results if r["ok"]]
        losses = [r for r in results if not r["ok"]]
        self.assertEqual(len(wins), 1)
        self.assertEqual(len(losses), 5)
        for r in losses:
            self.assertEqual(r["rc"], 5)
            self.assertTrue(r["reason"].startswith("lease_busy:"))

        lp = Path(config.get_paths()["WORK_LEASE_PATH"])
        self.assertEqual(lp.stat().st_mode & 0o777, 0o600)

    def test_digest_change_without_lease_rebases_instead_of_quarantine(self) -> None:
        acq = self.mgr.acquire("t-rebase", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        self._set_scope_empty()
        rel = self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
        self.assertTrue(rel["ok"])
        self.assertEqual(self.mgr.status()["state"], "NONE")

        # External credential write while no lease is held (operator / CLI token refresh)
        self._simulate_external_cred_write(self.a2_ok["email"])
        gate = work_lease.gate_switch_locked("daemon:evaluate_pool_once")
        self.assertTrue(gate["allowed"], gate)
        st = self.mgr.status()
        self.assertFalse(st["unmanaged_drift_alert"])
        self.assertEqual(st["state"], "NONE")
        self.assertEqual(st["current_account_alias"], config.account_alias(self.a2_ok["email"]))

    def test_digest_change_with_active_lease_still_quarantines(self) -> None:
        acq = self.mgr.acquire("t-drift", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        self._simulate_external_cred_write(self.a2_ok["email"])
        gate = work_lease.gate_switch_locked("daemon:evaluate_pool_once")
        self.assertFalse(gate["allowed"])
        self.assertEqual(gate["reason"], "work_lease_hold:quarantined")
        self.assertEqual(gate["quarantine_reason"], "external_writer_drift_detected")
        st = self.mgr.status()
        self.assertEqual(st["state"], "QUARANTINED")
        self.assertEqual(st["work_lease"]["quarantine_reason"], "external_writer_drift_detected")

    def test_access_token_rotation_with_active_lease_does_not_quarantine(self) -> None:
        acq = self.mgr.acquire("t-rot", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        paths = config.get_paths()
        for key in ("OAUTH_CREDS", "CLI_TOKEN", "JETSKI_TOKEN", "ANTIGRAVITY_TOKEN"):
            p = Path(paths[key])
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data.get("token"), dict):
                data["token"]["access_token"] = "ROTATED_access"
                data["token"]["expires_in"] = 3599
                data["token"]["expiry"] = "2099-01-01T00:00:00Z"
            else:
                data["access_token"] = "ROTATED_access"
                data["expiry_date"] = 999999
            p.write_text(json.dumps(data), encoding="utf-8")
        st = self.mgr.status()
        self.assertEqual(st["state"], "ACTIVE")
        self.assertEqual(st["work_lease"]["state"], "ACTIVE")
        gate = work_lease.gate_switch_locked("daemon:evaluate_pool_once")
        self.assertEqual(gate["reason"], "work_lease_hold:active")

    def _simulate_external_cred_write(self, email: str) -> None:
        paths = config.get_paths()
        tok = {
            "token": {
                "access_token": "EXT_access",
                "token_type": "Bearer",
                "refresh_token": "EXT_refresh_" + email,
                "expiry": "2099-01-01T00:00:00Z",
                "expires_in": 3600,
            },
            "auth_method": "consumer",
            "id_token_email": email,
            "id_token": _make_jwt(email),
        }
        for key in ("CLI_TOKEN", "JETSKI_TOKEN", "ANTIGRAVITY_TOKEN"):
            Path(paths[key]).write_text(json.dumps(tok), encoding="utf-8")
        Path(paths["OAUTH_CREDS"]).write_text(
            json.dumps(
                {
                    "access_token": "EXT_access",
                    "refresh_token": "EXT_refresh_" + email,
                    "token_type": "Bearer",
                    "expiry_date": 9999999999,
                    "id_token": _make_jwt(email),
                    "scope": "s",
                }
            ),
            encoding="utf-8",
        )
        Path(paths["GOOGLE_ACCOUNTS"]).write_text(
            json.dumps({"active": email, "old": []}), encoding="utf-8"
        )

    def test_i3_setsid_escape_parent_dead_and_drain_release(self) -> None:
        acq = self.mgr.acquire("t-esc", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])

        # Release while populated -> DRAINING rc=7
        rel1 = self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
        self.assertFalse(rel1["ok"])
        self.assertEqual(rel1["rc"], 7)
        self.assertEqual(rel1["status"], "draining_waiting_scope_empty")

        # Parent dies (PID 101 gone) but setsid grandchild PID 202 remains in cgroup.procs!
        self.probe.procs.pop(101)
        self.probe.procs[202] = work_lease.ProcStatInfo(pid=202, comm="python3", state="S", ppid=1, pgrp=202, session=202, starttime=5100)
        self.probe.proc_cgroups[202] = self.scope_rel
        (self.scope_dir / "cgroup.procs").write_text("202\n", encoding="utf-8")

        st = self.mgr.status()
        self.assertEqual(st["state"], "QUARANTINED")
        self.assertEqual(st["work_lease"]["quarantine_reason"], "holder_dead_cgroup_still_populated")
        gate = work_lease.gate_switch_locked("daemon:evaluate_pool_once")
        self.assertFalse(gate["allowed"])

        # Grandchild exits and cgroup empties -> auto-reclaim to NONE
        self._set_scope_empty()
        st2 = self.mgr.status()
        self.assertEqual(st2["state"], "NONE")
        self.assertIsNone(st2["work_lease"])

    def test_i4_auth_before_reconcile_wrong_token_and_stale_gen_zero_side_effect(self) -> None:
        acq1 = self.mgr.acquire("t-1", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq1["ok"])
        self._set_scope_empty()
        rel1 = self.mgr.release(acq1["lease_id"], acq1["lease_token"], generation=acq1["generation"])
        self.assertTrue(rel1["ok"])

        # Re-populate for generation 2
        (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
        self.probe.procs[101] = work_lease.ProcStatInfo(pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000)
        acq2 = self.mgr.acquire("t-2", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq2["ok"])
        self.assertGreater(acq2["generation"], acq1["generation"])

        # Old worker tries delayed release with old token/gen, or wrong token for gen 2 -> rc=5, zero mutation
        lp_before = Path(config.get_paths()["WORK_LEASE_PATH"]).read_bytes()
        bad_rel = self.mgr.release(acq1["lease_id"], acq1["lease_token"], generation=acq1["generation"])
        self.assertFalse(bad_rel["ok"])
        self.assertEqual(bad_rel["rc"], 5)
        bad_tok = self.mgr.renew(acq2["lease_id"], "wl_tok_wrong_secret", extend_sec=100, generation=acq2["generation"])
        self.assertFalse(bad_tok["ok"])
        self.assertEqual(bad_tok["rc"], 5)
        self.assertEqual(Path(config.get_paths()["WORK_LEASE_PATH"]).read_bytes(), lp_before)

    def test_i5_sticky_quarantines_inode_reuse_probe_errors_and_7_corruptions(self) -> None:
        # 1. Cgroup path reused (inode changed) -> sticky QUARANTINED
        acq = self.mgr.acquire("t-inode", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        new_scope = self.scope_dir.with_name("ruoyu-wl-t1.scope.new")
        new_scope.mkdir(parents=True)
        (new_scope / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="utf-8")
        (new_scope / "cgroup.procs").write_text("", encoding="utf-8")
        shutil.rmtree(self.scope_dir)
        new_scope.rename(self.scope_dir)
        st = self.mgr.status()
        self.assertEqual(st["state"], "QUARANTINED")
        self.assertEqual(st["work_lease"]["quarantine_reason"], "cgroup_path_reused_identity_mismatch")

        # Cannot recover without --confirm-operator
        rec_no = self.mgr.operator_recover(confirm_operator=False)
        self.assertEqual(rec_no["rc"], 2)
        # Empty + dead -> operator_recover succeeds
        self.probe.procs.clear()
        rec_ok = self.mgr.operator_recover(confirm_operator=True, reason="verified_empty")
        self.assertTrue(rec_ok["ok"])
        self.assertEqual(self.mgr.status()["state"], "NONE")

        # 2. Cgroup read errors / contradiction -> sticky QUARANTINED
        for err_kind in ("eacces", "eio", "malformed", "contradiction", "timeout"):
            self.probe.read_events_error = None
            self.probe.read_procs_error = None
            (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
            (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
            self.probe.procs[101] = work_lease.ProcStatInfo(pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000)
            acq_e = self.mgr.acquire(f"t-{err_kind}", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
            self.assertTrue(acq_e["ok"])
            if err_kind == "eacces":
                self.probe.read_events_error = PermissionError("denied")
            elif err_kind == "eio":
                self.probe.read_events_error = OSError(5, "I/O error")
            elif err_kind == "malformed":
                (self.scope_dir / "cgroup.events").write_text("bad_format_no_populated\n", encoding="utf-8")
            elif err_kind == "contradiction":
                (self.scope_dir / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="utf-8")
            elif err_kind == "timeout":
                self.probe.read_events_error = TimeoutError("probe timeout")

            st_e = self.mgr.status()
            self.assertEqual(st_e["state"], "QUARANTINED", msg=err_kind)
            self.probe.read_events_error = None
            self.probe.read_procs_error = None
            self._set_scope_empty()
            self.assertTrue(self.mgr.operator_recover(confirm_operator=True, reason=err_kind)["ok"])

        # 3. 7 state file corruption vectors -> fail-closed QUARANTINED + .bak forensic backup
        lp = Path(config.get_paths()["WORK_LEASE_PATH"])
        valid_store = {
            "schema_version": 1,
            "generation": 1,
            "current_account_alias": "acct",
            "current_account_email_sha256": "abc",
            "credentials_sha256": self._cred_digest(),
            "unmanaged_drift_alert": False,
            "work_lease": None,
        }
        corrupt_payloads = [
            b"",
            b"{invalid json",
            b"[]",
            json.dumps({**valid_store, "checksum_sha256": "0" * 64}).encode("utf-8"),
            json.dumps({**valid_store, "schema_version": 999}).encode("utf-8"),
            json.dumps({
                **valid_store,
                "work_lease": {"lease_id": "x", "generation": 1, "ticket_id": "t", "state": "BOGUS_STATE", "owner_token_sha256": "a", "holder_pid": 1, "holder_pgid": 1},
            }).encode("utf-8"),
            json.dumps({**valid_store, "work_lease": {"lease_id": "x"}}).encode("utf-8"),
        ]
        # Attach valid checksum for vectors 5, 6, 7 so checksum passes and structural validation catches them
        for idx in (4, 5, 6):
            d = json.loads(corrupt_payloads[idx].decode("utf-8"))
            d["checksum_sha256"] = work_lease._compute_state_checksum(d)
            corrupt_payloads[idx] = json.dumps(d).encode("utf-8")

        for idx, raw in enumerate(corrupt_payloads):
            lp.write_bytes(raw)
            gate = work_lease.gate_switch_locked("daemon:evaluate_pool_once")
            self.assertFalse(gate["allowed"], msg=f"corruption vector {idx} must fail-closed")
            self.assertEqual(gate["reason"], "state_corrupted_quarantined")
            self.assertEqual(gate["rc"], 6)
            baks = list(lp.parent.glob("work_lease.json.corrupted.*.bak"))
            self.assertGreaterEqual(len(baks), 1)
            self.assertTrue(self.mgr.operator_recover(confirm_operator=True, reason=f"corrupt_{idx}")["ok"])

    def test_i6_monotonic_clock_immune_to_wall_skew_and_boot_id_reclaim(self) -> None:
        acq = self.mgr.acquire("t-clk", holder_pid=101, holder_pgid=101, ttl_sec=120, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        # Wall clock jumps +36000s forward, monotonic only +5s -> still ACTIVE!
        self.clock.wall_ts += 36000.0
        self.clock.mono_ts += 5.0
        st = self.mgr.status()
        self.assertEqual(st["state"], "ACTIVE")

        # Wall clock jumps -36000s backward, monotonic +200s (> ttl 120s) -> transitions to DRAINING (expired)!
        self.clock.wall_ts -= 72000.0
        self.clock.mono_ts += 200.0
        st2 = self.mgr.status()
        self.assertEqual(st2["state"], "DRAINING")

        # boot_id changed -> safe reclaim to NONE
        self.probe.boot_id = "99999999-8888-7777-6666-555555555555"
        st3 = self.mgr.status()
        self.assertEqual(st3["state"], "NONE")

    def test_i7_argv_secret_hard_reject_stdin_only_and_zero_leak(self) -> None:
        for bad_argv in (
            ["lease", "renew", "--token", "wl_tok_secret123", "--json"],
            ["lease", "release", "--token=wl_tok_secret123", "--json"],
            ["--check", "wl_tok_embedded_leak"],
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = daemon_loop.main(bad_argv)
            self.assertEqual(rc, 2)

        # CLI acquire -> renew via stdin JSON -> release via stdin JSON (empty scope)
        buf_acq = io.StringIO()
        with redirect_stdout(buf_acq):
            rc_acq = daemon_loop.main([
                "lease", "acquire",
                "--ticket-id", "t-cli-1",
                "--holder-pid", "101",
                "--holder-pgid", "101",
                "--expected-scope", "ruoyu-wl-t1.scope",
                "--json",
            ])
        self.assertEqual(rc_acq, 0)
        acq_data = json.loads(buf_acq.getvalue())
        tok = acq_data["lease_token"]
        lid = acq_data["lease_id"]
        gen = acq_data["generation"]

        # Renew without stdin fails with rc=2
        with patch("sys.stdin", io.StringIO("")), redirect_stdout(io.StringIO()):
            self.assertEqual(daemon_loop.main(["lease", "renew", "--lease-id", lid, "--json"]), 2)

        # Renew with stdin JSON succeeds (extend_sec=1200 > default ttl 900)
        buf_ren = io.StringIO()
        stdin_ren = json.dumps({"lease_id": lid, "lease_token": tok, "generation": gen, "extend_sec": 1200})
        with patch("sys.stdin", io.StringIO(stdin_ren)), redirect_stdout(buf_ren):
            rc_ren = daemon_loop.main(["lease", "renew", "--json"])
        self.assertEqual(rc_ren, 0)
        self.assertEqual(json.loads(buf_ren.getvalue())["renew_count"], 1)

        # Check zero plaintext email / token in work_lease.json, follow.log, and status --json
        buf_st = io.StringIO()
        with redirect_stdout(buf_st):
            self.assertEqual(daemon_loop.main(["status", "--cli-only", "--json"]), 0)
        lease_raw = Path(config.get_paths()["WORK_LEASE_PATH"]).read_text(encoding="utf-8")
        log_raw = Path(config.get_paths()["LOG_PATH"]).read_text(encoding="utf-8")
        for forbidden in (tok, "SYNTH_SECRET_access_", "SYNTH_SECRET_refresh_"):
            self.assertNotIn(forbidden, lease_raw)
            self.assertNotIn(forbidden, log_raw)
            self.assertNotIn(forbidden, buf_st.getvalue())
        self.assertNotIn("alpha-one@example.invalid", lease_raw)

        # Empty scope -> release via stdin succeeds
        self._set_scope_empty()
        stdin_rel = json.dumps({"lease_id": lid, "lease_token": tok, "generation": gen})
        with patch("sys.stdin", io.StringIO(stdin_rel)), redirect_stdout(io.StringIO()):
            self.assertEqual(daemon_loop.main(["lease", "release", "--json"]), 0)

    def test_i1_i8_all_8_native_entrypoints_blocked_and_manual_pin_preserved(self) -> None:
        pin_obj = {
            "email": self.a1_low["email"],
            "pinned_at": 1800000000,
            "expires_at": 1800003600,
            "ttl_seconds": 3600,
            "source": "cli",
        }
        self._seed_accounts([self.a1_low, self.a2_ok], desktop_acct=self.a2_ok, cli_acct=self.a1_low, state={"manual_pin": pin_obj})
        acq = self.mgr.acquire("t-8ep", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        before_sha = self._cred_digest()

        def _args(**kw):
            base = dict(
                check=False, apply=True, force=False, watch=False, switch_to=None, rotate=False,
                unpin=False, clear_cooldowns=False, pin_ttl=7200, expected_current="",
                rotate_reason="manual", quarantine_seconds=None, respect_busy=False, force_desktop=False,
                force_preempt=False, mode="pool", source=None, group="gemini", threshold=0.15,
                stair_thresholds="0.20,0.10,0.05,0.00", burn_through_seconds=7200, urgent_threshold=0.05,
                poll_seconds=3.0, quota_poll_seconds=30.0, idle_seconds=60.0, idle_max_wait=300.0,
                sync_cursor=True, no_reload=True, no_notify=True, cli_only=True, extra_log=[],
                jit=False, json=True,
            )
            base.update(kw)
            return types.SimpleNamespace(**base)

        # 1. evaluate_pool_once
        r1 = switch_decision.evaluate_pool_once(_args(), config.load_state(), now=1800000000, dry_run=False)
        self.assertEqual(r1["action"], "none")
        self.assertFalse(r1["acp_reload_requested"])

        # 2 & 3. run_jit (cli_only=True and cli_only=False)
        self.assertEqual(switch_decision.run_jit(_args(jit=True, cli_only=True)), 0)
        self.assertEqual(switch_decision.run_jit(_args(jit=True, cli_only=False)), 0)

        # 4. _evaluate_legacy & main --mode hybrid --apply
        r4, rc4 = switch_decision._evaluate_legacy(_args(mode="hybrid", cli_only=False), config.load_state(), 1800000000, dry_run=False)
        self.assertEqual(rc4, 5)
        self.assertEqual(r4["action"], "none")
        self.assertFalse(r4["acp_reload_requested"])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(daemon_loop.main(["--mode", "hybrid", "--apply", "--no-reload", "--no-notify", "--json"]), 5)

        # 5. _handle_switch_to
        with redirect_stdout(io.StringIO()):
            self.assertEqual(switch_decision._handle_switch_to(_args(switch_to=self.a2_ok["email"])), 5)

        # 6. _handle_rotate already_rotated branch
        with redirect_stdout(io.StringIO()):
            self.assertEqual(switch_decision._handle_rotate(_args(rotate=True, cli_only=False, expected_current=self.a1_low["email"])), 5)

        # 7. _handle_rotate main with --force-preempt -> transitions ACTIVE -> DRAINING, still rc=5
        with redirect_stdout(io.StringIO()):
            self.assertEqual(switch_decision._handle_rotate(_args(rotate=True, force_preempt=True)), 5)
        self.assertEqual(self.mgr.status()["state"], "DRAINING")
        self.assertEqual(self.mgr.status()["work_lease"]["drain_reason"], "manual_preempt_requested")

        # 8. Low-level writers direct
        with self.assertRaises(engine.WorkLeaseBlockedError):
            switcher.sync_cli_only(self.a2_ok, no_reload=True, sync_cursor_flag=True, force=True)
        ok_safe, _ = cooldown_policy._safe_sync_cli_only(self.a2_ok, self.a1_low["email"], no_reload=True, force=True)
        self.assertFalse(ok_safe)
        ok_dual, _ = switcher.switch_desktop_and_cli(self.a2_ok, config.load_state(), "direct", self.a1_low["email"], now=1800000000, cli_only=True, no_reload=True, force=True)
        self.assertFalse(ok_dual)
        self.assertFalse(switcher.sync_cursor(self.a2_ok))

        # Verify credentials & manual_pin completely untouched
        self.assertEqual(self._cred_digest(), before_sha)
        self.assertEqual(config.load_state().get("manual_pin"), pin_obj)

    def test_bystander_toggle_zero_and_unset_never_drain_or_bypass_active_lease(self) -> None:
        acq = self.mgr.acquire("t-byst", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])
        before_sha = self._cred_digest()

        # Bystander managers (JIT / status / acquire) with local toggle=0 or unset MUST NOT drain or bypass
        for env_patch in ({"AGY_WORK_LEASE_ENABLED": "0"}, {"AGY_WORK_LEASE_ENABLED": ""}):
            with patch.dict(os.environ, env_patch):
                bystander = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe)
                gate_jit = bystander.check_switch_allowed_locked("jit:cli_only", trigger_reason="jit")
                gate_low = bystander.check_switch_allowed_locked("low_level:sync_cli_only", trigger_reason="low_level")
                st = bystander.status()
                acq_byst = bystander.acquire("t-b2", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")

                self.assertFalse(gate_jit["allowed"])
                self.assertEqual(gate_jit["lease_state"], "ACTIVE")
                self.assertIsNone(gate_jit["drain_reason"])
                self.assertFalse(gate_low["allowed"])
                self.assertEqual(gate_low["lease_state"], "ACTIVE")
                self.assertEqual(st["state"], "ACTIVE")
                self.assertFalse(acq_byst["ok"])
                self.assertEqual(acq_byst["reason"], "work_lease_disabled")
                self.assertEqual(self._cred_digest(), before_sha)

        # Worker's own renew succeeds
        self.clock.mono_ts += 700.0
        ren = self.mgr.renew(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
        self.assertTrue(ren["ok"])

        # Explicit manual --force-preempt from bystander still drains cleanly
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            bystander_preempt = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe)
            gate_preempt = bystander_preempt.check_switch_allowed_locked("manual:rotate", force_preempt=True)
            self.assertFalse(gate_preempt["allowed"])
            self.assertEqual(gate_preempt["lease_state"], "DRAINING")
            self.assertEqual(gate_preempt["drain_reason"], "manual_preempt_requested")

        # Reclaiming DRAINING lease must NOT set reclaimed_from_active_on_empty=True
        self._set_scope_empty()
        ren_after_drain = self.mgr.renew(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
        self.assertFalse(ren_after_drain["ok"])
        self.assertEqual(ren_after_drain["reason"], "lease_reclaimed")
        self.assertFalse(ren_after_drain.get("reclaimed_from_active_on_empty", False))

    def test_renew_clean_empty_reclaim_provenance_and_identity_guards(self) -> None:
        (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
        self.probe.procs[101] = work_lease.ProcStatInfo(pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000)

        acq = self.mgr.acquire("t-prov", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])

        # Simulate holder exit & bystander reclaiming the ACTIVE empty lease before worker's renew arrives
        self._set_scope_empty()
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            bystander = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe)
            gate = bystander.check_switch_allowed_locked("daemon:evaluate_pool_once")
            self.assertTrue(gate["allowed"])

        # Wrong token, stale generation, or wrong lease_id must NOT get reclaimed_from_active_on_empty=True
        bad_tok = self.mgr.renew(acq["lease_id"], "wrong-token", generation=acq["generation"])
        self.assertFalse(bad_tok.get("reclaimed_from_active_on_empty", False))
        bad_gen = self.mgr.renew(acq["lease_id"], acq["lease_token"], generation=999)
        self.assertFalse(bad_gen.get("reclaimed_from_active_on_empty", False))
        bad_id = self.mgr.renew("wl-wrong", acq["lease_token"], generation=acq["generation"])
        self.assertFalse(bad_id.get("reclaimed_from_active_on_empty", False))

        # Exact verified owner receives clean empty-reclaim provenance
        good_ren = self.mgr.renew(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
        self.assertFalse(good_ren["ok"])
        self.assertEqual(good_ren["reason"], "not_owner:no_active_lease")
        self.assertTrue(good_ren.get("reclaimed_from_active_on_empty"))
        self.assertEqual(good_ren.get("prev_state"), "ACTIVE")


class TestNineFixesVerification(WorkLeaseSandboxMixin, unittest.TestCase):
    """Incremental unit tests covering P0-1..P0-4, P1-1..P1-2, P2-1..P2-2 fixes."""

    def setUp(self) -> None:
        self._setup_sandbox()

    def tearDown(self) -> None:
        self._teardown_sandbox()

    def test_p0_1_audit_live_daemon_and_rollback_gate(self) -> None:
        from agy_follow_lib import deploy_gate

        pool_dir = pathlib.Path(_ROOT)
        state_path = pathlib.Path(config.get_paths()["STATE_PATH"])
        # Missing daemon_runtime -> legacy S5b rejected
        state_path.write_text(json.dumps({"current_account": "a@example.com"}), encoding="utf-8")
        r_missing = deploy_gate.audit_live_daemon(state_path, pool_dir, expected_work_lease_enabled=True)
        self.assertFalse(r_missing["ok"])
        self.assertEqual(r_missing["reason"], "daemon_runtime_missing_legacy_daemon")

        # Stale code_fingerprint / dead PID rejected
        pid = os.getpid()
        ticks = deploy_gate._read_proc_stat_ticks(pid)
        self.assertIsNotNone(ticks)
        disk_fp = daemon_loop.compute_code_fingerprint()
        max_mtime = deploy_gate._max_pool_code_mtime(pool_dir)
        state_path.write_text(
            json.dumps(
                {
                    "daemon_runtime": {
                        "watch_pid": 99999999,
                        "watch_start_ticks": ticks,
                        "watch_started_at": max_mtime + 10.0,
                        "code_fingerprint": disk_fp,
                        "code_capabilities": list(daemon_loop.WORK_LEASE_CAPABILITIES),
                        "work_lease_enabled": True,
                    }
                }
            ),
            encoding="utf-8",
        )
        r_dead = deploy_gate.audit_live_daemon(state_path, pool_dir, expected_work_lease_enabled=True)
        self.assertFalse(r_dead["ok"])
        self.assertEqual(r_dead["reason"], "daemon_pid_not_alive")

        with patch.object(deploy_gate, "_read_proc_cmdline", return_value=["python3", "agy-account-follow", "--watch"]):
            # Stale mtime rejected
            state_path.write_text(
                json.dumps(
                    {
                        "daemon_runtime": {
                            "watch_pid": pid,
                            "watch_start_ticks": ticks,
                            "watch_started_at": max_mtime - 5.0,
                            "code_fingerprint": disk_fp,
                            "code_capabilities": list(daemon_loop.WORK_LEASE_CAPABILITIES),
                            "work_lease_enabled": True,
                        }
                    }
                ),
                encoding="utf-8",
            )
            r_mtime = deploy_gate.audit_live_daemon(state_path, pool_dir, expected_work_lease_enabled=True)
            self.assertFalse(r_mtime["ok"])
            self.assertEqual(r_mtime["reason"], "daemon_started_before_disk_code_mtime")

            # Matching live daemon passes
            state_path.write_text(
                json.dumps(
                    {
                        "daemon_runtime": {
                            "watch_pid": pid,
                            "watch_start_ticks": ticks,
                            "watch_started_at": max_mtime + 10.0,
                            "code_fingerprint": disk_fp,
                            "code_capabilities": list(daemon_loop.WORK_LEASE_CAPABILITIES),
                            "work_lease_enabled": True,
                        }
                    }
                ),
                encoding="utf-8",
            )
            r_ok = deploy_gate.audit_live_daemon(state_path, pool_dir, expected_work_lease_enabled=True)
            self.assertTrue(r_ok["ok"], r_ok)

        # Rollback gate blocks ACTIVE, allows NONE/IDLE
        self.probe.procs[101] = work_lease.ProcStatInfo(
            pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
        )
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            acq = self.mgr.acquire("t-rb", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
            self.assertTrue(acq["ok"])
            rb_active = deploy_gate.check_rollback_gate(mgr=self.mgr)
            self.assertFalse(rb_active["ok"])
            self.assertEqual(rb_active["lease_state"], "ACTIVE")
            self._set_scope_empty()
            rel = self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
            self.assertTrue(rel["ok"])
            rb_idle = deploy_gate.check_rollback_gate(mgr=self.mgr)
            self.assertTrue(rb_idle["ok"], rb_idle)

    def test_p0_2_cross_process_toggle_and_hot_off_persistence(self) -> None:
        cfg_path = pathlib.Path(config.get_paths()["CONFIG_PATH"])
        # 1. Config.json-only toggle
        cfg_path.write_text(json.dumps({"work_lease_enabled": True}), encoding="utf-8")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AGY_WORK_LEASE_ENABLED", None)
            en, src = config.get_work_lease_toggle_info()
            self.assertTrue(en)
            self.assertEqual(src, "config:work_lease_enabled")
            self.assertTrue(config.is_work_lease_enabled())

        # 2. Env overrides config.json
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            en2, src2 = config.get_work_lease_toggle_info()
            self.assertFalse(en2)
            self.assertEqual(src2, "env:AGY_WORK_LEASE_ENABLED")

        # 3. Cross-process hot-off persistence without in-memory _enabled_lease_ids
        self.probe.procs[101] = work_lease.ProcStatInfo(
            pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
        )
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            mgr1 = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe)
            acq = mgr1.acquire("t-hotoff", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
            self.assertTrue(acq["ok"])

        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            mgr2 = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe)
            gate = mgr2.check_switch_allowed_locked("daemon:evaluate_pool_once")
            self.assertFalse(gate["allowed"])
            self._set_scope_empty()
            rel = mgr2.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
            self.assertTrue(rel["ok"], rel)
            gate2 = mgr2.check_switch_allowed_locked("daemon:evaluate_pool_once")
            self.assertTrue(gate2["allowed"])

    def test_p0_3_no_duplicate_defs_and_locked_manifest_gate(self) -> None:
        from agy_follow_lib import deploy_gate

        pool_dir = pathlib.Path(_ROOT)
        chk_real = deploy_gate.check_no_duplicate_defs(pool_dir / "agy_follow_lib" / "daemon_loop.py")
        self.assertTrue(chk_real["ok"], chk_real)

        dup_py = self._tmp / "dup.py"
        dup_py.write_text("def _handle_verify_models():\n    return 1\n\ndef _handle_verify_models():\n    return 2\n", encoding="utf-8")
        chk_dup = deploy_gate.check_no_duplicate_defs(dup_py)
        self.assertFalse(chk_dup["ok"])
        self.assertTrue(any(d.get("name") == "_handle_verify_models" for d in chk_dup["duplicates"]))

        # Locked manifest rejects mismatch and passes on exact sha256
        sample = self._tmp / "sample.py"
        sample.write_text("print('ok')\n", encoding="utf-8")
        sha = hashlib.sha256(sample.read_bytes()).hexdigest()
        bad_manifest = {"repos": {"agy-account-pool": {"target_all": {"sample.py": "0" * 64}}}}
        good_manifest = {"repos": {"agy-account-pool": {"target_all": {"sample.py": sha}}}}
        self.assertFalse(deploy_gate.check_git_clean_or_locked(self._tmp, locked_manifest=bad_manifest)["ok"])
        self.assertTrue(deploy_gate.check_git_clean_or_locked(self._tmp, locked_manifest=good_manifest)["ok"])

    def test_p0_4_wrapper_hook_fails_closed_on_active_and_corrupt(self) -> None:
        hook = pathlib.Path(_ROOT) / "agy-follow-wrapper-hook"
        self.assertTrue(hook.is_file())
        bin_dir = self.home / ".local" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        (bin_dir / "agy").write_text("#!/bin/sh\ncase \"${1:-}\" in\n  --help) exit 0 ;;\nesac\nexec /bin/true \"$@\"\n", encoding="utf-8")
        self.probe.procs[101] = work_lease.ProcStatInfo(
            pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
        )
        env_base = os.environ.copy()
        env_base["PYTHONPATH"] = _ROOT
        env_base["AGY_FOLLOW_BIN"] = str(pathlib.Path(_ROOT) / "agy-account-follow")
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "1"}):
            acq = self.mgr.acquire("t-hook", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
            self.assertTrue(acq["ok"])
            r_act = subprocess.run([str(hook), "--install"], env={**env_base, "AGY_WORK_LEASE_ENABLED": "1"}, capture_output=True, text=True)
            self.assertEqual(r_act.returncode, 5, r_act.stderr)
            self._set_scope_empty()
            self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])

        # Corrupt work_lease.json fails closed
        pathlib.Path(config.get_paths()["WORK_LEASE_PATH"]).write_text("{corrupt", encoding="utf-8")
        r_corrupt = subprocess.run([str(hook), "--install"], env={**env_base, "AGY_WORK_LEASE_ENABLED": "1"}, capture_output=True, text=True)
        self.assertEqual(r_corrupt.returncode, 5, r_corrupt.stderr)

        # Idle passes status check with work_lease_gate_ok=True and --install succeeds
        pathlib.Path(config.get_paths()["WORK_LEASE_PATH"]).unlink()
        r_idle = subprocess.run([str(hook), "--status", "--json"], env={**env_base, "AGY_WORK_LEASE_ENABLED": "1"}, capture_output=True, text=True)
        self.assertIn(r_idle.returncode, (0, 2), r_idle.stderr)
        st_payload = json.loads(r_idle.stdout)
        self.assertTrue(st_payload.get("work_lease_gate_ok"), st_payload)
        r_inst_idle = subprocess.run([str(hook), "--install"], env={**env_base, "AGY_WORK_LEASE_ENABLED": "1"}, capture_output=True, text=True)
        self.assertEqual(r_inst_idle.returncode, 0, r_inst_idle.stderr)

    def test_p1_2_verify_models_probes_outside_lock(self) -> None:
        lock_observed_free_during_probe = []
        state_path = pathlib.Path(config.get_paths()["STATE_PATH"])
        state_path.write_text(json.dumps({"accounts": {}, "entitlement_gate": {"accounts": {}}}), encoding="utf-8")

        def _fake_sync(state_snap, pool, **kwargs):
            with config.acquire_lock(nonblocking=True) as acquired:
                held = getattr(config._LOCK_TLS, "held_paths", {})
                lock_path = os.path.abspath(config.get_paths()["LOCK_PATH"])
                lock_observed_free_during_probe.append((acquired, held.get(lock_path, 0)))
            return {"changed": False, "reasons": {}, "summary": {"probed": 0}}

        args = types.SimpleNamespace(force=False, json=True, cli_only=False, redact=True)
        with patch("agy_follow_lib.daemon_loop.list_accounts", return_value=[]), \
             patch("agy_follow_lib.daemon_loop.sync_pool_entitlements", side_effect=_fake_sync), \
             redirect_stdout(io.StringIO()):
            rc = daemon_loop._handle_verify_models(args)
        self.assertIn(rc, (0, 3))
        # Inside _fake_sync's `with acquire_lock`, held count should be exactly 1 (meaning outer lock was NOT held!)
        self.assertEqual(lock_observed_free_during_probe, [(True, 1)])

    def test_p2_1_reentrant_acquire_lock_nonblocking(self) -> None:
        with config.acquire_lock(nonblocking=True) as outer:
            self.assertTrue(outer)
            with config.acquire_lock(nonblocking=True) as inner:
                self.assertTrue(inner)

    def test_p2_2_status_readonly_corrupt_returns_rc6(self) -> None:
        lp = pathlib.Path(config.get_paths()["WORK_LEASE_PATH"])
        lp.write_text("", encoding="utf-8")
        r_empty = self.mgr.status_readonly()
        self.assertFalse(r_empty["ok"])
        self.assertEqual(r_empty["rc"], 6)
        self.assertEqual(r_empty["state"], "QUARANTINED")

        lp.write_text("{not-json", encoding="utf-8")
        r_bad = self.mgr.status_readonly()
        self.assertFalse(r_bad["ok"])
        self.assertEqual(r_bad["rc"], 6)
        self.assertEqual(r_bad["state"], "QUARANTINED")

    def test_release_clean_empty_reclaim_provenance_and_identity_guards(self) -> None:
        (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
        self.probe.procs[101] = work_lease.ProcStatInfo(
            pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
        )

        acq = self.mgr.acquire("t-rel-prov", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq["ok"])

        # Watch/bystander reclaims ACTIVE empty scope before worker calls release()
        self._set_scope_empty()
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            bystander = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe)
            gate = bystander.check_switch_allowed_locked("daemon:evaluate_pool_once")
            self.assertTrue(gate["allowed"])

        # Missing generation, wrong generation, wrong token, or wrong lease_id MUST NOT verify
        no_gen = self.mgr.release(acq["lease_id"], acq["lease_token"])
        self.assertFalse(no_gen["ok"])
        self.assertEqual(no_gen["rc"], 5)
        self.assertFalse(no_gen.get("reclaimed_from_active_on_empty", False))

        bad_gen = self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"] + 1)
        self.assertFalse(bad_gen.get("reclaimed_from_active_on_empty", False))

        bad_tok = self.mgr.release(acq["lease_id"], "wrong-token", generation=acq["generation"])
        self.assertFalse(bad_tok.get("reclaimed_from_active_on_empty", False))

        bad_id = self.mgr.release("wl-wrong", acq["lease_token"], generation=acq["generation"])
        self.assertFalse(bad_id.get("reclaimed_from_active_on_empty", False))

        # Exact owner + same generation receives verifiable clean-reclaim credential
        good_rel = self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
        self.assertFalse(good_rel["ok"])
        self.assertEqual(good_rel["rc"], 5)
        self.assertEqual(good_rel["reason"], "not_owner:no_active_lease")
        self.assertTrue(good_rel.get("reclaimed_from_active_on_empty"))
        self.assertEqual(good_rel.get("lease_id"), acq["lease_id"])
        self.assertEqual(good_rel.get("generation"), acq["generation"])
        self.assertEqual(good_rel.get("prev_state"), "ACTIVE")
        self.assertIn(good_rel.get("cgroup_status"), ("EMPTY", "COLLECTED_EMPTY"))

        # Re-acquiring next generation invalidates prior clean-reclaim credential
        (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
        self.probe.procs[101] = work_lease.ProcStatInfo(
            pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
        )
        acq2 = self.mgr.acquire("t-rel-prov-2", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq2["ok"])
        self._set_scope_empty()
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            gate2 = work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe).check_switch_allowed_locked(
                "daemon:evaluate_pool_once"
            )
            self.assertTrue(gate2["allowed"])
        stale_rel = self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
        self.assertFalse(stale_rel.get("reclaimed_from_active_on_empty", False))

        # Reclaiming a DRAINING (abnormal preemption/ttl) lease must NOT emit clean-reclaim credential
        (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
        self.probe.procs[101] = work_lease.ProcStatInfo(
            pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
        )
        acq3 = self.mgr.acquire("t-rel-drain", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
        self.assertTrue(acq3["ok"])
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe).check_switch_allowed_locked(
                "manual:rotate", force_preempt=True
            )
        self._set_scope_empty()
        with patch.dict(os.environ, {"AGY_WORK_LEASE_ENABLED": "0"}):
            work_lease.WorkLeaseManager(clock=self.clock, probe=self.probe).check_switch_allowed_locked(
                "daemon:evaluate_pool_once"
            )
        drain_rel = self.mgr.release(acq3["lease_id"], acq3["lease_token"], generation=acq3["generation"])
        self.assertFalse(drain_rel["ok"])
        self.assertEqual(drain_rel["rc"], 5)
        self.assertFalse(drain_rel.get("reclaimed_from_active_on_empty", False))

    def test_r1_daemon_runtime_unconditional_save_dirty_git_and_strict_rollback(self):
        from agy_follow_lib import deploy_gate

        # 1. daemon_runtime saved unconditionally before evaluate_pool_once / loop
        seen_in_eval = {}
        import signal as _sig
        orig_handlers = {s: _sig.getsignal(s) for s in (_sig.SIGTERM, _sig.SIGINT, _sig.SIGUSR1)}

        def _fake_eval(args, state, **kwargs):
            disk = config.load_state()
            seen_in_eval["has_runtime"] = isinstance(disk.get("daemon_runtime"), dict)
            seen_in_eval["audit"] = deploy_gate.audit_live_daemon(
                pathlib.Path(config.get_paths()["STATE_PATH"]),
                pathlib.Path(_ROOT),
            )
            return {"action": "none", "acp_reload_requested": False}

        def _stop_on_sleep(_sec):
            raise KeyboardInterrupt("stop_watch")

        watch_args = types.SimpleNamespace(
            mode="pool",
            cli_only=True,
            no_notify=True,
            extra_log=[],
            group="default",
            threshold=0.25,
            urgent_threshold=0.05,
            stair_thresholds=None,
            burn_through_seconds=0,
            poll_seconds=1.0,
            quota_poll_seconds=30.0,
            audit_actions_seconds=0,
        )
        try:
            with patch.object(daemon_loop, "scan_logs_for_events", return_value=([], [])), \
                 patch.object(daemon_loop, "evaluate_pool_once", side_effect=_fake_eval), \
                 patch.object(daemon_loop.time, "sleep", side_effect=_stop_on_sleep):
                try:
                    daemon_loop.run_watch(watch_args)
                except KeyboardInterrupt:
                    pass
        finally:
            for s, h in orig_handlers.items():
                _sig.signal(s, h)

        self.assertTrue(seen_in_eval.get("has_runtime"))
        self.assertEqual(seen_in_eval["audit"].get("reason"), "daemon_cmdline_not_watch")

        # 2. strict_apply_with_manifest refuses dirty .git even when allow_no_git_with_manifest=True
        with tempfile.TemporaryDirectory(prefix="r1-git-") as td:
            repo = pathlib.Path(td) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True)
            f_path = repo / "mod.py"
            f_path.write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "mod.py"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)

            base_sha = deploy_gate._sha256_file(f_path)
            target_txt = "x = 2\n"
            target_sha = hashlib.sha256(target_txt.encode("utf-8")).hexdigest()
            added_txt = "y = 3\n"
            added_sha = hashlib.sha256(added_txt.encode("utf-8")).hexdigest()

            fwd_patch = pathlib.Path(td) / "fwd.patch"
            rev_patch = pathlib.Path(td) / "rev.patch"
            a_dir = pathlib.Path(td) / "a"
            b_dir = pathlib.Path(td) / "b"
            a_dir.mkdir()
            b_dir.mkdir()
            (a_dir / "mod.py").write_text("x = 1\n", encoding="utf-8")
            (b_dir / "mod.py").write_text(target_txt, encoding="utf-8")
            (b_dir / "added.py").write_text(added_txt, encoding="utf-8")
            fwd_res = subprocess.run(["diff", "-ruN", "a", "b"], cwd=td, capture_output=True, text=True)
            rev_res = subprocess.run(["diff", "-ruN", "b", "a"], cwd=td, capture_output=True, text=True)
            fwd_patch.write_text(fwd_res.stdout, encoding="utf-8")
            rev_patch.write_text(rev_res.stdout, encoding="utf-8")

            manifest = {
                "repos": {
                    "ruoyu-film-daily": {
                        "baseline_modified": {"mod.py": base_sha},
                        "added_files": ["added.py"],
                        "target_all": {"mod.py": target_sha, "added.py": added_sha},
                    }
                }
            }
            (repo / "dirty.tmp").write_text("dirty\n", encoding="utf-8")
            dirty_res = deploy_gate.strict_apply_with_manifest(
                repo, "ruoyu-film-daily", manifest, fwd_patch, allow_no_git_with_manifest=True
            )
            self.assertFalse(dirty_res["ok"])
            self.assertEqual(dirty_res["reason"], "git_dirty_uncommitted")
            (repo / "dirty.tmp").unlink()

            ok_app = deploy_gate.strict_apply_with_manifest(repo, "ruoyu-film-daily", manifest, fwd_patch)
            self.assertTrue(ok_app["ok"], ok_app)
            subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "cand"], cwd=str(repo), check=True)

            (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
            (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
            self.probe.procs[101] = work_lease.ProcStatInfo(
                pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
            )
            acq = self.mgr.acquire("t-rb", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope")
            self.assertTrue(acq["ok"])
            rb_blocked = deploy_gate.strict_rollback_with_manifest(repo, "ruoyu-film-daily", manifest, rev_patch, mgr=self.mgr)
            self.assertFalse(rb_blocked["ok"])
            self.assertEqual(rb_blocked["rc"], 5)
            self.assertTrue((repo / "added.py").exists())

            self._set_scope_empty()
            rel = self.mgr.release(acq["lease_id"], acq["lease_token"], generation=acq["generation"])
            self.assertTrue(rel["ok"])
            rb_ok = deploy_gate.strict_rollback_with_manifest(repo, "ruoyu-film-daily", manifest, rev_patch, mgr=self.mgr)
            self.assertTrue(rb_ok["ok"], rb_ok)
            self.assertTrue(rb_ok["rolled_back"])
            self.assertFalse((repo / "added.py").exists())
            self.assertEqual(deploy_gate._sha256_file(f_path), base_sha)

    def test_r2_wrappers_behavioral_audit_and_systemd_execstart(self):
        from agy_follow_lib import deploy_gate

        root_p = pathlib.Path(_ROOT)
        w_root = next((p / "wrappers_src" for p in root_p.parents if (p / "wrappers_src").is_dir()), None)
        ruoyu_adapter = next(
            (
                cand
                for cand in (
                    root_p.parent / "ruoyu-film-daily" / "scripts" / "agy_autopilot" / "adapter.py",
                    root_p.parent / "ruoyu" / "scripts" / "agy_autopilot" / "adapter.py",
                    *(p / "candidate" / "ruoyu-film-daily" / "scripts" / "agy_autopilot" / "adapter.py" for p in root_p.parents),
                )
                if cand.is_file()
            ),
            None,
        )
        if w_root is None or ruoyu_adapter is None:
            self.skipTest("wrappers_src or ruoyu adapter.py not present in standalone layout")
        with tempfile.TemporaryDirectory(prefix="r2-audit-") as td:
            td_p = pathlib.Path(td)
            home = td_p / "home"
            unit_dir = home / ".config" / "systemd" / "user"
            bin_dir = home / ".local" / "bin"
            unit_dir.mkdir(parents=True)
            bin_dir.mkdir(parents=True)

            rep = bin_dir / "agy-wrapper-repair"
            acp = bin_dir / "agy-acp-reload"
            shutil.copy2(w_root / "agy-wrapper-repair", rep)
            shutil.copy2(w_root / "agy-acp-reload", acp)
            rep.chmod(0o755)
            acp.chmod(0o755)
            for uname in (
                "agy-wrapper-repair.path",
                "agy-wrapper-repair.timer",
                "agy-wrapper-repair.service",
                "agy-acp-reload.timer",
                "agy-acp-reload.service",
            ):
                txt = (w_root / "systemd_units" / uname).read_text(encoding="utf-8")
                txt = txt.replace("/home/allen", str(home))
                (unit_dir / uname).write_text(txt, encoding="utf-8")

            pos = deploy_gate.audit_wrappers_and_timers(
                wrapper_bin=w_root / "bin_agy",
                wrapper_libexec=w_root / "libexec_agy",
                adapter_py=ruoyu_adapter,
                wrapper_repair=rep,
                acp_reload=acp,
                shim_template=w_root / "agy-shim.sh",
                wrapper_hook=pathlib.Path(_ROOT) / "agy-follow-wrapper-hook",
                systemd_unit_dir=unit_dir,
            )
            self.assertTrue(pos["wrapper_repair_closed"], pos)
            self.assertTrue(pos["acp_reload_closed"], pos)
            self.assertTrue(pos["systemd_units_closed"], pos)

            fake_rep = td_p / "fake_repair.sh"
            fake_rep.write_text("#!/bin/sh\n# work_lease ACTIVE DRAINING QUARANTINED AGY_FOLLOW_SKIP\necho ok\n", encoding="utf-8")
            fake_rep.chmod(0o755)
            fake_acp = td_p / "fake_acp.py"
            fake_acp.write_text("#!/usr/bin/env python3\n# work_lease ACTIVE DRAINING QUARANTINED\nprint('{\"ok\": true}')\n", encoding="utf-8")
            fake_acp.chmod(0o755)
            neg_fake = deploy_gate.audit_wrappers_and_timers(
                wrapper_bin=w_root / "bin_agy",
                wrapper_libexec=w_root / "libexec_agy",
                adapter_py=ruoyu_adapter,
                wrapper_repair=fake_rep,
                acp_reload=fake_acp,
                shim_template=w_root / "agy-shim.sh",
            )
            self.assertFalse(neg_fake["wrapper_repair_closed"], neg_fake)
            self.assertFalse(neg_fake["acp_reload_closed"], neg_fake)

            svc = unit_dir / "agy-acp-reload.service"
            svc.write_text("[Service]\nType=oneshot\nExecStart=/tmp/wrong-acp-reload\n", encoding="utf-8")
            neg_unit = deploy_gate.audit_wrappers_and_timers(
                wrapper_bin=w_root / "bin_agy",
                wrapper_libexec=w_root / "libexec_agy",
                adapter_py=ruoyu_adapter,
                wrapper_repair=rep,
                acp_reload=acp,
                shim_template=w_root / "agy-shim.sh",
                systemd_unit_dir=unit_dir,
            )
            self.assertFalse(neg_unit["systemd_units_closed"], neg_unit)

    def test_r4_evaluate_pool_once_and_run_jit_probe_outside_lock_concurrent_acquire(self):
        probe_states = []
        concurrent_res = {}
        started_probe = threading.Event()
        acq_done = threading.Event()

        def _slow_probe(state, pool, now=None, **_kwargs):
            probe_states.append(config.is_lock_held())
            started_probe.set()
            acq_done.wait(timeout=2.0)
            return {"changed": False, "reasons": {}}

        def _concurrent_acquire():
            started_probe.wait(timeout=2.0)
            (self.scope_dir / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
            (self.scope_dir / "cgroup.procs").write_text("101\n", encoding="utf-8")
            self.probe.procs[101] = work_lease.ProcStatInfo(
                pid=101, comm="python3", state="S", ppid=1, pgrp=101, session=101, starttime=5000
            )
            t0 = time.monotonic()
            concurrent_res["acq"] = self.mgr.acquire(
                "t-conc-r4", holder_pid=101, holder_pgid=101, expected_scope_unit="ruoyu-wl-t1.scope"
            )
            concurrent_res["elapsed"] = time.monotonic() - t0
            acq_done.set()

        args = types.SimpleNamespace(
            mode="pool",
            cli_only=True,
            extra_log=[],
            group="default",
            threshold=0.25,
            urgent_threshold=0.05,
            stair_thresholds=None,
            burn_through_seconds=0,
            dry_run=False,
        )
        t = threading.Thread(target=_concurrent_acquire)
        t.start()
        try:
            with patch.dict(os.environ, {"AGY_DUAL_MODEL_GATE": "1"}), \
                 patch.object(switch_decision, "sync_pool_entitlements", side_effect=_slow_probe):
                eval_res = switch_decision.evaluate_pool_once(args, config.load_state(), dry_run=False)
        finally:
            acq_done.set()
            t.join(timeout=3.0)

        self.assertEqual(probe_states, [False])
        self.assertTrue((concurrent_res.get("acq") or {}).get("ok"), concurrent_res)
        self.assertLess(concurrent_res.get("elapsed", 99.0), 0.5)
        self.assertEqual(eval_res.get("decision"), "work_lease_hold")
        self._set_scope_empty()
        rel = self.mgr.release(
            concurrent_res["acq"]["lease_id"],
            concurrent_res["acq"]["lease_token"],
            generation=concurrent_res["acq"]["generation"],
        )
        self.assertTrue(rel["ok"])

        jit_probe_states = []

        def _jit_probe(state, pool, now=None, **_kwargs):
            jit_probe_states.append(config.is_lock_held())
            return {"changed": False, "reasons": {}}

        jit_args = types.SimpleNamespace(
            mode="pool",
            cli_only=True,
            group="default",
            threshold=0.25,
            urgent_threshold=0.05,
            stair_thresholds=None,
            burn_through_seconds=0,
            dry_run=True,
            apply=False,
            no_notify=True,
        )
        with patch.dict(os.environ, {"AGY_DUAL_MODEL_GATE": "1"}), \
             patch.object(switch_decision, "sync_pool_entitlements", side_effect=_jit_probe):
            rc = switch_decision.run_jit(jit_args)
        self.assertEqual(rc, 0)
        self.assertEqual(jit_probe_states, [False])

    def test_r4_evaluate_pool_once_holds_lock_across_save_and_switch(self):
        save_locks = []
        switch_locks = []
        orig_save = switch_decision.save_state
        orig_switch = switch_decision.switch_desktop_and_cli

        def _wrapped_save(st):
            save_locks.append(config.is_lock_held())
            return orig_save(st)

        def _wrapped_switch(*a, **kw):
            switch_locks.append(config.is_lock_held())
            return orig_switch(*a, **kw)

        args = types.SimpleNamespace(
            mode="pool",
            cli_only=True,
            extra_log=[],
            group="gemini",
            threshold=0.25,
            urgent_threshold=0.05,
            stair_thresholds=None,
            burn_through_seconds=0,
            dry_run=False,
            no_reload=True,
            no_notify=True,
            force=False,
            sync_cursor=False,
        )
        init_st = config.load_state()
        init_st["entitlement_gate"] = {
            "accounts": {
                self.a1_low["email"]: {"status": "verified_dual_ok", "policy_disabled": False},
                self.a2_ok["email"]: {"status": "verified_dual_ok", "policy_disabled": False},
            }
        }
        config.atomic_write_json(str(self._tmp / "state.json"), init_st)
        hits = [{"source": "cli", "line_summary": "429 Too Many Requests", "reset_secs": 300}]
        with patch.dict(os.environ, {"AGY_DUAL_MODEL_GATE": "1"}), \
             patch.object(switch_decision, "sync_pool_entitlements", return_value={"changed": False, "reasons": {}}), \
             patch.object(switch_decision, "save_state", side_effect=_wrapped_save), \
             patch.object(switch_decision, "switch_desktop_and_cli", side_effect=_wrapped_switch):
            res = switch_decision.evaluate_pool_once(
                args, config.load_state(), now=1800000000, dry_run=False, pre_hits=hits
            )

        self.assertEqual(res.get("action"), "switched", res)
        self.assertGreaterEqual(len(switch_locks), 1)
        self.assertTrue(all(switch_locks), switch_locks)
        self.assertGreaterEqual(len(save_locks), 1)
        self.assertTrue(all(save_locks), save_locks)

    def test_r4_evaluate_pool_once_preserves_concurrent_disk_state_during_probe(self):
        probe_locks = []

        def _probe_with_concurrent_write(snap_state, pool, now=None, **_kwargs):
            probe_locks.append(config.is_lock_held())
            with config.acquire_lock(nonblocking=False):
                disk = config.load_state()
                disk["manual_pin"] = {
                    "email": self.a1_low["email"],
                    "reason": "concurrent_pin",
                    "ts": 1800000001,
                }
                disk["daemon_runtime"] = {"pid": 424242, "start_ts": 1800000001}
                config.save_state(disk)
            return {"changed": False, "reasons": {}}

        args = types.SimpleNamespace(
            mode="pool",
            cli_only=True,
            extra_log=[],
            group="gemini",
            threshold=0.25,
            urgent_threshold=0.05,
            stair_thresholds=None,
            burn_through_seconds=0,
            dry_run=False,
            no_reload=True,
            no_notify=True,
            force=False,
            sync_cursor=False,
        )
        caller_state = config.load_state()
        with patch.dict(os.environ, {"AGY_DUAL_MODEL_GATE": "1"}), \
             patch.object(switch_decision, "sync_pool_entitlements", side_effect=_probe_with_concurrent_write):
            res = switch_decision.evaluate_pool_once(args, caller_state, now=1800000000, dry_run=False)

        self.assertEqual(probe_locks, [False])
        final_disk = config.load_state()
        self.assertEqual((final_disk.get("manual_pin") or {}).get("reason"), "concurrent_pin", final_disk)
        self.assertEqual(final_disk.get("daemon_runtime"), {"pid": 424242, "start_ts": 1800000001}, final_disk)
        self.assertEqual(res.get("decision"), "manual_pin_hold", res)

    def test_r2_wrapper_repair_cleans_tmp_shim_when_second_gate_blocks(self):
        root_p = pathlib.Path(_ROOT)
        w_root = next((p / "wrappers_src" for p in root_p.parents if (p / "wrappers_src").is_dir()), None)
        if w_root is None:
            self.skipTest("wrappers_src not present in standalone layout")
        with tempfile.TemporaryDirectory(prefix="r2-tmp-shim-") as td:
            td_p = pathlib.Path(td)
            home = td_p / "home"
            bin_dir = home / ".local" / "bin"
            libexec_dir = home / ".local" / "libexec"
            real_dir = libexec_dir / "agy-real"
            dsh_dir = home / ".local" / "share" / "dsh"
            for d in (bin_dir, real_dir, dsh_dir):
                d.mkdir(parents=True)

            (real_dir / "agy").write_bytes(b"\x7fELF" + b"\x00" * 16)
            (real_dir / "agy").chmod(0o755)
            (bin_dir / "agy").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (bin_dir / "agy").chmod(0o755)
            shutil.copy2(w_root / "agy-shim.sh", dsh_dir / "agy-shim.sh")
            rep = bin_dir / "agy-wrapper-repair"
            shutil.copy2(w_root / "agy-wrapper-repair", rep)
            rep.chmod(0o755)

            count_file = td_p / "count.txt"
            fake_follow = td_p / "fake_follow"
            fake_follow.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                f"cf = pathlib.Path({str(count_file)!r})\n"
                "n = int(cf.read_text()) + 1 if cf.exists() else 1\n"
                "cf.write_text(str(n))\n"
                "if n == 1:\n"
                "    print(json.dumps({'ok': True, 'state': 'NONE', 'work_lease': None}))\n"
                "else:\n"
                "    print(json.dumps({'ok': True, 'state': 'ACTIVE', 'work_lease': {'state': 'ACTIVE'}}))\n",
                encoding="utf-8",
            )
            fake_follow.chmod(0o755)

            proc = subprocess.run(
                [str(rep)],
                env={
                    "HOME": str(home),
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "AGY_FOLLOW_BIN": str(fake_follow),
                    "AGY_WORK_LEASE_PATH": str(td_p / "wl.json"),
                },
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("deferred (work_lease=ACTIVE)", proc.stdout)
            self.assertEqual(list(libexec_dir.glob("agy.tmp.*")), [])
            self.assertFalse((libexec_dir / "agy").exists())

    def test_r2_layered_host_wrappers_apply_rollback_drift_and_systemd_dropin(self):
        from agy_follow_lib import deploy_gate

        root_p = pathlib.Path(_ROOT)
        w_root = next((p / "wrappers_src" for p in root_p.parents if (p / "wrappers_src").is_dir()), None)
        ruoyu_adapter = next(
            (
                cand
                for cand in (
                    root_p.parent / "ruoyu-film-daily" / "scripts" / "agy_autopilot" / "adapter.py",
                    *(p / "candidate" / "ruoyu-film-daily" / "scripts" / "agy_autopilot" / "adapter.py" for p in root_p.parents),
                )
                if cand.is_file()
            ),
            None,
        )
        if w_root is None or ruoyu_adapter is None:
            self.skipTest("wrappers_src or ruoyu adapter.py not present")
        with tempfile.TemporaryDirectory(prefix="r2-hw-layer-") as td:
            td_p = pathlib.Path(td)
            a_dir = td_p / "a"
            b_dir = td_p / "b"
            a_dir.mkdir()
            b_dir.mkdir()
            target_map = {
                "agy-acp-reload": ".local/bin/agy-acp-reload",
                "agy-shim.sh": ".local/share/dsh/agy-shim.sh",
                "agy-wrapper-repair": ".local/bin/agy-wrapper-repair",
                "bin_agy": ".local/bin/agy",
                "libexec_agy": ".local/libexec/agy",
            }
            for name in target_map:
                (a_dir / name).write_text(f"#!/bin/sh\n# base {name}\n", encoding="utf-8")
                (b_dir / name).write_text(f"#!/bin/sh\n# cand {name}\n", encoding="utf-8")
            fwd = td_p / "fwd.patch"
            rev = td_p / "rev.patch"
            fwd.write_text(subprocess.run(["diff", "-ruN", "a", "b"], cwd=td_p, capture_output=True, text=True).stdout, encoding="utf-8")
            rev.write_text(subprocess.run(["diff", "-ruN", "b", "a"], cwd=td_p, capture_output=True, text=True).stdout, encoding="utf-8")
            manifest = {
                "repos": {
                    "host-wrappers": {
                        "baseline_modified": {k: deploy_gate._sha256_file(a_dir / k) for k in target_map},
                        "added_files": [],
                        "target_all": {k: deploy_gate._sha256_file(b_dir / k) for k in target_map},
                        "host_target_paths": target_map,
                    }
                }
            }
            layered_home = td_p / "home"
            for name, rel in target_map.items():
                dst = layered_home / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(a_dir / name, dst)
                dst.chmod(0o755)

            app_res = deploy_gate.strict_apply_with_manifest(layered_home, "host-wrappers", manifest, fwd)
            self.assertTrue(app_res["ok"] and app_res["applied"], app_res)
            for name, rel in target_map.items():
                self.assertEqual(deploy_gate._sha256_file(layered_home / rel), manifest["repos"]["host-wrappers"]["target_all"][name])

            rb_res = deploy_gate.strict_rollback_with_manifest(layered_home, "host-wrappers", manifest, rev, mgr=self.mgr)
            self.assertTrue(rb_res["ok"] and rb_res["rolled_back"], rb_res)
            for name, rel in target_map.items():
                self.assertEqual(deploy_gate._sha256_file(layered_home / rel), manifest["repos"]["host-wrappers"]["baseline_modified"][name])

            drift_file = layered_home / ".local" / "libexec" / "agy"
            drift_file.write_text("#!/bin/sh\n# drifted\n", encoding="utf-8")
            drift_before = deploy_gate._sha256_file(drift_file)
            drift_res = deploy_gate.strict_apply_with_manifest(layered_home, "host-wrappers", manifest, fwd)
            self.assertFalse(drift_res["ok"])
            self.assertTrue(drift_res["rejected_due_to_drift"])
            self.assertEqual(deploy_gate._sha256_file(drift_file), drift_before)

            # Non-default systemd_unit_dir + drop-in ExecStart positive/negative
            sd_home = td_p / "sd_home"
            custom_units = td_p / "custom_systemd_units"
            sd_bin = sd_home / ".local" / "bin"
            sd_bin.mkdir(parents=True)
            custom_units.mkdir(parents=True)
            rep = sd_bin / "agy-wrapper-repair"
            acp = sd_bin / "agy-acp-reload"
            shutil.copy2(w_root / "agy-wrapper-repair", rep)
            shutil.copy2(w_root / "agy-acp-reload", acp)
            rep.chmod(0o755)
            acp.chmod(0o755)
            for uname in (
                "agy-wrapper-repair.path",
                "agy-wrapper-repair.timer",
                "agy-wrapper-repair.service",
                "agy-acp-reload.timer",
                "agy-acp-reload.service",
            ):
                txt = (w_root / "systemd_units" / uname).read_text(encoding="utf-8")
                txt = txt.replace("/home/allen", str(sd_home))
                (custom_units / uname).write_text(txt, encoding="utf-8")
            (custom_units / "agy-wrapper-repair.service").write_text("[Service]\nExecStart=/tmp/wrong-base\n", encoding="utf-8")
            dropin_dir = custom_units / "agy-wrapper-repair.service.d"
            dropin_dir.mkdir()
            (dropin_dir / "10-override.conf").write_text("[Service]\nExecStart=%h/.local/bin/agy-wrapper-repair\n", encoding="utf-8")

            with patch.dict(os.environ, {"HOME": str(sd_home)}):
                pos_sd = deploy_gate.audit_wrappers_and_timers(
                    wrapper_bin=w_root / "bin_agy",
                    wrapper_libexec=w_root / "libexec_agy",
                    adapter_py=ruoyu_adapter,
                    wrapper_repair=rep,
                    acp_reload=acp,
                    shim_template=w_root / "agy-shim.sh",
                    wrapper_hook=pathlib.Path(_ROOT) / "agy-follow-wrapper-hook",
                    systemd_unit_dir=custom_units,
                )
                self.assertTrue(pos_sd["systemd_units_closed"], pos_sd)

                (dropin_dir / "10-override.conf").write_text("[Service]\nExecStart=%h/.local/bin/wrong-dropin\n", encoding="utf-8")
                neg_sd = deploy_gate.audit_wrappers_and_timers(
                    wrapper_bin=w_root / "bin_agy",
                    wrapper_libexec=w_root / "libexec_agy",
                    adapter_py=ruoyu_adapter,
                    wrapper_repair=rep,
                    acp_reload=acp,
                    shim_template=w_root / "agy-shim.sh",
                    wrapper_hook=pathlib.Path(_ROOT) / "agy-follow-wrapper-hook",
                    systemd_unit_dir=custom_units,
                )
                self.assertFalse(neg_sd["systemd_units_closed"], neg_sd)
                self.assertIn("execstart_mismatch", neg_sd["systemd_units_reason"])

    def test_single_layer_wrapper_audit_and_dsh_shim_integrity(self):
        from agy_follow_lib import deploy_gate

        with tempfile.TemporaryDirectory(prefix="single-wrap-") as td:
            p = pathlib.Path(td)
            single_bin = p / "agy"
            single_bin.write_text(
                "#!/bin/sh\n"
                "# agy-swap outer wrapper removed\n"
                'export AGY_CLI_FORCE_FILE_TOKEN_STORAGE="${AGY_CLI_FORCE_FILE_TOKEN_STORAGE:-1}"\n'
                'exec "$HOME/.local/libexec/agy" "$@"\n',
                encoding="utf-8",
            )
            lib_shim = p / "libexec_agy"
            lib_shim.write_text(
                "#!/bin/bash\n"
                "# managed-by=dsh-agy-shim v2\n"
                'if [ "${AGY_FOLLOW_SKIP:-0}" != "1" ]; then echo jit; fi\n',
                encoding="utf-8",
            )
            shim_tmpl = p / "agy-shim.sh"
            shim_tmpl.write_text(lib_shim.read_text(encoding="utf-8"), encoding="utf-8")
            adapter = p / "adapter.py"
            adapter.write_text(
                "def build_env(env):\n"
                '    env["AGY_SWAP_NO_AUTO"] = "1"\n'
                '    env["AGY_SWAP_SKIP_SYNC"] = "1"\n'
                '    env["AGY_FOLLOW_SKIP"] = "1"\n'
                '    env["AGY_DISPATCH_NO_ROTATE"] = "1"\n'
                "    return env\n",
                encoding="utf-8",
            )

            pos = deploy_gate.audit_wrappers_and_timers(
                wrapper_bin=single_bin,
                wrapper_libexec=lib_shim,
                adapter_py=adapter,
                shim_template=shim_tmpl,
            )
            self.assertTrue(pos["wrappers_honor_suppression"], pos)
            self.assertTrue(pos["adapter_sets_suppressions"], pos)

            # Missing AGY_CLI_FORCE_FILE_TOKEN_STORAGE fails
            bad_no_env = p / "agy_no_env"
            bad_no_env.write_text('#!/bin/sh\nexec "$HOME/.local/libexec/agy" "$@"\n', encoding="utf-8")
            self.assertFalse(
                deploy_gate.audit_wrappers_and_timers(
                    wrapper_bin=bad_no_env, wrapper_libexec=lib_shim, adapter_py=adapter, shim_template=shim_tmpl
                )["wrappers_honor_suppression"]
            )

            # Missing libexec/agy exec forward fails
            bad_no_exec = p / "agy_no_exec"
            bad_no_exec.write_text(
                '#!/bin/sh\nexport AGY_CLI_FORCE_FILE_TOKEN_STORAGE="${AGY_CLI_FORCE_FILE_TOKEN_STORAGE:-1}"\nexec /usr/bin/true\n',
                encoding="utf-8",
            )
            self.assertFalse(
                deploy_gate.audit_wrappers_and_timers(
                    wrapper_bin=bad_no_exec, wrapper_libexec=lib_shim, adapter_py=adapter, shim_template=shim_tmpl
                )["wrappers_honor_suppression"]
            )

            # Active agy-swap call without legacy suppression vars fails
            bad_swap = p / "agy_swap_active"
            bad_swap.write_text(
                '#!/bin/sh\nexport AGY_CLI_FORCE_FILE_TOKEN_STORAGE="${AGY_CLI_FORCE_FILE_TOKEN_STORAGE:-1}"\nagy-swap --sync-session\nexec "$HOME/.local/libexec/agy" "$@"\n',
                encoding="utf-8",
            )
            self.assertFalse(
                deploy_gate.audit_wrappers_and_timers(
                    wrapper_bin=bad_swap, wrapper_libexec=lib_shim, adapter_py=adapter, shim_template=shim_tmpl
                )["wrappers_honor_suppression"]
            )

            # libexec/agy missing managed-by=dsh-agy-shim fails
            bad_lib = p / "bad_libexec_agy"
            bad_lib.write_text('#!/bin/bash\nif [ "${AGY_FOLLOW_SKIP:-0}" != "1" ]; then echo x; fi\n', encoding="utf-8")
            self.assertFalse(
                deploy_gate.audit_wrappers_and_timers(
                    wrapper_bin=single_bin, wrapper_libexec=bad_lib, adapter_py=adapter, shim_template=shim_tmpl
                )["wrappers_honor_suppression"]
            )


if __name__ == "__main__":
    unittest.main()
