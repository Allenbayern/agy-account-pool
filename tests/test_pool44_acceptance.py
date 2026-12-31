#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline acceptance tests for pool44-1231 structured 429 + real launchers.

Covers:
1. Structured 429 extraction (Codex codexErrorInfo, HTTP status variants, ACP
   RESOURCE_EXHAUSTED, Retry-After / retryAfterMs / details[].retryDelay) with
   zero free-form chat/message text matching.
2. Real `scripts/orca-codex-launcher` and `scripts/orca-agy-launcher` (copied to
   a temp dir with only REAL_CODEX / REAL_AGY pointing at an offline mock
   backend, never touching real binaries or making paid calls).
3. Both pools admission, normal release, FIFO 5th/6th queueing.
4. Backoff-before-release anti-race (queued 5th waiter is NOT promoted when a
   429 turn releases).
5. `willRetry: true` warning does NOT release slot or double-count 429.
6. Pool isolation (Astra 429/backoff/saturation leaves Neon unblocked & vice versa).
7. Stale-generation 429 isolation (gen 1 429 after switch to gen 2 is ignored).
8. Early `turn/completed` failed 429 race before `turn/start` response.
9. Zero payload / message / email leakage in event logs, audit logs, and state.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agy_follow_lib.dual_pool_guard import DualPoolGuard, PoolPolicy
from agy_follow_lib.stdio_pool_proxy import extract_structured_rate_limit


MOCK_BACKEND_SCRIPT = r'''#!/usr/bin/env python3
import json
import sys
import threading

mode = sys.argv[1] if len(sys.argv) > 1 else "codex"
write_lock = threading.Lock()
turn_seq = 0
turn_lock = threading.Lock()
pending_turns = {}  # id -> {"method": ..., "params": ..., "turn_id": ...}

def emit(obj):
    line = json.dumps(obj, separators=(",", ":")) + "\n"
    with write_lock:
        sys.stdout.write(line)
        sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}

    if method == "ctl/complete":
        target = str(params["target"])
        info = pending_turns.pop(target, None)
        if not info:
            emit({"id": mid, "error": {"code": -32004, "message": "not found"}})
            continue
        if mode == "codex":
            t_id = info["turn_id"]
            if params.get("error_notif"):
                en = params["error_notif"]
                emit({
                    "method": "error",
                    "params": {
                        "error": en["error"],
                        "threadId": params.get("threadId", "th-1"),
                        "turnId": t_id,
                        "willRetry": en["willRetry"],
                    },
                })
            if params.get("assistant_text"):
                emit({
                    "method": "item/completed",
                    "params": {
                        "threadId": params.get("threadId", "th-1"),
                        "turnId": t_id,
                        "item": {"type": "agentMessage", "text": params["assistant_text"]},
                    },
                })
            if not params.get("keep_open"):
                turn_obj = {"id": t_id, "status": params.get("status", "completed"), "items": []}
                if "turn_error" in params:
                    turn_obj["error"] = params["turn_error"]
                emit({
                    "method": "turn/completed",
                    "params": {"threadId": params.get("threadId", "th-1"), "turn": turn_obj},
                })
            else:
                pending_turns[target] = info
        else:
            if params.get("update_text"):
                emit({
                    "method": "session/update",
                    "params": {"sessionId": params.get("sessionId", "s-1"), "text": params["update_text"]},
                })
            if "error" in params:
                emit({"id": info["rpc_id"], "error": params["error"]})
            else:
                emit({"id": info["rpc_id"], "result": params.get("result", {"stopReason": "end_turn"})})
        emit({"id": mid, "result": {"ok": True}})
        continue

    if method == "thread/start":
        emit({"id": mid, "result": {"thread": {"id": params.get("threadId", "th-1")}, "model": params.get("model") or "gpt-5.4-codex"}})
    elif method == "session/new":
        emit({"id": mid, "result": {"sessionId": params.get("sessionId", "s-1"), "models": {"currentModelId": params.get("model") or "gemini-4-neon-high"}}})
    elif method == "turn/start":
        # Immediate test directives encoded via input tag (offline mock only)
        text = json.dumps(params.get("input") or "")
        with turn_lock:
            turn_seq += 1
            t_id = f"turn-{turn_seq}"
        if "IMMEDIATE_RPC_ERROR_429" in text:
            emit({
                "id": mid,
                "error": {
                    "code": -32000,
                    "message": "TOP_SECRET_CHAT_TEXT_9911 secret@example.com rate limit",
                    "data": {
                        "codexErrorInfo": "usageLimitExceeded",
                        "status": "RESOURCE_EXHAUSTED",
                        "retryAfterSec": 45,
                    },
                },
            })
        elif "IMMEDIATE_GENERIC_ERROR" in text:
            emit({
                "id": mid,
                "error": {
                    "code": -32000,
                    "message": "429 RESOURCE_EXHAUSTED rate limit exceeded TOP_SECRET_CHAT_TEXT_9911",
                },
            })
        elif "EARLY_COMPLETE_429" in text:
            emit({
                "method": "turn/completed",
                "params": {
                    "threadId": params.get("threadId", "th-1"),
                    "turn": {
                        "id": t_id,
                        "status": "failed",
                        "items": [],
                        "error": {
                            "message": "TOP_SECRET_CHAT_TEXT_9911 secret@example.com",
                            "codexErrorInfo": "rateLimitExceeded",
                            "retryAfterSec": 25,
                        },
                    },
                },
            })
            emit({"id": mid, "result": {"turn": {"id": t_id, "status": "inProgress", "items": []}}})
        else:
            tag = str(mid)
            for item in (params.get("input") or []):
                if isinstance(item, dict) and item.get("tag"):
                    tag = str(item["tag"])
            pending_turns[tag] = {"rpc_id": mid, "turn_id": t_id, "params": params}
            emit({"id": mid, "result": {"turn": {"id": t_id, "status": "inProgress", "items": []}}})
    elif method == "session/prompt":
        tag = str(mid)
        prompt_items = params.get("prompt") or []
        for item in prompt_items:
            if isinstance(item, dict) and item.get("tag"):
                tag = str(item["tag"])
        pending_turns[tag] = {"rpc_id": mid, "params": params}
        emit({"method": "session/update", "params": {"sessionId": params.get("sessionId", "s-1"), "status": "started", "tag": tag}})
    else:
        if mid is not None:
            emit({"id": mid, "result": {"ok": True}})
'''


class _RpcClient:
    def __init__(self, cmd: List[str], env: Dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            bufsize=1,
        )
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self.messages: List[Dict[str, Any]] = []
        self._seq = 0
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            with self._cond:
                self.messages.append(obj)
                self._cond.notify_all()
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def next_id(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def send(self, obj: Dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(obj, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()

    def wait_for(self, pred, timeout: float = 10.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for m in self.messages:
                    if pred(m):
                        return m
                if self._closed:
                    raise AssertionError(f"RPC stream closed before predicate matched; msgs={self.messages[-10:]}")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise AssertionError(f"Timed out waiting for RPC message; msgs={self.messages[-10:]}")
                self._cond.wait(timeout=min(rem, 0.1))

    def wait_response(self, req_id: Any, timeout: float = 10.0) -> Dict[str, Any]:
        return self.wait_for(lambda m: m.get("id") == req_id, timeout=timeout)

    def close(self) -> int:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            rc = self.proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            rc = self.proc.wait(timeout=3.0)
        self._reader.join(timeout=2.0)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        return rc


class TestExtractStructuredRateLimit(unittest.TestCase):
    def test_codex_error_info_enum_variants(self) -> None:
        res = extract_structured_rate_limit(
            {"codexErrorInfo": "rateLimitExceeded", "message": "ignored text", "retryAfterSec": 33}
        )
        self.assertEqual(res, ("rate_limit", 429, 33.0))

        res2 = extract_structured_rate_limit(
            {"codexErrorInfo": "usageLimitExceeded", "message": "ignored"}
        )
        self.assertEqual(res2, ("quota_exhausted", 429, None))

        res3 = extract_structured_rate_limit(
            {"codexErrorInfo": "serverOverloaded", "retryAfterMs": 12500}
        )
        self.assertEqual(res3, ("overload", 503, 12.5))

        res4 = extract_structured_rate_limit(
            {"codexErrorInfo": "unauthorized", "message": "bad token"}
        )
        self.assertEqual(res4, ("unauthorized", 401, None))

    def test_codex_http_variant_dict(self) -> None:
        res = extract_structured_rate_limit(
            {
                "codexErrorInfo": {"httpConnectionFailed": {"httpStatusCode": 429}},
                "details": [{"retryDelay": "17.5s"}],
            }
        )
        self.assertEqual(res, ("rate_limit", 429, 17.5))

        res_other = extract_structured_rate_limit(
            {"codexErrorInfo": {"httpConnectionFailed": {"httpStatusCode": 500}}}
        )
        self.assertIsNone(res_other)

    def test_acp_resource_exhausted_and_retry_delay(self) -> None:
        res = extract_structured_rate_limit(
            {
                "code": -32000,
                "message": "anything",
                "data": {
                    "error": {
                        "status": "RESOURCE_EXHAUSTED",
                        "details": [{"retryDelay": "22s"}],
                    }
                },
            }
        )
        self.assertEqual(res, ("resource_exhausted", 429, 22.0))

    def test_rejects_freeform_text_and_generic_jsonrpc_codes(self) -> None:
        self.assertIsNone(
            extract_structured_rate_limit(
                {
                    "code": -32000,
                    "message": "429 Too Many Requests RESOURCE_EXHAUSTED rate limit exceeded",
                    "data": "429 rate limit exceeded",
                }
            )
        )
        self.assertIsNone(
            extract_structured_rate_limit(
                {"code": -32603, "message": "quota exhausted", "additionalDetails": "429"}
            )
        )
        self.assertIsNone(extract_structured_rate_limit("429 rate limit"))
        self.assertIsNone(extract_structured_rate_limit(None))


class TestPool44RealLauncherAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="pool44_acc_")
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / "state"
        self.event_log = self.root / "proxy-events.jsonl"
        self.mock_bin = self.root / "mock-backend.py"
        self.mock_bin.write_text(MOCK_BACKEND_SCRIPT, encoding="utf-8")
        os.chmod(self.mock_bin, 0o755)

        self.codex_mock = self.root / "mock-codex"
        self.codex_mock.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{self.mock_bin}" codex "$@"\n',
            encoding="utf-8",
        )
        os.chmod(self.codex_mock, 0o755)

        self.agy_mock = self.root / "mock-agy"
        self.agy_mock.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{self.mock_bin}" acp "$@"\n',
            encoding="utf-8",
        )
        os.chmod(self.agy_mock, 0o755)

        # Copy real production launchers, swapping ONLY the hardcoded REAL_* binary path.
        src_codex = (REPO_ROOT / "scripts/orca-codex-launcher").read_text(encoding="utf-8")
        assert 'REAL_CODEX="/home/allen/bin/codex"' in src_codex
        self.codex_launcher = self.root / "orca-codex-launcher"
        self.codex_launcher.write_text(
            src_codex.replace(
                'REAL_CODEX="/home/allen/bin/codex"',
                f'REAL_CODEX="{self.codex_mock}"',
                1,
            ),
            encoding="utf-8",
        )
        os.chmod(self.codex_launcher, 0o755)

        src_agy = (REPO_ROOT / "scripts/orca-agy-launcher").read_text(encoding="utf-8")
        assert 'REAL_AGY="/home/allen/.local/bin/agy"' in src_agy
        self.agy_launcher = self.root / "orca-agy-launcher"
        self.agy_launcher.write_text(
            src_agy.replace(
                'REAL_AGY="/home/allen/.local/bin/agy"',
                f'REAL_AGY="{self.agy_mock}"',
                1,
            ),
            encoding="utf-8",
        )
        os.chmod(self.agy_launcher, 0o755)

        self.guard = DualPoolGuard(
            state_root=self.state_dir,
            policies={
                "astra": PoolPolicy(stale_quota_sec=600.0, cold_start_unknown_cap=0),
                "neon": PoolPolicy(stale_quota_sec=300.0, cold_start_unknown_cap=0),
            },
        )
        self._seed_quota("astra", 60.0, "acct-a1")
        self._seed_quota("neon", 60.0, "acct-n1")

        self.fake_home = self.root / "fake_home"
        now_ts = time.time()
        astra_snap = self.fake_home / ".local/share/codex-usage-monitor/state.json"
        astra_snap.parent.mkdir(parents=True, exist_ok=True)
        astra_snap.write_text(
            json.dumps(
                {
                    "account_5h_remaining_pct": 60.0,
                    "account_5h_snapshot_ts": now_ts,
                    "account_5h_is_stale": False,
                    "account_status": "ok",
                    "account_quota_paused": False,
                    "account_short": "",
                }
            ),
            encoding="utf-8",
        )
        neon_snap = self.fake_home / ".local/state/agy-account-follow/active-quota-snapshot.json"
        neon_snap.parent.mkdir(parents=True, exist_ok=True)
        neon_snap.write_text(
            json.dumps(
                {
                    "effective_frac": 0.60,
                    "sampled_epoch": now_ts,
                    "active_acct": "",
                    "source": "offline_test",
                }
            ),
            encoding="utf-8",
        )
        self.env = os.environ.copy()
        self.env["HOME"] = str(self.fake_home)
        self.env["POOL44_PROXY_BIN"] = str(REPO_ROOT / "scripts/pool-stdio-proxy")
        self.env["POOL44_STATE_DIR"] = str(self.state_dir)
        self.env["POOL44_EVENT_LOG"] = str(self.event_log)
        self.env.pop("POOL44_PROXY_DISABLE", None)
        self.clients: List[_RpcClient] = []

    def tearDown(self) -> None:
        for c in self.clients:
            c.close()
        self.tmp.cleanup()

    def _seed_quota(self, pool: str, rem_pct: float, alias: str) -> None:
        self.guard.pool(pool).update_quota(
            remaining_pct=rem_pct,
            sampled_epoch=time.time(),
            account_alias=alias,
        )

    def _spawn_codex(self) -> _RpcClient:
        c = _RpcClient([str(self.codex_launcher), "app-server"], self.env)
        self.clients.append(c)
        return c

    def _spawn_agy(self) -> _RpcClient:
        c = _RpcClient([str(self.agy_launcher), "acp"], self.env)
        self.clients.append(c)
        return c

    def _read_state(self, pool: str) -> Dict[str, Any]:
        p = self.state_dir / pool / "state.json"
        return json.loads(p.read_text(encoding="utf-8"))

    def _read_events(self) -> List[Dict[str, Any]]:
        if not self.event_log.exists():
            return []
        return [json.loads(line) for line in self.event_log.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _wait_state(self, pool: str, pred, timeout: float = 5.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            st = self._read_state(pool)
            if pred(st):
                return st
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"Timed out waiting on {pool} state: active={len(st['active_leases'])} "
                    f"queue={len(st['wait_queue'])} backoff={st['backoff']} metrics={st['metrics']}"
                )
            time.sleep(0.03)

    def _assert_no_leaks(self) -> None:
        for p in (self.event_log, self.state_dir / "astra/audit.jsonl", self.state_dir / "neon/audit.jsonl", self.state_dir / "astra/state.json", self.state_dir / "neon/state.json"):
            if p.exists():
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("TOP_SECRET_CHAT_TEXT_9911", txt, f"payload leak in {p}")
                self.assertNotIn("secret@example.com", txt, f"email leak in {p}")

    def test_fifo_queueing_normal_release_and_no_text_match(self) -> None:
        c = self._spawn_codex()
        # Start thread with explicit Astra model
        r_th = c.next_id()
        c.send({"id": r_th, "method": "thread/start", "params": {"threadId": "th-1", "model": "gpt-5.4-codex"}})
        c.wait_response(r_th)

        # Fill 4 active slots
        start_ids = []
        for i in range(1, 5):
            rid = c.next_id()
            start_ids.append(rid)
            c.send({"id": rid, "method": "turn/start", "params": {"threadId": "th-1", "input": [{"tag": f"t{i}"}]}})
        for rid in start_ids:
            c.wait_response(rid)
        st = self._wait_state("astra", lambda s: len(s["active_leases"]) == 4)
        self.assertEqual(len(st["wait_queue"]), 0)

        # Queue 5th then 6th request (FIFO)
        rid5 = c.next_id()
        c.send({"id": rid5, "method": "turn/start", "params": {"threadId": "th-1", "input": [{"tag": "t5"}]}})
        self._wait_state("astra", lambda s: len(s["wait_queue"]) == 1)
        rid6 = c.next_id()
        c.send({"id": rid6, "method": "turn/start", "params": {"threadId": "th-1", "input": [{"tag": "t6"}]}})
        self._wait_state("astra", lambda s: len(s["wait_queue"]) == 2)

        # Complete t1 with scary assistant text containing "429 RESOURCE_EXHAUSTED" -> must NOT trigger backoff!
        ctl1 = c.next_id()
        c.send({
            "id": ctl1,
            "method": "ctl/complete",
            "params": {
                "target": "t1",
                "assistant_text": "429 RESOURCE_EXHAUSTED rate limit exceeded TOP_SECRET_CHAT_TEXT_9911",
                "status": "completed",
            },
        })
        c.wait_response(ctl1)
        # 5th must be promoted first (FIFO) while 6th remains queued
        resp5 = c.wait_response(rid5)
        self.assertIn("result", resp5)
        st = self._wait_state("astra", lambda s: len(s["active_leases"]) == 4 and len(s["wait_queue"]) == 1)
        self.assertEqual(st["metrics"]["accepted_429_total"], 0)
        self.assertEqual(st["metrics"]["promoted_total"], 1)

        # Complete t2 -> 6th promoted
        ctl2 = c.next_id()
        c.send({"id": ctl2, "method": "ctl/complete", "params": {"target": "t2", "status": "completed"}})
        c.wait_response(ctl2)
        resp6 = c.wait_response(rid6)
        self.assertIn("result", resp6)
        self._wait_state("astra", lambda s: len(s["active_leases"]) == 4 and len(s["wait_queue"]) == 0)

        # Release remaining 4 turns cleanly
        for tag in ("t3", "t4", "t5", "t6"):
            cid = c.next_id()
            c.send({"id": cid, "method": "ctl/complete", "params": {"target": tag, "status": "completed"}})
            c.wait_response(cid)
        st = self._wait_state("astra", lambda s: len(s["active_leases"]) == 0)
        self.assertEqual(st["metrics"]["released_total"], 6)
        self.assertEqual(st["metrics"]["accepted_429_total"], 0)
        self._assert_no_leaks()

    def test_429_backoff_before_release_and_pool_isolation(self) -> None:
        codex = self._spawn_codex()
        acp = self._spawn_agy()

        r_th = codex.next_id()
        codex.send({"id": r_th, "method": "thread/start", "params": {"threadId": "th-iso", "model": "gpt-5.4-codex"}})
        codex.wait_response(r_th)

        r_sn = acp.next_id()
        acp.send({"id": r_sn, "method": "session/new", "params": {"sessionId": "s-iso", "model": "gemini-4-neon-high"}})
        acp.wait_response(r_sn)

        # Fill 4 Astra slots + enqueue 5th waiter
        for i in range(1, 5):
            rid = codex.next_id()
            codex.send({"id": rid, "method": "turn/start", "params": {"threadId": "th-iso", "input": [{"tag": f"a{i}"}]}})
            codex.wait_response(rid)
        rid5 = codex.next_id()
        codex.send({"id": rid5, "method": "turn/start", "params": {"threadId": "th-iso", "input": [{"tag": "a5"}]}})
        self._wait_state("astra", lambda s: len(s["active_leases"]) == 4 and len(s["wait_queue"]) == 1)

        # Trigger structured 429 on a1 via turn/completed(failed)
        ctl = codex.next_id()
        codex.send({
            "id": ctl,
            "method": "ctl/complete",
            "params": {
                "target": "a1",
                "status": "failed",
                "turn_error": {
                    "message": "TOP_SECRET_CHAT_TEXT_9911 secret@example.com",
                    "codexErrorInfo": "rateLimitExceeded",
                    "retryAfterSec": 30,
                },
            },
        })
        codex.wait_response(ctl)

        # Backoff MUST be applied BEFORE release so a5 is NOT promoted!
        st_astra = self._wait_state("astra", lambda s: s["metrics"]["accepted_429_total"] == 1 and len(s["active_leases"]) == 3)
        self.assertEqual(len(st_astra["wait_queue"]), 1)
        self.assertEqual(st_astra["metrics"]["promoted_total"], 0)
        self.assertEqual(st_astra["backoff"]["error_class"], "rate_limit_rpm")
        self.assertGreater(st_astra["backoff"]["until_ts"], time.time() + 10.0)

        # Neon pool MUST remain completely unaffected and admit immediately!
        r_neon = acp.next_id()
        acp.send({"id": r_neon, "method": "session/prompt", "params": {"sessionId": "s-iso", "prompt": [{"tag": "n1"}]}})
        acp.wait_for(lambda m: m.get("method") == "session/update" and m.get("params", {}).get("tag") == "n1")
        st_neon = self._wait_state("neon", lambda s: len(s["active_leases"]) == 1)
        self.assertEqual(st_neon["metrics"]["accepted_429_total"], 0)

        # Complete Neon with text mentioning 429 (not an error response) -> no backoff
        ctl_n = acp.next_id()
        acp.send({
            "id": ctl_n,
            "method": "ctl/complete",
            "params": {
                "target": "n1",
                "update_text": "429 RESOURCE_EXHAUSTED TOP_SECRET_CHAT_TEXT_9911",
                "result": {"stopReason": "end_turn"},
            },
        })
        acp.wait_response(ctl_n)
        acp.wait_response(r_neon)
        st_neon = self._wait_state("neon", lambda s: len(s["active_leases"]) == 0)
        self.assertEqual(st_neon["metrics"]["accepted_429_total"], 0)

        # Trigger structured 429 on Neon via session/prompt JSON-RPC error -> Astra unaffected further
        r_neon2 = acp.next_id()
        acp.send({"id": r_neon2, "method": "session/prompt", "params": {"sessionId": "s-iso", "prompt": [{"tag": "n2"}]}})
        acp.wait_for(lambda m: m.get("method") == "session/update" and m.get("params", {}).get("tag") == "n2")
        ctl_n2 = acp.next_id()
        acp.send({
            "id": ctl_n2,
            "method": "ctl/complete",
            "params": {
                "target": "n2",
                "error": {
                    "code": -32000,
                    "message": "TOP_SECRET_CHAT_TEXT_9911 secret@example.com",
                    "data": {"status": "RESOURCE_EXHAUSTED", "details": [{"retryDelay": "20s"}]},
                },
            },
        })
        acp.wait_response(ctl_n2)
        resp_n2 = acp.wait_response(r_neon2)
        self.assertIn("error", resp_n2)
        st_neon = self._wait_state("neon", lambda s: s["metrics"]["accepted_429_total"] == 1 and len(s["active_leases"]) == 0)
        self.assertEqual(st_neon["backoff"]["error_class"], "quota_exhausted")

        # Cleanup remaining Astra turns and verify a5 never got falsely promoted
        self.assertEqual(self._read_state("astra")["metrics"]["promoted_total"], 0)
        self._assert_no_leaks()

    def test_will_retry_warning_no_release_and_no_double_count(self) -> None:
        codex = self._spawn_codex()
        r_th = codex.next_id()
        codex.send({"id": r_th, "method": "thread/start", "params": {"threadId": "th-ret", "model": "gpt-5.4-codex"}})
        codex.wait_response(r_th)

        # Case A: two willRetry=true warnings followed by success -> stays held, 0 backoffs
        rid1 = codex.next_id()
        codex.send({"id": rid1, "method": "turn/start", "params": {"threadId": "th-ret", "input": [{"tag": "r1"}]}})
        codex.wait_response(rid1)
        self._wait_state("astra", lambda s: len(s["active_leases"]) == 1)

        for _ in range(2):
            cid = codex.next_id()
            codex.send({
                "id": cid,
                "method": "ctl/complete",
                "params": {
                    "target": "r1",
                    "keep_open": True,
                    "error_notif": {
                        "willRetry": True,
                        "error": {"codexErrorInfo": "rateLimitExceeded", "message": "TOP_SECRET_CHAT_TEXT_9911"},
                    },
                },
            })
            codex.wait_response(cid)

        time.sleep(0.15)
        st = self._read_state("astra")
        self.assertEqual(len(st["active_leases"]), 1)
        self.assertEqual(st["metrics"]["accepted_429_total"], 0)

        cid_ok = codex.next_id()
        codex.send({"id": cid_ok, "method": "ctl/complete", "params": {"target": "r1", "status": "completed"}})
        codex.wait_response(cid_ok)
        st = self._wait_state("astra", lambda s: len(s["active_leases"]) == 0)
        self.assertEqual(st["metrics"]["accepted_429_total"], 0)
        retry_events = [e for e in self._read_events() if e.get("event") == "retry_warning"]
        self.assertEqual(len(retry_events), 1)

        # Case B: willRetry=false error notification followed by failed turn/completed -> counted ONCE
        rid2 = codex.next_id()
        codex.send({"id": rid2, "method": "turn/start", "params": {"threadId": "th-ret", "input": [{"tag": "r2"}]}})
        codex.wait_response(rid2)
        self._wait_state("astra", lambda s: len(s["active_leases"]) == 1)

        cid_fail = codex.next_id()
        codex.send({
            "id": cid_fail,
            "method": "ctl/complete",
            "params": {
                "target": "r2",
                "error_notif": {
                    "willRetry": False,
                    "error": {"codexErrorInfo": "rateLimitExceeded", "message": "TOP_SECRET_CHAT_TEXT_9911", "retryAfterSec": 18},
                },
                "status": "failed",
                "turn_error": {"codexErrorInfo": "rateLimitExceeded", "message": "TOP_SECRET_CHAT_TEXT_9911", "retryAfterSec": 18},
            },
        })
        codex.wait_response(cid_fail)
        st = self._wait_state("astra", lambda s: len(s["active_leases"]) == 0)
        self.assertEqual(st["metrics"]["accepted_429_total"], 1)
        self._assert_no_leaks()

    def test_stale_generation_429_ignored(self) -> None:
        codex = self._spawn_codex()
        r_th = codex.next_id()
        codex.send({"id": r_th, "method": "thread/start", "params": {"threadId": "th-gen", "model": "gpt-5.4-codex"}})
        codex.wait_response(r_th)

        rid = codex.next_id()
        codex.send({"id": rid, "method": "turn/start", "params": {"threadId": "th-gen", "input": [{"tag": "g1"}]}})
        codex.wait_response(rid)
        st1 = self._wait_state("astra", lambda s: len(s["active_leases"]) == 1)
        gen1 = int(st1["generation"])

        # Simulate account switch to next generation
        sw = self.guard.pool("astra").begin_switch(owner_id="switch-op", reason="test_switch", target_alias="acct-a2")
        self.assertTrue(sw["ok"])
        done = self.guard.pool("astra").complete_switch(
            owner_id="switch-op",
            new_account_alias="acct-a2",
            new_remaining_pct=80.0,
        )
        self.assertTrue(done["ok"])
        self.assertEqual(done["cap"]["generation"], gen1 + 1)

        # Old gen turn finishes with 429 -> must be ignored without backing off new gen!
        ctl = codex.next_id()
        codex.send({
            "id": ctl,
            "method": "ctl/complete",
            "params": {
                "target": "g1",
                "status": "failed",
                "turn_error": {"codexErrorInfo": "rateLimitExceeded", "retryAfterSec": 60},
            },
        })
        codex.wait_response(ctl)
        st2 = self._wait_state("astra", lambda s: s["metrics"]["stale_429_ignored_total"] == 1)
        self.assertEqual(st2["generation"], gen1 + 1)
        self.assertEqual(st2["metrics"]["accepted_429_total"], 0)
        self.assertEqual(float(st2["backoff"]["until_ts"] or 0.0), 0.0)
        stale_ev = [e for e in self._read_events() if e.get("event") == "stale_429_ignored"]
        self.assertEqual(len(stale_ev), 1)
        self._assert_no_leaks()

    def test_turn_start_error_early_complete_and_generic_error_ignored(self) -> None:
        codex = self._spawn_codex()
        r_th = codex.next_id()
        codex.send({"id": r_th, "method": "thread/start", "params": {"threadId": "th-err", "model": "gpt-5.4-codex"}})
        codex.wait_response(r_th)

        # Generic JSON-RPC error with scary text -> ignored
        r_gen = codex.next_id()
        codex.send({"id": r_gen, "method": "turn/start", "params": {"threadId": "th-err", "input": [{"text": "IMMEDIATE_GENERIC_ERROR"}]}})
        codex.wait_response(r_gen)
        st = self._wait_state("astra", lambda s: len(s["active_leases"]) == 0 and s["metrics"]["released_total"] == 1)
        self.assertEqual(st["metrics"]["accepted_429_total"], 0)

        # Early turn/completed (failed 429) racing ahead of turn/start response -> recorded
        r_early = codex.next_id()
        codex.send({"id": r_early, "method": "turn/start", "params": {"threadId": "th-err", "input": [{"text": "EARLY_COMPLETE_429"}]}})
        codex.wait_response(r_early)
        st = self._wait_state("astra", lambda s: s["metrics"]["accepted_429_total"] == 1 and len(s["active_leases"]) == 0)
        self.assertEqual(st["backoff"]["error_class"], "rate_limit_rpm")

        # Advance gen to clear backoff, then test turn/start RPC error with structured data
        self._seed_quota("astra", 60.0, "acct-a3")
        sw = self.guard.pool("astra").begin_switch(owner_id="sw2", reason="reset", target_alias="acct-a3")
        self.assertTrue(sw["ok"])
        self.assertTrue(self.guard.pool("astra").complete_switch(owner_id="sw2", new_account_alias="acct-a3", new_remaining_pct=60.0)["ok"])

        r_rpc = codex.next_id()
        codex.send({"id": r_rpc, "method": "turn/start", "params": {"threadId": "th-err", "input": [{"text": "IMMEDIATE_RPC_ERROR_429"}]}})
        codex.wait_response(r_rpc)
        st = self._wait_state("astra", lambda s: s["metrics"]["accepted_429_total"] == 2 and len(s["active_leases"]) == 0)
        self.assertEqual(st["backoff"]["error_class"], "quota_exhausted")
        self._assert_no_leaks()


if __name__ == "__main__":
    unittest.main()
