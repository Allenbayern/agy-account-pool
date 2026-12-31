#!/usr/bin/env python3
"""Self-contained deployment & verification script for pool44-1231 (4+4, 6 OFF).

All cross-path file writes (symlinks, drop-in, env-gated .profile snippet,
rollback.sh, evidence, summary.txt) happen here via ordinary python3 so the
agent never needs cross-path write_file calls.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO = Path("/home/allen/Projects/agy-account-pool")
HOME = Path.home()
DEPLOY_DIR = HOME / ".local/state/pool44-1231/deploy"
STATE_DIR = HOME / ".local/state/pool44-1231/state"
BKP_DIR = DEPLOY_DIR / "backup-20261231"
WRAP_DIR = HOME / ".local/libexec/pool44-orca-bin"
DROPIN_DIR = HOME / ".config/systemd/user/orca-ide.service.d"
DROPIN_FILE = DROPIN_DIR / "30-pool44-dual-guard.conf"
PROFILE_FILE = HOME / ".profile"
UNIT_FILE = HOME / ".config/systemd/user/orca-ide.service"
ROLLBACK_SH = DEPLOY_DIR / "rollback.sh"
EVENT_LOG = DEPLOY_DIR / "proxy-events.jsonl"
SENTINEL = DEPLOY_DIR / "VERIFIED_OK"
RUNTIME_JSON = HOME / ".config/orca/orca-runtime.json"

CODEX_LAUNCHER = REPO / "scripts/orca-codex-launcher"
AGY_LAUNCHER = REPO / "scripts/orca-agy-launcher"
PROXY_BIN = REPO / "scripts/pool-stdio-proxy"

MARKER_BEGIN = "# >>> pool44-orca-dual-guard >>>"
MARKER_END = "# <<< pool44-orca-dual-guard <<<"

PROFILE_BLOCK = f"""{MARKER_BEGIN}
if [ "${{ORCA_SHELL_PATH_PROBE:-}}" = "1" ] && [ -n "${{POOL44_ORCA_WRAP_DIR:-}}" ] && [ -d "$POOL44_ORCA_WRAP_DIR" ]; then
  case "$PATH:" in
    "$POOL44_ORCA_WRAP_DIR:"*) ;;
    *) export PATH="$POOL44_ORCA_WRAP_DIR:$PATH" ;;
  esac
fi
{MARKER_END}
"""

DROPIN_CONTENT = f"""[Service]
# pool44-1231: opt-in per-service stdio dual-pool guard (4+4, manual_cap=6 OFF)
Environment=POOL44_ORCA_WRAP_DIR={WRAP_DIR}
Environment=POOL44_PROXY_BIN={PROXY_BIN}
Environment=POOL44_STATE_DIR={STATE_DIR}
Environment=POOL44_EVENT_LOG={EVENT_LOG}
Environment=PATH={WRAP_DIR}:{HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin
"""

ROLLBACK_CONTENT = f"""#!/bin/sh
# pool44-1231: Idempotent rollback for orca-ide.service dual-pool guard.
# Preserves 10-v25-owner-snapshot.conf, 20-ruoyu-neon-reviewer-verifier.conf,
# /home/allen/bin/codex, and /home/allen/.local/bin/agy untouched.
set -eu

DROPIN="{DROPIN_FILE}"
PROFILE="{PROFILE_FILE}"
WRAP_DIR="{WRAP_DIR}"
DEPLOY_DIR="{DEPLOY_DIR}"
MARKER_BEGIN="{MARKER_BEGIN}"
MARKER_END="{MARKER_END}"

ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "unknown")

[ -f "$DROPIN" ] && rm -f "$DROPIN"

if [ -f "$PROFILE" ] && grep -qF "$MARKER_BEGIN" "$PROFILE"; then
  python3 - "$PROFILE" "$MARKER_BEGIN" "$MARKER_END" <<'PY'
import os, sys, tempfile
path, begin, end = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as f:
    lines = f.readlines()
out = []
skip = False
for line in lines:
    if line.rstrip("\\n") == begin:
        skip = True
        continue
    if skip and line.rstrip("\\n") == end:
        skip = False
        continue
    if not skip:
        out.append(line)
while out and out[-1] == "\\n" and len(out) >= 2 and out[-2].strip() == "":
    out.pop()
mode = os.stat(path).st_mode & 0o777
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".profile.pool44rb.")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as tf:
        tf.writelines(out)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
fi

[ -d "$WRAP_DIR" ] && rm -rf "$WRAP_DIR"

systemctl --user daemon-reload
systemctl --user restart orca-ide.service

ok=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  state=$(systemctl --user is-active orca-ide.service 2>/dev/null || true)
  if [ "$state" = "active" ] && ss -ltn 2>/dev/null | grep -q ':6768 '; then
    ok=1
    break
  fi
  sleep 2
done

pid=$(systemctl --user show orca-ide.service -p MainPID --value 2>/dev/null || echo "0")
mkdir -p "$DEPLOY_DIR"
( umask 077; printf '{{"ts":"%s","action":"rollback","ok":%s,"main_pid":"%s"}}\\n' "$ts" "$ok" "$pid" >> "$DEPLOY_DIR/rollback.log" )
echo "rollback_ok=$ok main_pid=$pid"
[ "$ok" -eq 1 ]
"""

AUTO_ROLLBACK_CONTENT = f"""#!/bin/sh
set -eu
if [ -f "{SENTINEL}" ]; then
  echo "sentinel_present=1 skip_auto_rollback=1"
  exit 0
fi
echo "sentinel_missing=1 executing_auto_rollback=1"
exec "{ROLLBACK_SH}"
"""

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.tmp.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, str(path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for ch in iter(lambda: f.read(65536), b""):
            h.update(ch)
    return h.hexdigest()


def run_cmd(args: List[str], *, env: Dict[str, str] | None = None, timeout: int = 60, stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        args,
        env=env,
        input=stdin_bytes,
        capture_output=True,
        timeout=timeout,
    )


def ensure_email_free(text: str, label: str) -> bool:
    bad = EMAIL_RE.findall(text)
    if bad:
        print(f"EMAIL_LEAK_DETECTED in {label}: count={len(bad)}", file=sys.stderr)
        return False
    return True


def cmd_setup_files() -> int:
    DEPLOY_DIR.mkdir(parents=True, exist_ok=True)
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)

    # Ensure backup exists
    if not BKP_DIR.exists():
        BKP_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copy2(UNIT_FILE, BKP_DIR / "orca-ide.service")
        shutil.copytree(DROPIN_DIR, BKP_DIR / "orca-ide.service.d")
        shutil.copy2(PROFILE_FILE, BKP_DIR / "dot_profile.bak")
        os.chmod(BKP_DIR / "dot_profile.bak", 0o600)

    # Executable bits on launchers & proxy
    for p in (CODEX_LAUNCHER, AGY_LAUNCHER, PROXY_BIN):
        os.chmod(p, 0o755)

    # Private wrapper bin dir with symlinks
    WRAP_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(WRAP_DIR, 0o755)
    for name, target in (("codex", CODEX_LAUNCHER), ("agy", AGY_LAUNCHER)):
        link = WRAP_DIR / name
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(target)

    # Rollback + auto-rollback scripts
    atomic_write(ROLLBACK_SH, ROLLBACK_CONTENT, 0o755)
    atomic_write(DEPLOY_DIR / "auto-rollback.sh", AUTO_ROLLBACK_CONTENT, 0o755)

    # Ensure event log exists with 0600
    if not EVENT_LOG.exists():
        atomic_write(EVENT_LOG, "", 0o600)
    else:
        os.chmod(EVENT_LOG, 0o600)

    # Save staged drop-in copy in deploy dir
    atomic_write(DEPLOY_DIR / "30-pool44-dual-guard.conf.staged", DROPIN_CONTENT, 0o644)

    # Verify symlink targets & permissions
    res = {
        "ok": True,
        "wrap_dir": str(WRAP_DIR),
        "codex_link": os.readlink(WRAP_DIR / "codex"),
        "agy_link": os.readlink(WRAP_DIR / "agy"),
        "rollback_sh": str(ROLLBACK_SH),
        "event_log_mode": oct(stat.S_IMODE(EVENT_LOG.stat().st_mode)),
        "state_dir_mode": oct(stat.S_IMODE(STATE_DIR.stat().st_mode)),
        "codex_launcher_sha256": sha256_file(CODEX_LAUNCHER),
        "agy_launcher_sha256": sha256_file(AGY_LAUNCHER),
    }
    print(json.dumps(res, indent=2))
    return 0


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        out.append(json.loads(line))
    return out


def _test_launcher_routing() -> Tuple[bool, Dict[str, Any]]:
    results: Dict[str, Any] = {}
    ok_all = True
    with tempfile.TemporaryDirectory(prefix="pool44-ltest-") as td:
        tdir = Path(td)
        fake_proxy = tdir / "fake-proxy"
        fake_proxy.write_text(
            "#!/bin/sh\necho \"FAKE_PROXY:$*\"\n",
            encoding="utf-8",
        )
        os.chmod(fake_proxy, 0o755)
        evlog = tdir / "ev.jsonl"
        env_base = dict(os.environ)
        env_base.update({
            "POOL44_PROXY_BIN": str(fake_proxy),
            "POOL44_STATE_DIR": str(tdir / "st"),
            "POOL44_EVENT_LOG": str(evlog),
        })
        env_base.pop("POOL44_PROXY_DISABLE", None)

        cases = [
            ("codex_app_server_flags", str(CODEX_LAUNCHER), ["-c", "cli_auth_credentials_store=file", "-c", "hooks.state={}", "app-server"], "guarded", "stdio_app_server"),
            ("codex_app_server_listen", str(CODEX_LAUNCHER), ["app-server", "--listen", "ws://127.0.0.1:0"], "passthrough", "non_stdio_listen"),
            ("codex_app_server_listen_eq", str(CODEX_LAUNCHER), ["app-server", "--listen=ws://127.0.0.1:0"], "passthrough", "non_stdio_listen"),
            ("codex_app_server_subcmd", str(CODEX_LAUNCHER), ["app-server", "generate-ts", "--help"], "passthrough", "help_or_version"),
            ("codex_version", str(CODEX_LAUNCHER), ["--version"], "passthrough", "help_or_version"),
            ("codex_exec", str(CODEX_LAUNCHER), ["exec", "--help"], "passthrough", "help_or_version"),
            ("agy_acp_flags", str(AGY_LAUNCHER), ["acp", "--dangerously-skip-permissions", "--add-dir", "/tmp", "--gemini-dir", "/tmp/g", "--app-data-dir", "/tmp/a"], "guarded", "stdio_acp"),
            ("agy_version", str(AGY_LAUNCHER), ["--version"], "passthrough", "help_or_version"),
            ("agy_help", str(AGY_LAUNCHER), ["--help"], "passthrough", "help_or_version"),
            ("agy_non_acp", str(AGY_LAUNCHER), ["-p", "--version"], "passthrough", "help_or_version"),
        ]

        # Test kill switch separately
        env_kill = dict(env_base)
        env_kill["POOL44_PROXY_DISABLE"] = "1"
        r_kill = run_cmd([str(CODEX_LAUNCHER), "app-server", "--version"], env=env_kill, timeout=15)
        evs_before = len(_read_jsonl(evlog))

        for name, launcher, args, exp_mode, exp_reason in cases:
            if evlog.exists():
                evlog.unlink()
            # Guarded cases hit fake_proxy safely without invoking real codex/agy
            if exp_mode == "guarded":
                r = run_cmd([launcher] + args, env=env_base, timeout=15)
                out = r.stdout.decode("utf-8", "ignore")
                evs = _read_jsonl(evlog)
                passed = (
                    r.returncode == 0
                    and "FAKE_PROXY:" in out
                    and len(evs) == 1
                    and evs[0].get("mode") == exp_mode
                    and evs[0].get("reason") == exp_reason
                )
            elif name in ("codex_app_server_listen", "codex_app_server_listen_eq"):
                proc = subprocess.Popen(
                    [launcher] + args,
                    env=env_base,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                time.sleep(0.6)
                alive = proc.poll() is None
                if alive:
                    proc.terminate()
                try:
                    out_b, _ = proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out_b, _ = proc.communicate(timeout=3)
                evs = _read_jsonl(evlog)
                out = out_b.decode("utf-8", "ignore")
                passed = (
                    "FAKE_PROXY:" not in out
                    and len(evs) == 1
                    and evs[0].get("mode") == exp_mode
                    and evs[0].get("reason") == exp_reason
                )
                results[name] = {
                    "passed": passed,
                    "rc": proc.returncode,
                    "alive_before_term": alive,
                    "mode": evs[0].get("mode") if evs else None,
                    "reason": evs[0].get("reason") if evs else None,
                }
                if not passed:
                    ok_all = False
                continue
            else:
                r = run_cmd([launcher] + args, env=env_base, timeout=15)
                evs = _read_jsonl(evlog)
                out = r.stdout.decode("utf-8", "ignore")
                passed = (
                    "FAKE_PROXY:" not in out
                    and len(evs) == 1
                    and evs[0].get("mode") == exp_mode
                    and evs[0].get("reason") == exp_reason
                )
                # --version / --help must succeed; listen might fail or print usage
                if name in ("codex_version", "agy_version", "agy_help"):
                    passed = passed and r.returncode == 0
            results[name] = {
                "passed": passed,
                "rc": r.returncode,
                "mode": evs[0].get("mode") if evs else None,
                "reason": evs[0].get("reason") if evs else None,
            }
            if not passed:
                ok_all = False

        # Test codex app-server generate-ts (non-help) passthrough
        if evlog.exists():
            evlog.unlink()
        r_gen = run_cmd([str(CODEX_LAUNCHER), "app-server", "generate-ts", "--out", str(tdir / "ts_out")], env=env_base, timeout=15)
        evs_gen = _read_jsonl(evlog)
        gen_ok = (
            "FAKE_PROXY:" not in r_gen.stdout.decode("utf-8", "ignore")
            and len(evs_gen) == 1
            and evs_gen[0].get("mode") == "passthrough"
            and evs_gen[0].get("reason") == "app_server_subcommand"
        )
        results["codex_app_server_generate_ts"] = {
            "passed": gen_ok, "rc": r_gen.returncode,
            "mode": evs_gen[0].get("mode") if evs_gen else None,
            "reason": evs_gen[0].get("reason") if evs_gen else None,
        }
        if not gen_ok:
            ok_all = False

        # Kill switch check
        if evlog.exists():
            evlog.unlink()
        r_ks = run_cmd([str(CODEX_LAUNCHER), "app-server"], env=env_kill, timeout=15, stdin_bytes=b"")
        evs_ks = _read_jsonl(evlog)
        ks_ok = (
            "FAKE_PROXY:" not in r_ks.stdout.decode("utf-8", "ignore")
            and len(evs_ks) == 1
            and evs_ks[0].get("mode") == "passthrough"
            and evs_ks[0].get("reason") == "kill_switch"
        )
        results["codex_kill_switch"] = {"passed": ks_ok, "rc": r_ks.returncode, "reason": evs_ks[0].get("reason") if evs_ks else None}
        if not ks_ok:
            ok_all = False

        # Real-backend non-stdio codex --listen check (start with --listen ws://127.0.0.1:0, kill quickly if stays up)
        if evlog.exists():
            evlog.unlink()
        try:
            proc = subprocess.Popen(
                [str(CODEX_LAUNCHER), "app-server", "--listen", "ws://127.0.0.1:0"],
                env=env_base,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            time.sleep(0.6)
            proc.terminate()
            try:
                out_b, err_b = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                out_b, err_b = proc.communicate(timeout=3)
            evs_ls = _read_jsonl(evlog)
            ls_ok = (
                b"FAKE_PROXY:" not in out_b
                and len(evs_ls) == 1
                and evs_ls[0].get("mode") == "passthrough"
                and evs_ls[0].get("reason") == "non_stdio_listen"
            )
            results["codex_listen_real_passthrough"] = {"passed": ls_ok, "reason": evs_ls[0].get("reason") if evs_ls else None}
            if not ls_ok:
                ok_all = False
        except Exception as e:
            results["codex_listen_real_passthrough"] = {"passed": False, "error": repr(e)}
            ok_all = False

        # Avoid unused var warning
        _ = (r_kill, evs_before)
    return ok_all, results


def _test_stale_guard_semantics() -> Tuple[bool, Dict[str, Any]]:
    sys.path.insert(0, str(REPO))
    from agy_follow_lib.dual_pool_guard import DualPoolGuard, PoolPolicy, read_live_astra_quota

    out: Dict[str, Any] = {}
    ok = True
    with tempfile.TemporaryDirectory(prefix="pool44-stale-") as td:
        tdir = Path(td)
        now = time.time()

        # 1. Astra stale + >5% + not paused + unknown_cap=1 -> allow 1 probe turn
        f1 = tdir / "astra_stale_ok.json"
        f1.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "abcd1234",
            "account_5h_remaining_pct": 40.0,
            "account_5h_snapshot_ts": now - 900,
            "account_5h_resets_at": int(now + 3600),
            "account_5h_is_stale": True,
            "account_quota_paused": False,
        }))
        q1 = read_live_astra_quota(f1)
        g1 = DualPoolGuard(
            state_root=tdir / "s1",
            policies={"astra": PoolPolicy(stale_quota_sec=600.0, cold_start_unknown_cap=1)},
        )
        r1 = g1.astra.update_quota(
            remaining_pct=q1["remaining_pct"], sampled_epoch=q1["sampled_epoch"],
            account_alias=q1["account_alias"], resets_at=q1["resets_at"],
            external_paused=q1["external_paused"], external_pause_reason=q1["external_pause_reason"],
            now=now,
        )
        p1_ok = (not q1["external_paused"]) and r1["effective_cap"] == 1 and r1["manual_cap"] == 4
        out["stale_gt5_probe_cap_1"] = {"passed": p1_ok, "effective_cap": r1["effective_cap"], "reasons": r1["reasons"]}
        ok = ok and p1_ok

        # 2. Astra stale + <=5% before reset + unknown_cap=1 -> MUST stay 0!
        f2 = tdir / "astra_stale_low.json"
        f2.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "abcd1234",
            "account_5h_remaining_pct": 4.0,
            "account_5h_snapshot_ts": now - 900,
            "account_5h_resets_at": int(now + 3600),
            "account_5h_is_stale": True,
            "account_quota_paused": False,
        }))
        q2 = read_live_astra_quota(f2)
        g2 = DualPoolGuard(
            state_root=tdir / "s2",
            policies={"astra": PoolPolicy(stale_quota_sec=600.0, cold_start_unknown_cap=1)},
        )
        r2 = g2.astra.update_quota(
            remaining_pct=q2["remaining_pct"], sampled_epoch=q2["sampled_epoch"],
            account_alias=q2["account_alias"], resets_at=q2["resets_at"],
            external_paused=q2["external_paused"], external_pause_reason=q2["external_pause_reason"],
            now=now,
        )
        p2_ok = q2["external_paused"] and r2["effective_cap"] == 0
        out["stale_le5_before_reset_blocked"] = {"passed": p2_ok, "effective_cap": r2["effective_cap"], "reasons": r2["reasons"]}
        ok = ok and p2_ok

        # 3. Hard paused always 0 even with unknown_cap=1
        f3 = tdir / "astra_paused.json"
        f3.write_text(json.dumps({
            "account_status": "ok",
            "account_short": "abcd1234",
            "account_5h_remaining_pct": 50.0,
            "account_5h_snapshot_ts": now - 10,
            "account_5h_resets_at": int(now + 3600),
            "account_5h_is_stale": False,
            "account_quota_paused": True,
            "account_quota_pause_reason": "low_quota",
        }))
        q3 = read_live_astra_quota(f3)
        g3 = DualPoolGuard(
            state_root=tdir / "s3",
            policies={"astra": PoolPolicy(stale_quota_sec=600.0, cold_start_unknown_cap=1)},
        )
        r3 = g3.astra.update_quota(
            remaining_pct=q3["remaining_pct"], sampled_epoch=q3["sampled_epoch"],
            account_alias=q3["account_alias"], resets_at=q3["resets_at"],
            external_paused=q3["external_paused"], external_pause_reason=q3["external_pause_reason"],
            now=now,
        )
        p3_ok = q3["external_paused"] and r3["effective_cap"] == 0
        out["hard_paused_blocked"] = {"passed": p3_ok, "effective_cap": r3["effective_cap"], "reasons": r3["reasons"]}
        ok = ok and p3_ok

        # 4. Neon default unknown_cap=0 remains fail-closed when stale
        g4 = DualPoolGuard(state_root=tdir / "s4")
        r4 = g4.neon.update_quota(remaining_pct=80.0, sampled_epoch=now - 600, account_alias="acct-n1", now=now)
        p4_ok = r4["effective_cap"] == 0 and r4["manual_cap"] == 4
        out["neon_stale_fail_closed"] = {"passed": p4_ok, "effective_cap": r4["effective_cap"], "reasons": r4["reasons"]}
        ok = ok and p4_ok

    return ok, out


def _real_handshake(label: str, launcher: Path, args: List[str], init_msg: Dict[str, Any], state_dir: Path, evlog: Path) -> Tuple[bool, Dict[str, Any]]:
    env = dict(os.environ)
    env.update({
        "POOL44_PROXY_BIN": str(PROXY_BIN),
        "POOL44_STATE_DIR": str(state_dir),
        "POOL44_EVENT_LOG": str(evlog),
        "AGY_SWAP_SKIP_SYNC": "1",
        "AGY_SWAP_NO_AUTO": "1",
    })
    env.pop("POOL44_PROXY_DISABLE", None)
    payload = (json.dumps(init_msg, separators=(",", ":")) + "\n").encode("utf-8")
    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(
            [str(launcher)] + args,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(payload)
        proc.stdin.flush()
        # Wait for first JSON-RPC response line (up to 15s), then close stdin cleanly
        import select
        buf = b""
        deadline = time.monotonic() + 15.0
        first_line = None
        while time.monotonic() < deadline:
            rdy, _, _ = select.select([proc.stdout], [], [], 0.25)
            if rdy:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                buf += chunk
                if b"\n" in buf:
                    first_line = buf.split(b"\n", 1)[0]
                    break
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        parsed = json.loads(first_line.decode("utf-8")) if first_line else None
        has_result = isinstance(parsed, dict) and parsed.get("id") == init_msg["id"] and "result" in parsed
        evs = _read_jsonl(evlog)
        ev_text = evlog.read_text(encoding="utf-8", errors="ignore") if evlog.is_file() else ""
        no_payload = ("clientInfo" not in ev_text) and ("pool44-probe" not in ev_text)
        no_email = ensure_email_free(ev_text, f"{label}_evlog")
        # Check active leases == 0 after handshake
        sys.path.insert(0, str(REPO))
        from agy_follow_lib.dual_pool_guard import DualPoolGuard
        g = DualPoolGuard(state_root=state_dir)
        st = g.status_all(readonly=True)
        active_total = st["pools"]["astra"]["active_lease_count"] + st["pools"]["neon"]["active_lease_count"]
        passed = bool(has_result and active_total == 0 and no_payload and no_email and len(evs) >= 2)
        return passed, {
            "passed": passed,
            "elapsed_ms": elapsed_ms,
            "exit_code": proc.returncode,
            "has_result": has_result,
            "result_keys": sorted(list(parsed.get("result", {}).keys()))[:10] if has_result else [],
            "active_leases_after": active_total,
            "events_count": len(evs),
            "event_types": [e.get("event") for e in evs[:10]],
            "event_log_mode": oct(stat.S_IMODE(evlog.stat().st_mode)) if evlog.exists() else None,
            "no_payload_leak": no_payload,
            "email_leak": not no_email,
        }
    except Exception as e:
        return False, {"passed": False, "error": repr(e)}


def cmd_test_all() -> int:
    report: Dict[str, Any] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    all_ok = True

    # 1. Existing unit test suites
    for name, path in [
        ("test_dual_pool_guard", "tests/test_dual_pool_guard.py"),
        ("test_stdio_pool_proxy", "tests/test_stdio_pool_proxy.py"),
    ]:
        r = run_cmd([sys.executable, "-m", "unittest", path, "-v"], timeout=90)
        tail = (r.stdout + r.stderr).decode("utf-8", "ignore").splitlines()[-6:]
        passed = r.returncode == 0
        report[name] = {"passed": passed, "exit_code": r.returncode, "tail": tail}
        all_ok = all_ok and passed

    # 2. Stale/paused semantics
    s_ok, s_res = _test_stale_guard_semantics()
    report["stale_guard_semantics"] = {"passed": s_ok, "cases": s_res}
    all_ok = all_ok and s_ok

    # 3. Launcher routing checks
    l_ok, l_res = _test_launcher_routing()
    report["launcher_routing"] = {"passed": l_ok, "cases": l_res}
    all_ok = all_ok and l_ok

    # 4. Real-backend NO-COST initialize handshakes (isolated temp dir)
    with tempfile.TemporaryDirectory(prefix="pool44-hs-") as td:
        tdir = Path(td)
        codex_ok, codex_res = _real_handshake(
            "codex",
            WRAP_DIR / "codex",
            ["-c", "cli_auth_credentials_store=file", "app-server"],
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "pool44-probe", "version": "0.1"}}},
            tdir / "st_codex",
            tdir / "ev_codex.jsonl",
        )
        agy_ok, agy_res = _real_handshake(
            "agy",
            WRAP_DIR / "agy",
            ["acp", "--gemini-dir", str(tdir / "agy-home"), "--app-data-dir", "antigravity-cli"],
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1, "clientCapabilities": {}}},
            tdir / "st_agy",
            tdir / "ev_agy.jsonl",
        )
        report["real_handshake_codex"] = codex_res
        report["real_handshake_agy"] = agy_res
        all_ok = all_ok and codex_ok and agy_ok

    report["overall_ok"] = all_ok
    out_text = json.dumps(report, indent=2, ensure_ascii=False)
    assert ensure_email_free(out_text, "test_report")
    atomic_write(DEPLOY_DIR / "predeploy-tests.json", out_text + "\n", 0o600)
    print(out_text)
    return 0 if all_ok else 1


def _update_profile_block(install: bool) -> None:
    content = PROFILE_FILE.read_text(encoding="utf-8") if PROFILE_FILE.exists() else ""
    if MARKER_BEGIN in content:
        # Remove existing block first for idempotency
        lines = content.splitlines(keepends=True)
        out = []
        skip = False
        for line in lines:
            if line.rstrip("\n") == MARKER_BEGIN:
                skip = True
                continue
            if skip and line.rstrip("\n") == MARKER_END:
                skip = False
                continue
            if not skip:
                out.append(line)
        content = "".join(out)
    if install:
        if content and not content.endswith("\n"):
            content += "\n"
        content += "\n" + PROFILE_BLOCK
    mode = stat.S_IMODE(PROFILE_FILE.stat().st_mode) if PROFILE_FILE.exists() else 0o644
    atomic_write(PROFILE_FILE, content, mode)


def _port_listening(port: int = 6768) -> bool:
    r = run_cmd(["ss", "-ltn"], timeout=10)
    return f":{port} " in r.stdout.decode("utf-8", "ignore")


def _orca_status() -> Dict[str, Any]:
    r = run_cmd(["systemctl", "--user", "show", "orca-ide.service",
                 "-p", "MainPID,ActiveState,SubState,DropInPaths"], timeout=10)
    info: Dict[str, Any] = {}
    for line in r.stdout.decode("utf-8", "ignore").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k] = v
    info["port_6768"] = _port_listening(6768)
    if RUNTIME_JSON.is_file():
        try:
            rj = json.loads(RUNTIME_JSON.read_text(encoding="utf-8"))
            # NEVER read or emit authToken!
            info["runtime_pid"] = rj.get("pid")
            info["runtime_port"] = rj.get("port")
            info["runtime_bind"] = rj.get("bind")
        except Exception:
            pass
    return info


def _find_orcad_env(main_pid: int) -> Dict[str, str]:
    r = run_cmd(["ps", "-eo", "pid,ppid,args"], timeout=10)
    pids = [main_pid]
    for line in r.stdout.decode("utf-8", "ignore").splitlines():
        if "orcad.js" in line and "python3" not in line:
            toks = line.split(None, 2)
            if toks and toks[0].isdigit():
                pids.append(int(toks[0]))
    seen_env: Dict[str, str] = {}
    want = {"PATH", "POOL44_ORCA_WRAP_DIR", "POOL44_PROXY_BIN", "POOL44_STATE_DIR", "POOL44_EVENT_LOG", "AGY_SWAP_NO_AUTO", "AGY_SWAP_SKIP_SYNC", "ORCA_OWNER_IDENTITY_SNAPSHOT_SOCKET"}
    for pid in pids:
        ep = Path(f"/proc/{pid}/environ")
        if not ep.is_file():
            continue
        try:
            raw = ep.read_bytes()
        except OSError:
            continue
        for kv in raw.split(b"\0"):
            if b"=" in kv:
                k, v = kv.split(b"=", 1)
                ks = k.decode("utf-8", "ignore")
                if ks in want and ks not in seen_env:
                    seen_env[ks] = v.decode("utf-8", "ignore")
        if "POOL44_ORCA_WRAP_DIR" in seen_env:
            seen_env["_pid"] = str(pid)
            break
    return seen_env


def _count_live_guarded_children() -> Dict[str, Any]:
    r = run_cmd(["ps", "-eo", "pid,ppid,args"], timeout=10)
    proxy_codex = 0
    proxy_acp = 0
    direct_codex_app = 0
    direct_agy_acp = 0
    sample_lines: List[str] = []
    for line in r.stdout.decode("utf-8", "ignore").splitlines():
        if "pool44-deploy" in line:
            continue
        if "pool-stdio-proxy" in line:
            if "--protocol codex" in line:
                proxy_codex += 1
            elif "--protocol acp" in line:
                proxy_acp += 1
            if len(sample_lines) < 6:
                sample_lines.append(re.sub(r"hooks\.state=[^ ]+", "hooks.state=<redacted>", line)[:160])
        elif "/home/allen/bin/codex" in line and "app-server" in line and "pool-stdio-proxy" not in line:
            direct_codex_app += 1
        elif "/home/allen/.local/bin/agy acp" in line and "pool-stdio-proxy" not in line:
            direct_agy_acp += 1
    return {
        "proxy_codex_count": proxy_codex,
        "proxy_acp_count": proxy_acp,
        "direct_codex_app_count": direct_codex_app,
        "direct_agy_acp_count": direct_agy_acp,
        "sample_proxy_lines": sample_lines,
    }


def _record_live_sync_status() -> Dict[str, Any]:
    sys.path.insert(0, str(REPO))
    from agy_follow_lib.dual_pool_guard import DualPoolGuard
    g = DualPoolGuard(state_root=STATE_DIR)
    sync = g.sync_live_readonly()
    # Explicitly verify manual_cap=4 on both pools (6 OFF)
    return {
        "astra": {
            "account_alias": sync["astra"]["account_alias"],
            "remaining_pct": sync["astra"]["remaining_pct"],
            "manual_cap": sync["astra"]["manual_cap"],
            "effective_cap": sync["astra"]["effective_cap"],
            "quota_fresh": sync["astra"]["quota_fresh"],
            "lead_pct": sync["astra"]["lead_line"]["lead_pct"],
            "reasons": sync["astra"]["reasons"],
            "observed_active_astra_windows": sync["astra"].get("observed_active_astra_windows", 0),
        },
        "neon": {
            "account_alias": sync["neon"]["account_alias"],
            "remaining_pct": sync["neon"]["remaining_pct"],
            "manual_cap": sync["neon"]["manual_cap"],
            "effective_cap": sync["neon"]["effective_cap"],
            "quota_fresh": sync["neon"]["quota_fresh"],
            "lead_pct": sync["neon"]["lead_line"]["lead_pct"],
            "reasons": sync["neon"]["reasons"],
        },
    }


def cmd_install_and_restart() -> int:
    # Ensure backup & rollback exist
    if not BKP_DIR.exists() or not ROLLBACK_SH.exists():
        print("ERROR: run setup-files first", file=sys.stderr)
        return 2

    if SENTINEL.exists():
        SENTINEL.unlink()

    before = _orca_status()
    old_pid = int(before.get("MainPID") or 0)

    # 1. Pre-schedule independent auto-rollback timer (180s)
    run_cmd(["systemctl", "--user", "stop", "pool44-auto-rollback.timer"], timeout=10)
    run_cmd(["systemctl", "--user", "reset-failed", "pool44-auto-rollback.service"], timeout=10)
    rt = run_cmd([
        "systemd-run", "--user",
        "--unit=pool44-auto-rollback",
        "--on-active=180s",
        "--timer-property=AccuracySec=1s",
        str(DEPLOY_DIR / "auto-rollback.sh"),
    ], timeout=15)
    timer_armed = (rt.returncode == 0)

    # 2. Install env-gated block in ~/.profile & systemd drop-in
    _update_profile_block(install=True)
    DROPIN_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write(DROPIN_FILE, DROPIN_CONTENT, 0o644)

    # 3. Verify non-Orca shell PATH is NOT hijacked & Orca probe shell IS prepended
    env_normal = dict(os.environ)
    env_normal.pop("POOL44_ORCA_WRAP_DIR", None)
    env_normal.pop("ORCA_SHELL_PATH_PROBE", None)
    r_norm = run_cmd(["/bin/bash", "-ilc", "command -v codex; command -v agy"], env=env_normal, timeout=10)
    norm_lines = [l.strip() for l in r_norm.stdout.decode("utf-8", "ignore").splitlines() if l.strip().startswith("/")]
    norm_ok = (len(norm_lines) >= 2 and norm_lines[-2] == "/home/allen/bin/codex" and norm_lines[-1] == "/home/allen/.local/bin/agy")

    env_orca = dict(os.environ)
    env_orca["POOL44_ORCA_WRAP_DIR"] = str(WRAP_DIR)
    env_orca["ORCA_SHELL_PATH_PROBE"] = "1"
    r_orca = run_cmd(["/bin/bash", "-ilc", "command -v codex; command -v agy"], env=env_orca, timeout=10)
    orca_lines = [l.strip() for l in r_orca.stdout.decode("utf-8", "ignore").splitlines() if l.strip().startswith("/")]
    orca_ok = (len(orca_lines) >= 2 and orca_lines[-2] == str(WRAP_DIR / "codex") and orca_lines[-1] == str(WRAP_DIR / "agy"))

    if not (norm_ok and orca_ok):
        print(json.dumps({"error": "path_probe_failed", "norm_lines": norm_lines, "orca_lines": orca_lines}))
        run_cmd([str(ROLLBACK_SH)], timeout=60)
        return 3

    # 4. daemon-reload && restart ONLY orca-ide.service
    rd = run_cmd(["systemctl", "--user", "daemon-reload"], timeout=30)
    rr = run_cmd(["systemctl", "--user", "restart", "orca-ide.service"], timeout=60)

    # 5. Wait up to 45s for healthy active service + port 6768 + new MainPID
    after: Dict[str, Any] = {}
    healthy = False
    for _ in range(22):
        after = _orca_status()
        new_pid = int(after.get("MainPID") or 0)
        if (
            after.get("ActiveState") == "active"
            and after.get("port_6768") is True
            and new_pid > 0
            and new_pid != old_pid
        ):
            healthy = True
            break
        time.sleep(2.0)

    if rd.returncode != 0 or rr.returncode != 0 or not healthy:
        rb = run_cmd([str(ROLLBACK_SH)], timeout=60)
        report = {
            "ok": False,
            "reason": "restart_health_check_failed",
            "daemon_reload_rc": rd.returncode,
            "restart_rc": rr.returncode,
            "before": before,
            "after": after,
            "rollback_rc": rb.returncode,
            "rollback_stdout": rb.stdout.decode("utf-8", "ignore").strip(),
        }
        atomic_write(DEPLOY_DIR / "deploy-result.json", json.dumps(report, indent=2) + "\n", 0o600)
        print(json.dumps(report, indent=2))
        return 4

    # 6. Wait briefly for orcad startup discovery & inspect env + live children
    time.sleep(4.0)
    new_pid = int(after.get("MainPID") or 0)
    orcad_env = _find_orcad_env(new_pid)
    live_children = _count_live_guarded_children()

    # Check live quota sync on the production STATE_DIR
    live_sync = _record_live_sync_status()

    # Run real NO-COST handshake using exact service PATH resolving through WRAP_DIR
    hs_env = dict(os.environ)
    hs_env["PATH"] = f"{WRAP_DIR}:{HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
    hs_env["POOL44_ORCA_WRAP_DIR"] = str(WRAP_DIR)
    hs_env["POOL44_PROXY_BIN"] = str(PROXY_BIN)
    hs_env["POOL44_STATE_DIR"] = str(STATE_DIR)
    hs_env["POOL44_EVENT_LOG"] = str(EVENT_LOG)
    hs_env["AGY_SWAP_SKIP_SYNC"] = "1"
    hs_env["AGY_SWAP_NO_AUTO"] = "1"
    hs_codex_ok, hs_codex = _real_handshake(
        "codex_post",
        WRAP_DIR / "codex",
        ["-c", "cli_auth_credentials_store=file", "app-server"],
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "pool44-probe", "version": "0.1"}}},
        STATE_DIR,
        EVENT_LOG,
    )
    with tempfile.TemporaryDirectory(prefix="pool44-post-agy-") as td:
        hs_agy_ok, hs_agy = _real_handshake(
            "agy_post",
            WRAP_DIR / "agy",
            ["acp", "--gemini-dir", str(Path(td) / "agy-home"), "--app-data-dir", "antigravity-cli"],
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1, "clientCapabilities": {}}},
            STATE_DIR,
            EVENT_LOG,
        )

    # Check existing drop-ins untouched
    dropins_after = sorted(p.name for p in DROPIN_DIR.iterdir())
    existing_ok = (
        "10-v25-owner-snapshot.conf" in dropins_after
        and "20-ruoyu-neon-reviewer-verifier.conf" in dropins_after
        and "30-pool44-dual-guard.conf" in dropins_after
    )
    env_ok = (
        orcad_env.get("POOL44_ORCA_WRAP_DIR") == str(WRAP_DIR)
        and str(WRAP_DIR) in orcad_env.get("PATH", "")
    )
    caps_ok = (
        live_sync["astra"]["manual_cap"] == 4
        and live_sync["neon"]["manual_cap"] == 4
    )

    overall_ok = bool(healthy and norm_ok and orca_ok and existing_ok and env_ok and caps_ok and hs_codex_ok and hs_agy_ok)

    if overall_ok:
        atomic_write(SENTINEL, f"verified_at={time.strftime('%Y-%m-%dT%H:%M:%S%z')}\nmain_pid={new_pid}\n", 0o600)
        run_cmd(["systemctl", "--user", "stop", "pool44-auto-rollback.timer"], timeout=10)
    else:
        run_cmd([str(ROLLBACK_SH)], timeout=60)

    ev_lines = _read_jsonl(EVENT_LOG)
    ev_raw = EVENT_LOG.read_text(encoding="utf-8", errors="ignore") if EVENT_LOG.is_file() else ""
    email_leak = not ensure_email_free(ev_raw, "live_event_log")

    # Verify original binaries unmodified vs backup meta
    meta = json.loads((BKP_DIR / "meta.json").read_text(encoding="utf-8"))
    orig_bins_intact = (
        sha256_file(Path("/home/allen/bin/codex")) == meta["codex_orig_sha256"]
        and sha256_file(Path("/home/allen/.local/bin/agy")) == meta["agy_orig_sha256"]
    )

    result = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "ok": overall_ok and not email_leak and orig_bins_intact,
        "timer_armed": timer_armed,
        "daemon_reload_rc": rd.returncode,
        "restart_rc": rr.returncode,
        "old_main_pid": old_pid,
        "new_main_pid": new_pid,
        "after": after,
        "dropins_after": dropins_after,
        "existing_dropins_intact": existing_ok,
        "original_binaries_intact": orig_bins_intact,
        "non_orca_shell_codex_agy": norm_lines[-2:],
        "non_orca_shell_unchanged": norm_ok,
        "orca_probe_shell_codex_agy": orca_lines[-2:],
        "orca_probe_shell_wrapped": orca_ok,
        "orcad_env_summary": orcad_env,
        "live_children_snapshot": live_children,
        "live_sync_production_state": live_sync,
        "post_restart_handshake_codex": hs_codex,
        "post_restart_handshake_agy": hs_agy,
        "event_log_total_lines": len(ev_lines),
        "event_log_recent": ev_lines[-12:],
        "event_log_mode": oct(stat.S_IMODE(EVENT_LOG.stat().st_mode)) if EVENT_LOG.exists() else None,
        "email_leak": email_leak,
        "rollback_cmd": str(ROLLBACK_SH),
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    assert ensure_email_free(text, "deploy_result")
    atomic_write(DEPLOY_DIR / "deploy-result.json", text + "\n", 0o600)
    print(text)
    return 0 if result["ok"] else 5


def cmd_status() -> int:
    st = _orca_status()
    pid = int(st.get("MainPID") or 0)
    info = {
        "orca": st,
        "orcad_env": _find_orcad_env(pid) if pid else {},
        "live_children": _count_live_guarded_children(),
        "dropins": sorted(p.name for p in DROPIN_DIR.iterdir()) if DROPIN_DIR.is_dir() else [],
        "sentinel_exists": SENTINEL.exists(),
        "event_log_lines": len(_read_jsonl(EVENT_LOG)),
    }
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: pool44-deploy.py <setup-files|test-all|install-and-restart|status>", file=sys.stderr)
        return 2
    cmd = sys.argv[1]
    if cmd == "setup-files":
        return cmd_setup_files()
    if cmd == "test-all":
        return cmd_test_all()
    if cmd == "install-and-restart":
        return cmd_install_and_restart()
    if cmd == "status":
        return cmd_status()
    print(f"unknown subcommand: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
