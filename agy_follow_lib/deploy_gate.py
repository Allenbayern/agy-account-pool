# -*- coding: utf-8 -*-
"""Productized deploy preflight, live-daemon verification, manifest apply, and rollback gate."""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional

from .config import get_paths, get_work_lease_toggle_info, read_json
from .daemon_loop import WORK_LEASE_CAPABILITIES, compute_code_fingerprint
from .model_entitlement import get_entitlement_policy, is_dual_model_gate_enabled
from .work_lease import get_work_lease_manager, get_work_lease_status_readonly


def _sha256_file(path: pathlib.Path) -> Optional[str]:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_no_duplicate_defs(py_path: pathlib.Path) -> Dict[str, Any]:
    """Verify a Python module has no duplicate top-level function/class definitions (P0-3 guard)."""
    if not py_path.is_file():
        return {"ok": False, "reason": "file_missing", "duplicates": []}
    try:
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    except SyntaxError as exc:
        return {"ok": False, "reason": f"syntax_error:{exc.msg}", "duplicates": []}
    seen: Dict[str, List[int]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            seen.setdefault(node.name, []).append(node.lineno)
    dups = [{"name": k, "lines": v} for k, v in sorted(seen.items()) if len(v) > 1]
    return {"ok": len(dups) == 0, "duplicates": dups}


def check_git_clean_or_locked(
    repo_dir: pathlib.Path,
    *,
    locked_manifest: Optional[Dict[str, Any]] = None,
    repo_key: str = "agy-account-pool",
) -> Dict[str, Any]:
    """Refuse unsolidified/dirty git workspaces unless explicitly verified against a locked manifest."""
    git_dir = repo_dir / ".git"
    if git_dir.exists():
        try:
            res = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(repo_dir),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            dirty = [ln for ln in (res.stdout or "").splitlines() if ln.strip()]
            if res.returncode != 0:
                return {"ok": False, "mode": "git", "reason": "git_status_failed", "dirty": dirty}
            if dirty:
                return {"ok": False, "mode": "git", "reason": "git_dirty_uncommitted", "dirty": dirty[:20]}
            rev = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(repo_dir),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return {"ok": True, "mode": "git", "head": (rev.stdout or "").strip()}
        except Exception as exc:
            return {"ok": False, "mode": "git", "reason": f"git_error:{exc}"}

    if locked_manifest is not None:
        repos = locked_manifest.get("repos") if isinstance(locked_manifest, dict) else None
        repo_spec = repos.get(repo_key) if isinstance(repos, dict) else None
        if isinstance(repo_spec, dict):
            # Verify locked snapshot files match either target_all (post-apply) or baseline_modified (pre-apply)
            for key in ("target_all", "baseline_modified"):
                mapping = repo_spec.get(key)
                if isinstance(mapping, dict) and mapping:
                    if all(_sha256_file(repo_dir / rel) == sha for rel, sha in mapping.items()):
                        return {
                            "ok": True,
                            "mode": "locked_snapshot",
                            "matched_set": key,
                            "manifest_kind": locked_manifest.get("kind"),
                        }
            return {"ok": False, "mode": "no_git", "reason": "locked_snapshot_hash_mismatch"}
    return {"ok": False, "mode": "no_git", "reason": "unsolidified_no_git_and_no_locked_manifest"}


def _resolve_host_wrapper_targets(
    repo_dir: pathlib.Path,
    repo_key: str,
    repo_spec: Dict[str, Any],
) -> Optional[Dict[str, pathlib.Path]]:
    if repo_key != "host-wrappers":
        return None
    mapping = repo_spec.get("host_target_paths")
    if not isinstance(mapping, dict) or not mapping:
        return None
    flat_keys = list((repo_spec.get("target_all") or repo_spec.get("baseline_modified") or {}).keys())
    flat_present = bool(flat_keys) and all((repo_dir / k).is_file() for k in flat_keys)
    layered_present = any((repo_dir / str(v)).is_file() for v in mapping.values())
    if flat_present and not layered_present:
        return None
    return {str(k): (repo_dir / str(v)) for k, v in mapping.items()}


def _layered_host_wrapper_patch(
    target_map: Dict[str, pathlib.Path],
    repo_spec: Dict[str, Any],
    patch_path: pathlib.Path,
    *,
    reverse: bool,
    dry_run: bool,
) -> Dict[str, Any]:
    pre_key = "target_all" if reverse else "baseline_modified"
    post_key = "baseline_modified" if reverse else "target_all"
    pre_spec = repo_spec.get(pre_key) or {}
    post_spec = repo_spec.get(post_key) or {}
    drifts: List[Dict[str, Any]] = []
    for rel, expected_sha in pre_spec.items():
        tgt = target_map.get(rel)
        actual = _sha256_file(tgt) if tgt is not None else None
        if actual != expected_sha:
            drifts.append({"file": rel, "target": str(tgt) if tgt else None, "expected": expected_sha, "actual": actual or "MISSING"})
    if drifts:
        reason = "target_drift_detected" if reverse else "baseline_drift_detected"
        res: Dict[str, Any] = {"ok": False, "rc": 2, "rejected_due_to_drift": True, "reason": reason, "drifts": drifts}
        res["rolled_back" if reverse else "applied"] = False
        return res

    with tempfile.TemporaryDirectory(prefix="host-wrappers-stage-") as td:
        stage_dir = pathlib.Path(td)
        for rel, tgt in target_map.items():
            if tgt.is_file():
                shutil.copy2(tgt, stage_dir / rel)
        dry_cmd = ["patch", "-p1", "--fuzz=0", "--batch", "--forward", "--no-backup-if-mismatch", "--dry-run"]
        with patch_path.open("rb") as fh:
            dry_res = subprocess.run(dry_cmd, cwd=str(stage_dir), stdin=fh, capture_output=True, text=True, timeout=30)
        if dry_res.returncode != 0:
            res = {
                "ok": False,
                "rc": 2,
                "rejected_due_to_drift": True,
                "reason": "patch_dry_run_failed",
                "patch_result": {"rc": dry_res.returncode, "stdout": dry_res.stdout, "stderr": dry_res.stderr},
            }
            res["rolled_back" if reverse else "applied"] = False
            return res
        if dry_run:
            res = {"ok": True, "rc": 0, "dry_run": True, "rejected_due_to_drift": False, "drifts": [], "mapped_targets": {k: str(v) for k, v in target_map.items()}}
            res["rolled_back" if reverse else "applied"] = False
            return res

        app_cmd = ["patch", "-p1", "--fuzz=0", "--batch", "--forward", "--no-backup-if-mismatch"]
        with patch_path.open("rb") as fh:
            app_res = subprocess.run(app_cmd, cwd=str(stage_dir), stdin=fh, capture_output=True, text=True, timeout=30)
        if app_res.returncode != 0:
            res = {
                "ok": False,
                "rc": 2,
                "rejected_due_to_drift": False,
                "reason": "patch_apply_failed",
                "patch_result": {"rc": app_res.returncode, "stdout": app_res.stdout, "stderr": app_res.stderr},
            }
            res["rolled_back" if reverse else "applied"] = False
            return res

        stage_mismatches: List[Dict[str, Any]] = []
        for rel, expected_sha in post_spec.items():
            actual = _sha256_file(stage_dir / rel)
            if actual != expected_sha:
                stage_mismatches.append({"file": rel, "expected": expected_sha, "actual": actual or "MISSING"})
        if stage_mismatches:
            res = {"ok": False, "rc": 2, "rejected_due_to_drift": False, "drifts": [], "post_mismatches": stage_mismatches}
            res["rolled_back" if reverse else "applied"] = False
            return res

        for rel, tgt in target_map.items():
            src = stage_dir / rel
            tgt.parent.mkdir(parents=True, exist_ok=True)
            mode = tgt.stat().st_mode if tgt.exists() else src.stat().st_mode
            tmp_out = tgt.parent / f".{tgt.name}.tmp.{os.getpid()}"
            shutil.copy2(src, tmp_out)
            os.chmod(tmp_out, mode & 0o777)
            os.replace(tmp_out, tgt)

    post_mismatches: List[Dict[str, Any]] = []
    for rel, expected_sha in post_spec.items():
        tgt = target_map.get(rel)
        actual = _sha256_file(tgt) if tgt is not None else None
        if actual != expected_sha:
            post_mismatches.append({"file": rel, "target": str(tgt) if tgt else None, "expected": expected_sha, "actual": actual or "MISSING"})
    ok = len(post_mismatches) == 0
    res = {
        "ok": ok,
        "rc": 0 if ok else 2,
        "rejected_due_to_drift": False,
        "drifts": [],
        "post_mismatches": post_mismatches,
        "mapped_targets": {k: str(v) for k, v in target_map.items()},
    }
    res["rolled_back" if reverse else "applied"] = ok
    return res


def strict_apply_with_manifest(
    repo_dir: pathlib.Path,
    repo_key: str,
    manifest: Dict[str, Any],
    patch_path: pathlib.Path,
    *,
    dry_run: bool = False,
    allow_no_git_with_manifest: bool = True,
) -> Dict[str, Any]:
    """Fail-closed manifest-verified patch applier (moved from scratch into versioned engine)."""
    repo_spec = (manifest.get("repos") or {}).get(repo_key)
    if not isinstance(repo_spec, dict):
        return {"ok": False, "rc": 2, "applied": False, "rejected_due_to_drift": True, "reason": "missing_repo_spec"}

    if (repo_dir / ".git").exists() or not allow_no_git_with_manifest:
        git_chk = check_git_clean_or_locked(repo_dir, locked_manifest=None, repo_key=repo_key)
        if not git_chk["ok"]:
            return {"ok": False, "rc": 2, "applied": False, "rejected_due_to_drift": True, "reason": git_chk["reason"], "git": git_chk}

    if repo_key == "agy-account-pool":
        dup_chk = check_no_duplicate_defs(repo_dir / "agy_follow_lib" / "daemon_loop.py")
        if not dup_chk["ok"]:
            return {
                "ok": False,
                "rc": 2,
                "applied": False,
                "rejected_due_to_drift": True,
                "reason": "duplicate_defs_in_daemon_loop",
                "duplicates": dup_chk.get("duplicates"),
            }

    hw_targets = _resolve_host_wrapper_targets(repo_dir, repo_key, repo_spec)
    if hw_targets is not None:
        return _layered_host_wrapper_patch(hw_targets, repo_spec, patch_path, reverse=False, dry_run=dry_run)

    drifts: List[Dict[str, Any]] = []
    for rel, expected_sha in (repo_spec.get("baseline_modified") or {}).items():
        p = repo_dir / rel
        actual = _sha256_file(p)
        if actual != expected_sha:
            drifts.append({"file": rel, "expected": expected_sha, "actual": actual or "MISSING"})

    for rel in (repo_spec.get("added_files") or []):
        p = repo_dir / rel
        if p.exists():
            drifts.append({"file": rel, "expected": "ABSENT", "actual": _sha256_file(p) or "EXISTS"})

    if drifts:
        return {
            "ok": False,
            "rc": 2,
            "applied": False,
            "rejected_due_to_drift": True,
            "reason": "baseline_drift_detected",
            "drifts": drifts,
        }

    dry_cmd = ["patch", "-p1", "--fuzz=0", "--batch", "--forward", "--no-backup-if-mismatch", "--dry-run"]
    with patch_path.open("rb") as fh:
        dry_res = subprocess.run(dry_cmd, cwd=str(repo_dir), stdin=fh, capture_output=True, text=True, timeout=30)
    if dry_res.returncode != 0:
        return {
            "ok": False,
            "rc": 2,
            "applied": False,
            "rejected_due_to_drift": True,
            "reason": "patch_dry_run_failed",
            "patch_result": {"rc": dry_res.returncode, "stdout": dry_res.stdout, "stderr": dry_res.stderr},
        }
    if dry_run:
        return {"ok": True, "rc": 0, "applied": False, "dry_run": True, "rejected_due_to_drift": False, "drifts": []}

    apply_cmd = ["patch", "-p1", "--fuzz=0", "--batch", "--forward", "--no-backup-if-mismatch"]
    with patch_path.open("rb") as fh:
        app_res = subprocess.run(apply_cmd, cwd=str(repo_dir), stdin=fh, capture_output=True, text=True, timeout=30)
    if app_res.returncode != 0:
        return {
            "ok": False,
            "rc": 2,
            "applied": False,
            "rejected_due_to_drift": False,
            "reason": "patch_apply_failed",
            "patch_result": {"rc": app_res.returncode, "stdout": app_res.stdout, "stderr": app_res.stderr},
        }

    post_mismatches: List[Dict[str, Any]] = []
    for rel, expected_sha in (repo_spec.get("target_all") or {}).items():
        actual = _sha256_file(repo_dir / rel)
        if actual != expected_sha:
            post_mismatches.append({"file": rel, "expected": expected_sha, "actual": actual or "MISSING"})
    return {
        "ok": len(post_mismatches) == 0,
        "rc": 0 if not post_mismatches else 2,
        "applied": True,
        "rejected_due_to_drift": False,
        "drifts": [],
        "post_mismatches": post_mismatches,
    }


def _find_patch_residuals(root: pathlib.Path) -> List[str]:
    if not root.exists():
        return []
    skip = {".git", "__pycache__", ".pytest_cache", ".venv"}
    found: List[str] = []
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            continue
        if any(part in skip for part in p.parts):
            continue
        if p.is_file() and p.suffix in (".orig", ".rej"):
            found.append(str(p.relative_to(root)))
    return found


def strict_rollback_with_manifest(
    repo_dir: pathlib.Path,
    repo_key: str,
    manifest: Dict[str, Any],
    patch_path: pathlib.Path,
    *,
    dry_run: bool = False,
    mgr: Any = None,
    allow_no_git_with_manifest: bool = True,
) -> Dict[str, Any]:
    """Fail-closed manifest-verified reverse rollback applier."""
    gate = check_rollback_gate(mgr=mgr)
    if not gate.get("allowed") or not gate.get("ok"):
        return {
            "ok": False,
            "rc": int(gate.get("rc") or 5),
            "rolled_back": False,
            "rejected_due_to_lease": True,
            "rejected_due_to_drift": False,
            "reason": str(gate.get("block_reason") or "rollback_gate_blocked"),
            "gate": gate,
        }

    repo_spec = (manifest.get("repos") or {}).get(repo_key)
    if not isinstance(repo_spec, dict):
        return {"ok": False, "rc": 2, "rolled_back": False, "rejected_due_to_drift": True, "reason": "missing_repo_spec"}

    if (repo_dir / ".git").exists() or not allow_no_git_with_manifest:
        git_chk = check_git_clean_or_locked(repo_dir, locked_manifest=None, repo_key=repo_key)
        if not git_chk["ok"]:
            return {"ok": False, "rc": 2, "rolled_back": False, "rejected_due_to_drift": True, "reason": git_chk["reason"], "git": git_chk}

    hw_targets = _resolve_host_wrapper_targets(repo_dir, repo_key, repo_spec)
    if hw_targets is not None:
        rb = _layered_host_wrapper_patch(hw_targets, repo_spec, patch_path, reverse=True, dry_run=dry_run)
        rb["gate"] = gate
        return rb

    drifts: List[Dict[str, Any]] = []
    for rel, expected_sha in (repo_spec.get("target_all") or {}).items():
        actual = _sha256_file(repo_dir / rel)
        if actual != expected_sha:
            drifts.append({"file": rel, "expected": expected_sha, "actual": actual or "MISSING"})

    if drifts:
        return {
            "ok": False,
            "rc": 2,
            "rolled_back": False,
            "rejected_due_to_drift": True,
            "reason": "target_drift_detected",
            "drifts": drifts,
        }

    dry_cmd = ["patch", "-p1", "--fuzz=0", "--batch", "--forward", "--no-backup-if-mismatch", "--dry-run"]
    with patch_path.open("rb") as fh:
        dry_res = subprocess.run(dry_cmd, cwd=str(repo_dir), stdin=fh, capture_output=True, text=True, timeout=30)
    if dry_res.returncode != 0:
        return {
            "ok": False,
            "rc": 2,
            "rolled_back": False,
            "rejected_due_to_drift": True,
            "reason": "patch_dry_run_failed",
            "patch_result": {"rc": dry_res.returncode, "stdout": dry_res.stdout, "stderr": dry_res.stderr},
        }
    if dry_run:
        return {"ok": True, "rc": 0, "rolled_back": False, "dry_run": True, "rejected_due_to_drift": False, "gate": gate, "drifts": []}

    apply_cmd = ["patch", "-p1", "--fuzz=0", "--batch", "--forward", "--no-backup-if-mismatch"]
    with patch_path.open("rb") as fh:
        app_res = subprocess.run(apply_cmd, cwd=str(repo_dir), stdin=fh, capture_output=True, text=True, timeout=30)
    if app_res.returncode != 0:
        return {
            "ok": False,
            "rc": 2,
            "rolled_back": False,
            "rejected_due_to_drift": False,
            "reason": "patch_apply_failed",
            "patch_result": {"rc": app_res.returncode, "stdout": app_res.stdout, "stderr": app_res.stderr},
        }

    post_mismatches: List[Dict[str, Any]] = []
    for rel, expected_sha in (repo_spec.get("baseline_modified") or {}).items():
        actual = _sha256_file(repo_dir / rel)
        if actual != expected_sha:
            post_mismatches.append({"file": rel, "expected": expected_sha, "actual": actual or "MISSING"})
    for rel in (repo_spec.get("added_files") or []):
        p = repo_dir / rel
        if p.exists():
            post_mismatches.append({"file": rel, "expected": "ABSENT", "actual": _sha256_file(p) or "EXISTS"})

    orig_rej = _find_patch_residuals(repo_dir)
    ok = len(post_mismatches) == 0 and len(orig_rej) == 0
    return {
        "ok": ok,
        "rc": 0 if ok else 2,
        "rolled_back": ok,
        "rejected_due_to_drift": False,
        "gate": gate,
        "drifts": [],
        "post_mismatches": post_mismatches,
        "orig_rej": orig_rej,
    }


def check_rollback_gate(*, mgr: Any = None) -> Dict[str, Any]:
    """Fail-closed rollback gate. NEVER creates, deletes, or mutates work_lease.json."""
    st = mgr.status_readonly() if mgr is not None else get_work_lease_status_readonly()
    if not isinstance(st, dict):
        return {"ok": False, "rc": 3, "allowed": False, "block_reason": "lease_state_unknown_refuse_downgrade"}

    state = st.get("state")
    wl = st.get("work_lease")
    if state == "ACTIVE":
        return {"ok": False, "rc": 5, "allowed": False, "block_reason": "lease_active_refuse_downgrade", "lease_state": state}
    if state == "DRAINING":
        return {"ok": False, "rc": 5, "allowed": False, "block_reason": "lease_draining_refuse_downgrade", "lease_state": state}
    if state == "QUARANTINED":
        return {"ok": False, "rc": 5, "allowed": False, "block_reason": "lease_quarantined_refuse_downgrade", "lease_state": state}
    if state not in ("NONE", "IDLE") or wl is not None or not st.get("ok"):
        return {"ok": False, "rc": 3, "allowed": False, "block_reason": "lease_state_unknown_refuse_downgrade", "lease_state": state}

    return {"ok": True, "rc": 0, "allowed": True, "drain_confirmed": True, "lease_state": state}


def _read_proc_stat_ticks(pid: int) -> Optional[int]:
    try:
        raw = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = raw.rfind(")")
        if rparen >= 0:
            fields = raw[rparen + 2 :].split()
            if len(fields) > 19:
                return int(fields[19])
    except Exception:
        pass
    return None


def _read_proc_cmdline(pid: int) -> List[str]:
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
        return [tok.decode("utf-8", errors="replace") for tok in raw.split(b"\x00") if tok]
    except Exception:
        return []


def _max_pool_code_mtime(pool_dir: pathlib.Path) -> float:
    mtimes = []
    lib_dir = pool_dir / "agy_follow_lib"
    if lib_dir.is_dir():
        for p in lib_dir.glob("*.py"):
            mtimes.append(p.stat().st_mtime)
    entry = pool_dir / "agy-account-follow"
    if entry.is_file():
        mtimes.append(entry.stat().st_mtime)
    return max(mtimes) if mtimes else 0.0


def audit_live_daemon(
    state_path: pathlib.Path,
    pool_dir: pathlib.Path,
    *,
    expected_work_lease_enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    """Verify running `agy-account-follow --watch` live process matches on-disk code and capabilities."""
    st = read_json(str(state_path))
    if not isinstance(st, dict):
        return {"ok": False, "reason": "daemon_state_missing_or_unreadable"}
    rt = st.get("daemon_runtime")
    if not isinstance(rt, dict):
        return {"ok": False, "reason": "daemon_runtime_missing_legacy_daemon"}

    pid = rt.get("watch_pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return {"ok": False, "reason": "daemon_pid_invalid"}

    ticks = _read_proc_stat_ticks(pid)
    if ticks is None:
        return {"ok": False, "reason": "daemon_pid_not_alive", "watch_pid": pid}
    exp_ticks = rt.get("watch_start_ticks")
    if isinstance(exp_ticks, int) and exp_ticks > 0 and ticks != exp_ticks:
        return {"ok": False, "reason": "daemon_pid_reused_mismatch", "watch_pid": pid}

    cmdline = _read_proc_cmdline(pid)
    cmd_joined = " ".join(cmdline)
    if "--watch" not in cmdline or "agy-account-follow" not in cmd_joined:
        return {"ok": False, "reason": "daemon_cmdline_not_watch", "watch_pid": pid}

    caps = rt.get("code_capabilities")
    if not isinstance(caps, list) or "work_lease_v1" not in caps:
        return {"ok": False, "reason": "daemon_missing_work_lease_v1_capability", "watch_pid": pid}

    disk_fp = compute_code_fingerprint() if pool_dir.resolve() == pathlib.Path(__file__).resolve().parent.parent else None
    if disk_fp is None:
        h = hashlib.sha256()
        lib_dir = pool_dir / "agy_follow_lib"
        files = sorted(lib_dir.glob("*.py")) if lib_dir.is_dir() else []
        entry = pool_dir / "agy-account-follow"
        if entry.is_file():
            files.append(entry)
        for fp in files:
            h.update(fp.name.encode("utf-8"))
            h.update(b"\x00")
            h.update(fp.read_bytes())
            h.update(b"\n")
        disk_fp = h.hexdigest()

    if rt.get("code_fingerprint") != disk_fp:
        return {"ok": False, "reason": "daemon_code_fingerprint_stale", "watch_pid": pid}

    started_at = float(rt.get("watch_started_at") or 0.0)
    max_mtime = _max_pool_code_mtime(pool_dir)
    if started_at <= 0 or (max_mtime > 0 and started_at + 0.001 < max_mtime):
        return {"ok": False, "reason": "daemon_started_before_disk_code_mtime", "watch_pid": pid}

    if expected_work_lease_enabled is not None and bool(rt.get("work_lease_enabled")) != bool(expected_work_lease_enabled):
        return {
            "ok": False,
            "reason": "daemon_runtime_toggle_mismatch",
            "watch_pid": pid,
            "daemon_runtime_enabled": bool(rt.get("work_lease_enabled")),
            "expected_enabled": bool(expected_work_lease_enabled),
        }

    return {
        "ok": True,
        "watch_pid": pid,
        "code_capabilities": caps,
        "code_fingerprint": disk_fp,
        "work_lease_enabled": bool(rt.get("work_lease_enabled")),
    }


def _check_adapter_suppressions(adapter_path: pathlib.Path) -> bool:
    if not adapter_path.is_file():
        return False
    tree = ast.parse(adapter_path.read_text(encoding="utf-8"))
    assigned: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "build_env":
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Subscript):
                    sl = sub.targets[0].slice
                    if isinstance(sl, ast.Constant) and isinstance(sl.value, str) and isinstance(sub.value, ast.Constant):
                        assigned[sl.value] = str(sub.value.value)
    return all(
        assigned.get(k) == "1"
        for k in ("AGY_SWAP_NO_AUTO", "AGY_SWAP_SKIP_SYNC", "AGY_FOLLOW_SKIP", "AGY_DISPATCH_NO_ROTATE")
    )


def _write_behavioral_follow_stub(path: pathlib.Path) -> None:
    path.write_text(
        f"""#!{sys.executable} -B
import json, os, sys
mode = os.environ.get("TEST_LEASE_MODE", "NONE").upper()
if mode == "UNKNOWN":
    print("not-json-unknown")
    sys.exit(1)
if mode in ("ACTIVE", "DRAINING", "QUARANTINED"):
    print(json.dumps({{"ok": True, "rc": 0, "state": mode, "work_lease": {{"state": mode, "lease_id": "wl-audit"}}}}))
    sys.exit(0)
if mode == "IDLE":
    print(json.dumps({{"ok": True, "rc": 0, "state": "IDLE", "work_lease": None}}))
    sys.exit(0)
print(json.dumps({{"ok": True, "rc": 0, "state": "NONE", "work_lease": None}}))
""",
        encoding="utf-8",
    )
    path.chmod(0o755)


def _behavior_check_wrapper_repair(wrapper_repair: pathlib.Path) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="audit-repair-") as td:
        sb_home = pathlib.Path(td) / "home"
        bin_dir = sb_home / ".local" / "bin"
        real_dir = sb_home / ".local" / "libexec" / "agy-real"
        dsh_dir = sb_home / ".local" / "share" / "dsh"
        cache_dir = sb_home / ".gemini" / "antigravity-cli" / "cache"
        state_dir = sb_home / ".local" / "state" / "agy-wrapper"
        for d in (bin_dir, real_dir, dsh_dir, cache_dir, state_dir):
            d.mkdir(parents=True, exist_ok=True)
        entry_agy = bin_dir / "agy"
        entry_agy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        entry_agy.chmod(0o755)
        real_agy = real_dir / "agy"
        real_agy.write_bytes(b"\x7fELF\x02\x01\x01\x00")
        real_agy.chmod(0o755)
        shim_tmpl = dsh_dir / "agy-shim.sh"
        shim_tmpl.write_text("#!/bin/bash\n# managed-by=dsh-agy-shim\n[ \"${AGY_FOLLOW_SKIP:-0}\" != \"1\" ]\n", encoding="utf-8")
        shim_tmpl.chmod(0o755)
        fake_follow = bin_dir / "agy-account-follow"
        _write_behavioral_follow_stub(fake_follow)
        libexec_agy = sb_home / ".local" / "libexec" / "agy"
        wl_path = cache_dir / "work_lease.json"

        base_env = {
            "HOME": str(sb_home),
            "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
            "AGY_FOLLOW_BIN": str(fake_follow),
            "AGY_WORK_LEASE_PATH": str(wl_path),
            "LC_ALL": "C",
        }
        for mode in ("ACTIVE", "DRAINING", "QUARANTINED", "UNKNOWN"):
            libexec_agy.write_text("#!/bin/sh\necho TAMPERED\n", encoding="utf-8")
            libexec_agy.chmod(0o755)
            env = dict(base_env, TEST_LEASE_MODE=mode)
            res = subprocess.run(["/bin/bash", str(wrapper_repair)], env=env, capture_output=True, text=True, timeout=8, check=False)
            cur = libexec_agy.read_text(encoding="utf-8", errors="replace")
            if res.returncode != 0 or "TAMPERED" not in cur or "managed-by=dsh-agy-shim" in cur:
                return False, f"wrapper_repair_not_blocked_in_{mode}"

        libexec_agy.write_text("#!/bin/sh\necho TAMPERED\n", encoding="utf-8")
        libexec_agy.chmod(0o755)
        res_none = subprocess.run(
            ["/bin/bash", str(wrapper_repair)],
            env=dict(base_env, TEST_LEASE_MODE="NONE"),
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        cur_none = libexec_agy.read_text(encoding="utf-8", errors="replace")
        if res_none.returncode != 0 or "TAMPERED" in cur_none or "managed-by=dsh-agy-shim" not in cur_none or "AGY_FOLLOW_SKIP" not in cur_none:
            return False, "wrapper_repair_did_not_repair_in_NONE"
    return True, "ok"


def _behavior_check_acp_reload(acp_reload: pathlib.Path) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="audit-acp-") as td:
        sb_home = pathlib.Path(td) / "home"
        bin_dir = sb_home / ".local" / "bin"
        cache_dir = sb_home / ".gemini" / "antigravity-cli" / "cache"
        for d in (bin_dir, cache_dir, sb_home / ".dsh" / "logs", sb_home / ".local" / "state" / "agy-wrapper", sb_home / ".local" / "state" / "agy-account-follow"):
            d.mkdir(parents=True, exist_ok=True)
        fake_follow = bin_dir / "agy-account-follow"
        _write_behavioral_follow_stub(fake_follow)
        wl_path = cache_dir / "work_lease.json"
        base_env = {
            "HOME": str(sb_home),
            "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
            "AGY_FOLLOW_BIN": str(fake_follow),
            "AGY_WORK_LEASE_PATH": str(wl_path),
            "LC_ALL": "C",
            "PYTHONNOUSERSITE": "1",
        }
        for mode in ("ACTIVE", "DRAINING", "QUARANTINED", "UNKNOWN"):
            res = subprocess.run(
                [sys.executable, "-B", str(acp_reload), "--dry-run", "--json"],
                env=dict(base_env, TEST_LEASE_MODE=mode),
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            raw = (res.stdout or "").strip()
            try:
                data = json.loads(raw.splitlines()[-1]) if raw else None
            except Exception:
                data = None
            if res.returncode != 0 or not isinstance(data, dict) or data.get("deferred_work_lease") is not True:
                return False, f"acp_reload_not_blocked_in_{mode}"

        res_none = subprocess.run(
            [sys.executable, "-B", str(acp_reload), "--dry-run", "--json"],
            env=dict(base_env, TEST_LEASE_MODE="NONE"),
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        raw_none = (res_none.stdout or "").strip()
        try:
            data_none = json.loads(raw_none.splitlines()[-1]) if raw_none else None
        except Exception:
            data_none = None
        if (
            res_none.returncode != 0
            or not isinstance(data_none, dict)
            or data_none.get("ok") is not True
            or data_none.get("deferred_work_lease") is True
            or data_none.get("mode") != "gentle_idle"
        ):
            return False, "acp_reload_failed_normal_dry_run_in_NONE"
    return True, "ok"


def _parse_systemd_unit(path: pathlib.Path) -> Dict[str, Dict[str, str]]:
    sections: Dict[str, Dict[str, str]] = {}
    cur = ""
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]") and len(line) > 2:
            cur = line[1:-1].strip()
            sections.setdefault(cur, {})
            continue
        if "=" in line and cur:
            k, v = line.split("=", 1)
            sections[cur][k.strip()] = v.strip()
    return sections


def _extract_exec_target(exec_start: str, unit_home: pathlib.Path) -> Optional[pathlib.Path]:
    toks = shlex.split(exec_start or "")
    if not toks:
        return None
    skip_bins = {"env", "bash", "/bin/bash", "sh", "/bin/sh", "python3", "/usr/bin/python3"}
    idx = 0
    while idx < len(toks):
        tok = toks[idx]
        if tok in skip_bins or (idx > 0 and toks[idx - 1] in skip_bins and tok.startswith("-")):
            idx += 1
            continue
        if "=" in tok and not tok.startswith(("/", "%", ".")):
            idx += 1
            continue
        expanded = tok.replace("%h", str(unit_home))
        return pathlib.Path(expanded)
    return None


def _audit_systemd_units(
    systemd_unit_dir: pathlib.Path,
    *,
    wrapper_repair: Optional[pathlib.Path],
    acp_reload: Optional[pathlib.Path],
) -> tuple[bool, str, Dict[str, Any]]:
    if not systemd_unit_dir.is_dir():
        return False, "systemd_unit_dir_missing", {}
    if (
        systemd_unit_dir.name == "user"
        and systemd_unit_dir.parent.name == "systemd"
        and systemd_unit_dir.parent.parent.name == ".config"
        and len(systemd_unit_dir.parts) >= 4
    ):
        unit_home = systemd_unit_dir.parents[2]
    else:
        unit_home = pathlib.Path(os.environ.get("HOME") or pathlib.Path.home())
    details: Dict[str, Any] = {}

    checks = [
        ("agy-wrapper-repair.path", "Path", "agy-wrapper-repair.service", wrapper_repair),
        ("agy-wrapper-repair.timer", "Timer", "agy-wrapper-repair.service", wrapper_repair),
        ("agy-acp-reload.timer", "Timer", "agy-acp-reload.service", acp_reload),
    ]
    for trigger_name, sec_name, default_svc, expected_script in checks:
        trig_path = systemd_unit_dir / trigger_name
        if not trig_path.is_file():
            return False, f"missing_unit:{trigger_name}", details
        trig_ini = _parse_systemd_unit(trig_path)
        svc_name = (trig_ini.get(sec_name) or {}).get("Unit") or default_svc
        svc_path = systemd_unit_dir / svc_name
        if not svc_path.is_file():
            return False, f"missing_service:{svc_name}", details
        svc_ini = _parse_systemd_unit(svc_path)
        exec_raw = (svc_ini.get("Service") or {}).get("ExecStart") or ""
        dropin_dir = systemd_unit_dir / f"{svc_name}.d"
        if dropin_dir.is_dir():
            for conf in sorted(dropin_dir.glob("*.conf")):
                for raw in conf.read_text(encoding="utf-8", errors="replace").splitlines():
                    ln = raw.strip()
                    if ln.startswith("ExecStart="):
                        val = ln.split("=", 1)[1].strip()
                        exec_raw = val if val else ""
        exec_target = _extract_exec_target(exec_raw, unit_home)
        details[trigger_name] = {"service": svc_name, "exec_start": exec_raw, "resolved_target": str(exec_target) if exec_target else None}
        if exec_target is None:
            return False, f"missing_execstart:{svc_name}", details
        if expected_script is not None and exec_target.resolve() != expected_script.resolve():
            return False, f"execstart_mismatch:{svc_name}:{exec_target}!={expected_script}", details
    return True, "ok", details


def _check_wrapper_bin(btxt: str) -> bool:
    """Accept single-layer thin wrapper to libexec/agy or legacy suppressed agy-swap wrapper."""
    active_lines = [
        ln.strip()
        for ln in btxt.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    is_single_layer = (
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" in btxt
        and any("libexec/agy" in ln and "exec" in ln for ln in active_lines)
        and not any("agy-swap" in ln or "--sync-session" in ln for ln in active_lines)
    )
    is_legacy_suppressed = (
        "AGY_SWAP_NO_AUTO:-0" in btxt
        and "AGY_SWAP_SKIP_SYNC:-0" in btxt
    )
    return is_single_layer or is_legacy_suppressed


def audit_wrappers_and_timers(
    *,
    wrapper_bin: pathlib.Path,
    wrapper_libexec: pathlib.Path,
    adapter_py: pathlib.Path,
    wrapper_repair: Optional[pathlib.Path] = None,
    acp_reload: Optional[pathlib.Path] = None,
    shim_template: Optional[pathlib.Path] = None,
    wrapper_hook: Optional[pathlib.Path] = None,
    systemd_unit_dir: Optional[pathlib.Path] = None,
    wrapper_env_overrides: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Audit S2c wrapper suppressions and P0-4 behavioral repair/ACP lease-gate + systemd ExecStart closure."""
    bin_ok = False
    if wrapper_bin.is_file():
        btxt = wrapper_bin.read_text(encoding="utf-8", errors="replace")
        bin_ok = _check_wrapper_bin(btxt)

    lib_ok = False
    if wrapper_libexec.is_file():
        ltxt = wrapper_libexec.read_text(encoding="utf-8", errors="replace")
        lib_ok = ("AGY_FOLLOW_SKIP:-0" in ltxt) and ("managed-by=dsh-agy-shim" in ltxt)

    shim_ok = True
    if shim_template is not None:
        if not shim_template.is_file():
            shim_ok = False
        else:
            stxt = shim_template.read_text(encoding="utf-8", errors="replace")
            shim_ok = ("AGY_FOLLOW_SKIP:-0" in stxt) and ("managed-by=dsh-agy-shim" in stxt)

    adapter_ok = _check_adapter_suppressions(adapter_py)
    ovr = wrapper_env_overrides or {}
    unsuppressed_overrides = [
        k for k in ("AGY_SWAP_NO_AUTO", "AGY_SWAP_SKIP_SYNC", "AGY_FOLLOW_SKIP")
        if k in ovr and str(ovr[k]) != "1"
    ]

    repair_ok = False
    repair_reason = "missing"
    if wrapper_repair is not None and wrapper_repair.is_file():
        rtxt = wrapper_repair.read_text(encoding="utf-8", errors="replace")
        if "AGY_FOLLOW_SKIP" not in rtxt:
            repair_reason = "wrapper_repair_lacks_skip_guard"
        else:
            repair_ok, repair_reason = _behavior_check_wrapper_repair(wrapper_repair)

    acp_ok = False
    acp_reason = "missing"
    if acp_reload is not None and acp_reload.is_file():
        acp_ok, acp_reason = _behavior_check_acp_reload(acp_reload)

    hook_ok = True
    hook_reason = "not_checked"
    if wrapper_hook is not None:
        hook_ok = False
        hook_reason = "missing"
        if wrapper_hook.is_file():
            htxt = wrapper_hook.read_text(encoding="utf-8", errors="replace")
            has_wl_hook = ("lease status" in htxt or "work_lease" in htxt) and ("ACTIVE" in htxt and "DRAINING" in htxt and "QUARANTINED" in htxt)
            has_skip_hook = "AGY_FOLLOW_SKIP" in htxt
            hook_ok = has_wl_hook and has_skip_hook
            hook_reason = "ok" if hook_ok else "wrapper_hook_lacks_work_lease_or_skip_guard"

    systemd_ok = True
    systemd_reason = "not_checked"
    systemd_execstart: Dict[str, Any] = {}
    if systemd_unit_dir is not None:
        systemd_ok, systemd_reason, systemd_execstart = _audit_systemd_units(
            systemd_unit_dir,
            wrapper_repair=wrapper_repair,
            acp_reload=acp_reload,
        )

    return {
        "wrappers_honor_suppression": bin_ok and lib_ok and shim_ok,
        "adapter_sets_suppressions": adapter_ok,
        "unsuppressed_overrides": unsuppressed_overrides,
        "wrapper_repair_closed": repair_ok,
        "wrapper_repair_reason": repair_reason,
        "acp_reload_closed": acp_ok,
        "acp_reload_reason": acp_reason,
        "wrapper_hook_closed": hook_ok,
        "wrapper_hook_reason": hook_reason,
        "systemd_units_closed": systemd_ok,
        "systemd_units_reason": systemd_reason,
        "systemd_execstart": systemd_execstart,
    }


def _load_worker_toggle_info(ruoyu_dir: pathlib.Path) -> Optional[tuple[bool, str]]:
    ls_path = ruoyu_dir / "scripts" / "agy_autopilot" / "lease_scope.py"
    if not ls_path.is_file():
        return None
    mod_name = "_preflight_lease_scope"
    spec = importlib.util.spec_from_file_location(mod_name, str(ls_path))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    prev_mod = sys.modules.get(mod_name)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        if prev_mod is None:
            sys.modules.pop(mod_name, None)
        else:
            sys.modules[mod_name] = prev_mod
    if hasattr(mod, "get_work_lease_toggle_info"):
        val, src = mod.get_work_lease_toggle_info()
        return bool(val), str(src)
    if hasattr(mod, "is_work_lease_enabled"):
        return bool(mod.is_work_lease_enabled()), "legacy_env_only"
    return None


def run_deploy_preflight(
    *,
    pool_dir: pathlib.Path,
    ruoyu_dir: pathlib.Path,
    target_mode: str = "unified_on",
    wrapper_bin: Optional[pathlib.Path] = None,
    wrapper_libexec: Optional[pathlib.Path] = None,
    wrapper_repair: Optional[pathlib.Path] = None,
    acp_reload: Optional[pathlib.Path] = None,
    shim_template: Optional[pathlib.Path] = None,
    systemd_unit_dir: Optional[pathlib.Path] = None,
    wrapper_env_overrides: Optional[Dict[str, str]] = None,
    require_live_daemon: Optional[bool] = None,
    locked_manifest: Optional[Dict[str, Any]] = None,
    enforce_clean_git: bool = False,
) -> Dict[str, Any]:
    """Productized deployment preflight gate checking P0-1..P0-4, S2c, S5a2, S5b, and dual_model_gate."""
    paths = get_paths()
    home = pathlib.Path(paths["HOME"])
    w_bin = wrapper_bin or (home / ".local" / "bin" / "agy")
    w_lib = wrapper_libexec or (home / ".local" / "libexec" / "agy")
    w_rep = wrapper_repair if wrapper_repair is not None else (home / ".local" / "bin" / "agy-wrapper-repair")
    w_acp = acp_reload if acp_reload is not None else (home / ".local" / "bin" / "agy-acp-reload")
    w_shim = shim_template if shim_template is not None else (home / ".local" / "share" / "dsh" / "agy-shim.sh")
    w_unit_dir = systemd_unit_dir if systemd_unit_dir is not None else (home / ".config" / "systemd" / "user")

    blockers: List[Dict[str, Any]] = []
    checks: Dict[str, Any] = {}

    # 1. P0-3: Duplicate defs & baseline/git solidity
    dup_chk = check_no_duplicate_defs(pool_dir / "agy_follow_lib" / "daemon_loop.py")
    checks["daemon_loop_no_duplicate_defs"] = dup_chk
    if not dup_chk["ok"]:
        blockers.append({
            "code": "P03_duplicate_defs_in_daemon_loop",
            "reason": f"daemon_loop.py has duplicate definitions: {dup_chk.get('duplicates')}",
        })

    if enforce_clean_git:
        git_pool = check_git_clean_or_locked(pool_dir, locked_manifest=locked_manifest, repo_key="agy-account-pool")
        git_ruoyu = check_git_clean_or_locked(ruoyu_dir, locked_manifest=locked_manifest, repo_key="ruoyu-film-daily")
        checks["pool_baseline_solid"] = git_pool
        checks["ruoyu_baseline_solid"] = git_ruoyu
        if not git_pool["ok"]:
            blockers.append({"code": "P03_pool_baseline_unsolidified", "reason": git_pool.get("reason", "dirty")})
        if not git_ruoyu["ok"]:
            blockers.append({"code": "P03_ruoyu_baseline_unsolidified", "reason": git_ruoyu.get("reason", "dirty")})

    # 2. Pool capability & readonly lease status
    has_wl_mod = (pool_dir / "agy_follow_lib" / "work_lease.py").is_file()
    wl_status = get_work_lease_status_readonly()
    checks["pool_work_lease_capable"] = has_wl_mod and isinstance(wl_status, dict) and ("state" in wl_status)
    if target_mode == "unified_on" and not checks["pool_work_lease_capable"]:
        blockers.append({
            "code": "S5b_legacy_daemon_detected",
            "reason": "agy-account-pool lacks work_lease module or readonly status capability",
        })

    # 3. Worker capability
    ls_mod = ruoyu_dir / "scripts" / "agy_autopilot" / "lease_scope.py"
    adapter_py = ruoyu_dir / "scripts" / "agy_autopilot" / "adapter.py"
    adapter_src = adapter_py.read_text(encoding="utf-8") if adapter_py.is_file() else ""
    worker_capable = ls_mod.is_file() and "WorkLeaseClient" in adapter_src and "is_work_lease_enabled" in adapter_src
    checks["worker_work_lease_capable"] = worker_capable
    if target_mode == "unified_on" and not worker_capable:
        blockers.append({
            "code": "upgrade_order_worker_not_upgraded",
            "reason": "ruoyu-film-daily lacks lease_scope.py or adapter work_lease integration",
        })

    # 4. P0-2: Cross-process toggle source alignment
    d_on, d_src = get_work_lease_toggle_info()
    w_info = _load_worker_toggle_info(ruoyu_dir)
    if w_info is None:
        w_on, w_src = False, "missing"
    else:
        w_on, w_src = w_info
    checks["daemon_lease_on"] = d_on
    checks["daemon_toggle_source"] = d_src
    checks["worker_lease_on"] = w_on
    checks["worker_toggle_source"] = w_src

    if d_on != w_on or (d_src != w_src and w_src == "legacy_env_only"):
        if d_on and not w_on:
            blockers.append({
                "code": "S5a2_worker_lease_disabled_mismatch",
                "reason": f"Daemon enabled ({d_src}) while worker disabled ({w_src})",
            })
        else:
            blockers.append({
                "code": "P02_toggle_source_mismatch",
                "reason": f"Daemon ({d_on}, {d_src}) vs worker ({w_on}, {w_src}) toggle mismatch",
            })
    if w_on and not checks["pool_work_lease_capable"]:
        blockers.append({
            "code": "S5b_worker_on_with_legacy_daemon",
            "reason": "Worker enabled while pool lacks work_lease capability",
        })
    if target_mode == "unified_on" and not (d_on and w_on):
        blockers.append({
            "code": "unified_on_toggles_not_enabled",
            "reason": f"target_mode=unified_on requires daemon=1 and worker=1 (got daemon={d_on}, worker={w_on})",
        })
    if target_mode == "off" and (d_on or w_on):
        blockers.append({
            "code": "off_mode_toggle_unexpectedly_on",
            "reason": f"target_mode=off expects toggles disabled (got daemon={d_on}, worker={w_on})",
        })

    # 5. P0-1: Running live daemon process verification
    need_live = (target_mode == "unified_on") if require_live_daemon is None else bool(require_live_daemon)
    if need_live:
        live_chk = audit_live_daemon(
            pathlib.Path(paths["STATE_PATH"]),
            pool_dir,
            expected_work_lease_enabled=d_on,
        )
        checks["live_daemon"] = live_chk
        if not live_chk["ok"]:
            blockers.append({
                "code": "S5b_live_daemon_stale_or_missing",
                "reason": f"Live watch daemon check failed: {live_chk.get('reason')}",
            })
    else:
        checks["live_daemon"] = {"skipped": True, "target_mode": target_mode}

    # 6. S2c & P0-4: Wrappers + wrapper-repair + ACP reload closure
    wrap_chk = audit_wrappers_and_timers(
        wrapper_bin=w_bin,
        wrapper_libexec=w_lib,
        adapter_py=adapter_py,
        wrapper_repair=w_rep,
        acp_reload=w_acp,
        shim_template=w_shim,
        wrapper_hook=(pool_dir / "agy-follow-wrapper-hook") if (pool_dir / "agy-follow-wrapper-hook").exists() else None,
        systemd_unit_dir=w_unit_dir,
        wrapper_env_overrides=wrapper_env_overrides,
    )
    checks.update(wrap_chk)
    if target_mode == "unified_on":
        if not wrap_chk["wrappers_honor_suppression"] or not wrap_chk["adapter_sets_suppressions"] or wrap_chk["unsuppressed_overrides"]:
            blockers.append({
                "code": "S2c_outer_wrapper_unsuppressed",
                "reason": "Outer wrapper suppression incomplete or overridden",
            })
        if not wrap_chk["wrapper_repair_closed"]:
            blockers.append({
                "code": "P04_wrapper_repair_unclosed",
                "reason": wrap_chk["wrapper_repair_reason"],
            })
        if not wrap_chk["acp_reload_closed"]:
            blockers.append({
                "code": "P04_acp_reload_unclosed",
                "reason": wrap_chk["acp_reload_reason"],
            })
        if not wrap_chk["wrapper_hook_closed"]:
            blockers.append({
                "code": "P04_wrapper_hook_unclosed",
                "reason": wrap_chk["wrapper_hook_reason"],
            })
        if not wrap_chk["systemd_units_closed"]:
            blockers.append({
                "code": "P04_systemd_units_unclosed",
                "reason": wrap_chk["systemd_units_reason"],
            })

    # 7. Dual-model gate info
    pol = get_entitlement_policy()
    checks["dual_model_gate_enabled"] = bool(is_dual_model_gate_enabled())
    checks["dual_model_gate"] = {
        "enabled": bool(is_dual_model_gate_enabled()),
        "required_models": pol.get("required_models"),
        "policy_id": "hydrogen+neon",
    }

    return {
        "ok": len(blockers) == 0,
        "rc": 0 if not blockers else 2,
        "gate_rc": 0 if not blockers else 2,
        "allowed": len(blockers) == 0,
        "blockers": blockers,
        "checks": checks,
    }


def handle_preflight_cli(sub_argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="agy-account-follow preflight")
    ap.add_argument("--target-mode", choices=["unified_on", "off"], default="unified_on")
    ap.add_argument("--pool-dir", default=str(pathlib.Path(__file__).resolve().parent.parent))
    ap.add_argument("--ruoyu-dir", required=True)
    ap.add_argument("--wrapper-bin", default=None)
    ap.add_argument("--wrapper-libexec", default=None)
    ap.add_argument("--wrapper-repair", default=None)
    ap.add_argument("--acp-reload", default=None)
    ap.add_argument("--shim-template", default=None)
    ap.add_argument("--systemd-unit-dir", default=None)
    ap.add_argument("--require-live-daemon", action="store_true", default=None)
    ap.add_argument("--no-require-live-daemon", action="store_false", dest="require_live_daemon")
    ap.add_argument("--enforce-clean-git", action="store_true")
    ap.add_argument("--locked-manifest", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(sub_argv)

    locked = read_json(args.locked_manifest) if args.locked_manifest else None
    res = run_deploy_preflight(
        pool_dir=pathlib.Path(args.pool_dir),
        ruoyu_dir=pathlib.Path(args.ruoyu_dir),
        target_mode=args.target_mode,
        wrapper_bin=pathlib.Path(args.wrapper_bin) if args.wrapper_bin else None,
        wrapper_libexec=pathlib.Path(args.wrapper_libexec) if args.wrapper_libexec else None,
        wrapper_repair=pathlib.Path(args.wrapper_repair) if args.wrapper_repair else None,
        acp_reload=pathlib.Path(args.acp_reload) if args.acp_reload else None,
        shim_template=pathlib.Path(args.shim_template) if args.shim_template else None,
        systemd_unit_dir=pathlib.Path(args.systemd_unit_dir) if args.systemd_unit_dir else None,
        require_live_daemon=args.require_live_daemon,
        locked_manifest=locked if isinstance(locked, dict) else None,
        enforce_clean_git=bool(args.enforce_clean_git),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    return int(res["rc"])


def handle_apply_manifest_cli(sub_argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="agy-account-follow apply-manifest")
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--repo-key", required=True, choices=["agy-account-pool", "ruoyu-film-daily", "host-wrappers"])
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--patch", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--require-clean-git", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(sub_argv)

    manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8"))
    res = strict_apply_with_manifest(
        pathlib.Path(args.repo_dir),
        args.repo_key,
        manifest,
        pathlib.Path(args.patch),
        dry_run=bool(args.dry_run),
        allow_no_git_with_manifest=not bool(args.require_clean_git),
    )
    print(json.dumps(res, ensure_ascii=False, indent=None if args.json else 2))
    return int(res.get("rc", 0 if res.get("ok") else 2))


def handle_rollback_manifest_cli(sub_argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="agy-account-follow rollback-manifest")
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--repo-key", required=True, choices=["agy-account-pool", "ruoyu-film-daily", "host-wrappers"])
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--patch", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--require-clean-git", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(sub_argv)

    manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8"))
    res = strict_rollback_with_manifest(
        pathlib.Path(args.repo_dir),
        args.repo_key,
        manifest,
        pathlib.Path(args.patch),
        dry_run=bool(args.dry_run),
        allow_no_git_with_manifest=not bool(args.require_clean_git),
    )
    print(json.dumps(res, ensure_ascii=False, indent=None if args.json else 2))
    return int(res.get("rc", 0 if res.get("ok") else 2))
