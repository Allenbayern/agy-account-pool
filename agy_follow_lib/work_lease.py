# -*- coding: utf-8 -*-
"""Production cgroup v2 work_lease state machine, liveness probe, and switch gate.

Pure Python 3 standard library. Uses an independent state file (`work_lease.json`,
0600) under `acquire_lock` (`agy-follow.lock`) so `agy-follow-state.json` and
`manual_pin` semantics remain untouched and rollback-safe.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import (
    WORK_LEASE_DEFAULT_TTL_SECONDS,
    WORK_LEASE_MAX_TOTAL_TTL_SECONDS,
    WORK_LEASE_MAX_TTL_SECONDS,
    WORK_LEASE_MIN_TTL_SECONDS,
    WORK_LEASE_RENEW_STEP_SECONDS,
    WORK_LEASE_STOP_RESERVE_SECONDS,
    account_alias,
    acquire_lock,
    get_paths,
    get_work_lease_toggle_info,
    is_work_lease_enabled,
    log,
    redact_text,
)

SCHEMA_VERSION = 1
# v2: the drift digest only hashes stable identity fields (email / refresh_token).
# Access tokens and expiry rotate on every normal OAuth refresh and must never be
# treated as an external writer touching credentials.
CRED_DIGEST_VERSION = 2

_VALID_LEASE_STATES = frozenset({"ACTIVE", "DRAINING", "QUARANTINED"})
_STICKY_QUARANTINE_REASONS = frozenset({
    "external_writer_drift_detected",
    "cgroup_path_reused_identity_mismatch",
    "scope_disappeared_while_alive",
    "cgroup_root_unavailable",
    "cgroup_probe_timeout",
    "cgroup_read_error",
    "liveness_unknown",
})

_TOKEN_ARGV_RE = re.compile(r"(?:^--token(?:=|$)|wl_tok_|SYNTH_SECRET_)")


class WorkLeaseBlockedError(RuntimeError):
    """Raised by low-level credential writers when an active/draining/quarantined lease blocks writes."""

    def __init__(self, entrypoint: str, verdict: Dict[str, Any]) -> None:
        super().__init__(f"work_lease_blocked:{entrypoint}:{verdict.get('reason')}")
        self.entrypoint = entrypoint
        self.verdict = dict(verdict)


class StateCorruptionError(RuntimeError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def check_argv_for_forbidden_secrets(argv_list: List[str]) -> Optional[str]:
    """Return offending reason if argv contains --token or plaintext wl_tok_."""
    for arg in argv_list:
        s = str(arg)
        if s == "--token" or s.startswith("--token=") or "wl_tok_" in s or "SYNTH_SECRET_" in s:
            return "forbidden_secret_in_argv"
    return None


@dataclasses.dataclass(frozen=True)
class LeasePolicyConfig:
    default_ttl_sec: float = float(WORK_LEASE_DEFAULT_TTL_SECONDS)
    min_ttl_sec: float = float(WORK_LEASE_MIN_TTL_SECONDS)
    max_ttl_sec: float = float(WORK_LEASE_MAX_TTL_SECONDS)
    max_total_ttl_sec: float = float(WORK_LEASE_MAX_TOTAL_TTL_SECONDS)
    stop_reserve_sec: float = float(WORK_LEASE_STOP_RESERVE_SECONDS)
    renew_step_sec: float = float(WORK_LEASE_RENEW_STEP_SECONDS)


@dataclasses.dataclass
class ClockSource:
    wall_fn: Callable[[], float] = time.time
    mono_fn: Callable[[], float] = time.monotonic

    def wall(self) -> float:
        return float(self.wall_fn())

    def mono(self) -> float:
        return float(self.mono_fn())


@dataclasses.dataclass(frozen=True)
class ProcStatInfo:
    pid: int
    comm: str
    state: str
    ppid: int
    pgrp: int
    session: int
    starttime: int


@dataclasses.dataclass(frozen=True)
class CgroupScopeIdentity:
    scope_unit: str
    cgroup_rel_path: str
    cgroup_dev: int
    cgroup_ino: int
    parent_rel_path: str


@dataclasses.dataclass(frozen=True)
class LivenessReport:
    holder_status: str       # ALIVE | DEAD | ZOMBIE | PID_REUSED | BOOT_CHANGED | UNKNOWN
    pgid_status: str         # NON_EMPTY | EMPTY | UNKNOWN
    cgroup_status: str       # POPULATED | EMPTY | COLLECTED_EMPTY | PATH_REUSED | DISAPPEARED_WHILE_ALIVE | ROOT_UNAVAILABLE | TIMEOUT | READ_ERROR | NOT_TRACKED
    effective_occupied: str  # OCCUPIED | EMPTY | UNKNOWN | PATH_REUSED | DISAPPEARED_WHILE_ALIVE
    pgid_alive_pids: Tuple[int, ...] = ()
    cgroup_procs: Tuple[int, ...] = ()
    cgroup_populated: Optional[int] = None
    observed_ino: Optional[int] = None
    recorded_ino: Optional[int] = None
    detail: str = ""


class CgroupV2LivenessProbe:
    """Real Linux /proc + killpg + cgroup v2 probe (subclassable for fault injection)."""

    def __init__(self, cgroup_root: Path = Path("/sys/fs/cgroup")) -> None:
        self.cgroup_root = Path(cgroup_root)

    def read_boot_id(self) -> Optional[str]:
        try:
            return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        except OSError:
            return None

    def read_proc_stat(self, pid: int) -> Optional[ProcStatInfo]:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        except (FileNotFoundError, ProcessLookupError):
            return None
        rparen = raw.rfind(")")
        lparen = raw.find("(")
        if lparen == -1 or rparen == -1 or rparen <= lparen:
            raise OSError(errno.EINVAL, f"malformed /proc/{pid}/stat")
        comm = raw[lparen + 1 : rparen]
        rest = raw[rparen + 2 :].split()
        if len(rest) < 20:
            raise OSError(errno.EINVAL, f"short /proc/{pid}/stat")
        return ProcStatInfo(
            pid=pid,
            comm=comm,
            state=rest[0],
            ppid=int(rest[1]),
            pgrp=int(rest[2]),
            session=int(rest[3]),
            starttime=int(rest[19]),
        )

    def read_proc_cgroup_v2(self, pid: int) -> Optional[str]:
        try:
            raw = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
        except (FileNotFoundError, ProcessLookupError):
            return None
        for line in raw.splitlines():
            if line.startswith("0::"):
                return line[3:].strip()
        return None

    def is_cgroup2_root_live(self) -> bool:
        try:
            if not self.cgroup_root.is_dir():
                return False
            return (self.cgroup_root / "cgroup.controllers").exists()
        except OSError:
            return False

    def stat_cgroup_dir(self, cg_dir: Path) -> Tuple[int, int]:
        st = os.stat(str(cg_dir))
        return int(st.st_dev), int(st.st_ino)

    def read_cgroup_events_raw(self, cg_dir: Path) -> str:
        return (cg_dir / "cgroup.events").read_text(encoding="utf-8")

    def read_cgroup_procs_raw(self, cg_dir: Path) -> str:
        return (cg_dir / "cgroup.procs").read_text(encoding="utf-8")

    @staticmethod
    def parse_cgroup_events(raw: str) -> Dict[str, int]:
        parsed: Dict[str, int] = {}
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2:
                raise ValueError(f"malformed cgroup.events line: {line!r}")
            key, val = parts[0], parts[1]
            if val not in ("0", "1"):
                raise ValueError(f"invalid cgroup.events value for {key}: {val!r}")
            parsed[key] = int(val)
        if "populated" not in parsed:
            raise ValueError("cgroup.events missing populated key")
        return parsed

    @staticmethod
    def parse_cgroup_procs(raw: str) -> Tuple[int, ...]:
        pids: List[int] = []
        for line in raw.splitlines():
            s = line.strip()
            if not s:
                continue
            if not s.isdigit():
                raise ValueError(f"malformed cgroup.procs pid: {s!r}")
            pids.append(int(s))
        return tuple(sorted(set(pids)))

    def _scan_pgid_once(self, pgid: int) -> Tuple[List[ProcStatInfo], List[ProcStatInfo]]:
        alive: List[ProcStatInfo] = []
        zombies: List[ProcStatInfo] = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                st = self.read_proc_stat(pid)
            except (FileNotFoundError, ProcessLookupError):
                continue
            if st is None:
                continue
            if st.pgrp == pgid:
                if st.state in ("Z", "X", "x"):
                    zombies.append(st)
                else:
                    alive.append(st)
        return alive, zombies

    def killpg_probe(self, pgid: int) -> str:
        try:
            os.killpg(pgid, 0)
            return "EXISTS"
        except ProcessLookupError:
            return "ESRCH"
        except OSError:
            return "UNKNOWN"

    def inspect_holder_for_acquire(
        self,
        pid: int,
        pgid: int,
        expected_scope_unit: Optional[str] = None,
        require_cgroup_v2: bool = True,
    ) -> Tuple[Optional[ProcStatInfo], Optional[str], Optional[CgroupScopeIdentity], Optional[str]]:
        boot_id = self.read_boot_id()
        if not boot_id:
            return None, None, None, "boot_id_unreadable"
        try:
            st = self.read_proc_stat(pid)
        except OSError as exc:
            return None, boot_id, None, f"holder_stat_error:{exc.errno}"
        if st is None:
            return None, boot_id, None, "holder_not_found"
        if st.state in ("Z", "X", "x"):
            return None, boot_id, None, "holder_is_zombie"
        if st.pgrp != pgid:
            return None, boot_id, None, "holder_pgid_mismatch"

        if not require_cgroup_v2:
            return st, boot_id, None, None

        if not self.is_cgroup2_root_live():
            return None, boot_id, None, "cgroup2_root_unavailable"

        cg_rel = self.read_proc_cgroup_v2(pid)
        if not cg_rel or not cg_rel.startswith("/"):
            return None, boot_id, None, "holder_cgroup_v2_missing"
        scope_unit = Path(cg_rel).name
        if expected_scope_unit and scope_unit != expected_scope_unit:
            return None, boot_id, None, f"scope_unit_mismatch:expected={expected_scope_unit},got={scope_unit}"

        cg_dir = self.cgroup_root / cg_rel.lstrip("/")
        try:
            dev, ino = self.stat_cgroup_dir(cg_dir)
            ev = self.parse_cgroup_events(self.read_cgroup_events_raw(cg_dir))
            procs = self.parse_cgroup_procs(self.read_cgroup_procs_raw(cg_dir))
        except Exception as exc:
            return None, boot_id, None, f"cgroup_acquire_read_error:{type(exc).__name__}"

        if ev.get("populated") != 1 or pid not in procs:
            return None, boot_id, None, "holder_not_populated_in_cgroup"

        parent_rel = str(Path(cg_rel).parent)
        ident = CgroupScopeIdentity(
            scope_unit=scope_unit,
            cgroup_rel_path=cg_rel,
            cgroup_dev=dev,
            cgroup_ino=ino,
            parent_rel_path=parent_rel,
        )
        return st, boot_id, ident, None

    def _probe_holder_and_pgid(
        self, holder_pid: int, holder_pgid: int, expected_ticks: int
    ) -> Tuple[str, str, Tuple[int, ...], Optional[LivenessReport]]:
        try:
            holder_st = self.read_proc_stat(holder_pid)
        except OSError as exc:
            return "UNKNOWN", "UNKNOWN", (), LivenessReport(
                "UNKNOWN", "UNKNOWN", "READ_ERROR", "UNKNOWN", detail=f"holder_probe_error:{type(exc).__name__}"
            )

        if holder_st is None:
            holder_status = "DEAD"
        elif holder_st.starttime != expected_ticks:
            holder_status = "PID_REUSED"
        elif holder_st.state in ("Z", "X", "x"):
            holder_status = "ZOMBIE"
        else:
            holder_status = "ALIVE"

        try:
            alive_list, _ = self._scan_pgid_once(holder_pgid)
        except OSError as exc:
            return holder_status, "UNKNOWN", (), LivenessReport(
                holder_status, "UNKNOWN", "READ_ERROR", "UNKNOWN", detail=f"pgid_scan_error:{type(exc).__name__}"
            )

        alive_pids = tuple(sorted(x.pid for x in alive_list))
        if alive_pids:
            pgid_status = "NON_EMPTY"
        else:
            kp = self.killpg_probe(holder_pgid)
            if kp == "ESRCH":
                pgid_status = "EMPTY"
            elif kp == "UNKNOWN":
                pgid_status = "UNKNOWN"
            else:
                try:
                    alive2, zombie2 = self._scan_pgid_once(holder_pgid)
                except OSError as exc:
                    return holder_status, "UNKNOWN", (), LivenessReport(
                        holder_status, "UNKNOWN", "READ_ERROR", "UNKNOWN", detail=f"pgid_rescan_error:{type(exc).__name__}"
                    )
                if alive2:
                    alive_pids = tuple(sorted(x.pid for x in alive2))
                    pgid_status = "NON_EMPTY"
                elif zombie2:
                    pgid_status = "EMPTY"
                else:
                    pgid_status = "UNKNOWN"
        return holder_status, pgid_status, alive_pids, None

    def check_lease_liveness(self, lease: Dict[str, Any]) -> LivenessReport:
        cur_boot = self.read_boot_id()
        if not cur_boot:
            return LivenessReport("UNKNOWN", "UNKNOWN", "READ_ERROR", "UNKNOWN", detail="boot_id_unreadable")
        if cur_boot != lease.get("boot_id"):
            return LivenessReport("BOOT_CHANGED", "EMPTY", "EMPTY", "EMPTY", detail="boot_id_changed")

        holder_pid = int(lease["holder_pid"])
        holder_pgid = int(lease["holder_pgid"])
        expected_ticks = int(lease["holder_start_ticks"])

        holder_status, pgid_status, alive_pids, err_rep = self._probe_holder_and_pgid(
            holder_pid, holder_pgid, expected_ticks
        )
        if err_rep is not None:
            return err_rep

        cg_rel = lease.get("cgroup_rel_path")
        if not cg_rel:
            if holder_status == "UNKNOWN" or pgid_status == "UNKNOWN":
                eff = "UNKNOWN"
            elif pgid_status == "NON_EMPTY":
                eff = "OCCUPIED"
            else:
                eff = "EMPTY"
            return LivenessReport(
                holder_status=holder_status,
                pgid_status=pgid_status,
                cgroup_status="NOT_TRACKED",
                effective_occupied=eff,
                pgid_alive_pids=alive_pids,
                detail="pgid_only_mode",
            )

        rec_dev = int(lease["cgroup_dev"])
        rec_ino = int(lease["cgroup_ino"])
        parent_rel = str(lease.get("cgroup_parent_rel_path") or str(Path(cg_rel).parent))
        cg_dir = self.cgroup_root / str(cg_rel).lstrip("/")
        parent_dir = self.cgroup_root / parent_rel.lstrip("/")

        if not self.is_cgroup2_root_live():
            return LivenessReport(
                holder_status, pgid_status, "ROOT_UNAVAILABLE", "UNKNOWN",
                pgid_alive_pids=alive_pids, recorded_ino=rec_ino,
                detail="cgroup2_root_not_live",
            )

        try:
            obs_dev, obs_ino = self.stat_cgroup_dir(cg_dir)
        except TimeoutError as exc:
            return LivenessReport(
                holder_status, pgid_status, "TIMEOUT", "UNKNOWN",
                pgid_alive_pids=alive_pids, recorded_ino=rec_ino,
                detail=f"cgroup_stat_timeout:{exc}",
            )
        except FileNotFoundError:
            if not parent_dir.is_dir():
                return LivenessReport(
                    holder_status, pgid_status, "ROOT_UNAVAILABLE", "UNKNOWN",
                    pgid_alive_pids=alive_pids, recorded_ino=rec_ino,
                    detail="cgroup_parent_slice_missing",
                )
            if holder_status in ("ALIVE", "UNKNOWN") or pgid_status in ("NON_EMPTY", "UNKNOWN"):
                # Re-probe once to eliminate TOCTOU race where holder exited right between /proc probe and systemd cgroup collection
                holder_status, pgid_status, alive_pids, err_rep = self._probe_holder_and_pgid(
                    holder_pid, holder_pgid, expected_ticks
                )
                if err_rep is not None:
                    return err_rep
                if holder_status in ("ALIVE", "UNKNOWN") or pgid_status in ("NON_EMPTY", "UNKNOWN"):
                    return LivenessReport(
                        holder_status, pgid_status, "DISAPPEARED_WHILE_ALIVE", "DISAPPEARED_WHILE_ALIVE",
                        pgid_alive_pids=alive_pids, recorded_ino=rec_ino,
                        detail=f"scope_enoent_while_holder={holder_status}_pgid={pgid_status}",
                    )
            return LivenessReport(
                holder_status, pgid_status, "COLLECTED_EMPTY", "EMPTY",
                pgid_alive_pids=(), cgroup_procs=(), cgroup_populated=0,
                recorded_ino=rec_ino,
                detail="scope_collected_after_empty_on_live_cgroup2fs",
            )
        except OSError as exc:
            return LivenessReport(
                holder_status, pgid_status, "READ_ERROR", "UNKNOWN",
                pgid_alive_pids=alive_pids, recorded_ino=rec_ino,
                detail=f"cgroup_stat_error:{type(exc).__name__}:{exc.errno}",
            )

        if obs_dev != rec_dev or obs_ino != rec_ino:
            return LivenessReport(
                holder_status, pgid_status, "PATH_REUSED", "PATH_REUSED",
                pgid_alive_pids=alive_pids, observed_ino=obs_ino, recorded_ino=rec_ino,
                detail=f"cgroup_identity_mismatch:rec=({rec_dev},{rec_ino}),obs=({obs_dev},{obs_ino})",
            )

        try:
            events_raw = self.read_cgroup_events_raw(cg_dir)
            procs_raw = self.read_cgroup_procs_raw(cg_dir)
            ev = self.parse_cgroup_events(events_raw)
            procs = self.parse_cgroup_procs(procs_raw)
        except TimeoutError as exc:
            return LivenessReport(
                holder_status, pgid_status, "TIMEOUT", "UNKNOWN",
                pgid_alive_pids=alive_pids, observed_ino=obs_ino, recorded_ino=rec_ino,
                detail=f"cgroup_read_timeout:{exc}",
            )
        except (FileNotFoundError, OSError) as exc:
            if isinstance(exc, FileNotFoundError) or getattr(exc, "errno", None) in (errno.ENOENT, errno.ENODEV):
                if parent_dir.is_dir() and holder_status not in ("ALIVE", "UNKNOWN") and pgid_status == "EMPTY":
                    return LivenessReport(
                        holder_status, pgid_status, "COLLECTED_EMPTY", "EMPTY",
                        pgid_alive_pids=(), cgroup_procs=(), cgroup_populated=0,
                        observed_ino=obs_ino, recorded_ino=rec_ino,
                        detail="scope_collected_during_read",
                    )
                return LivenessReport(
                    holder_status, pgid_status, "DISAPPEARED_WHILE_ALIVE", "DISAPPEARED_WHILE_ALIVE",
                    pgid_alive_pids=alive_pids, observed_ino=obs_ino, recorded_ino=rec_ino,
                    detail=f"scope_vanished_during_read:holder={holder_status},pgid={pgid_status}",
                )
            return LivenessReport(
                holder_status, pgid_status, "READ_ERROR", "UNKNOWN",
                pgid_alive_pids=alive_pids, observed_ino=obs_ino, recorded_ino=rec_ino,
                detail=f"cgroup_read_error:{type(exc).__name__}:{getattr(exc, 'errno', None)}",
            )
        except ValueError as exc:
            return LivenessReport(
                holder_status, pgid_status, "READ_ERROR", "UNKNOWN",
                pgid_alive_pids=alive_pids, observed_ino=obs_ino, recorded_ino=rec_ino,
                detail=f"cgroup_parse_error:{exc}",
            )

        populated = ev["populated"]
        if populated == 0 and len(procs) > 0:
            return LivenessReport(
                holder_status, pgid_status, "READ_ERROR", "UNKNOWN",
                pgid_alive_pids=alive_pids, cgroup_procs=procs, cgroup_populated=populated,
                observed_ino=obs_ino, recorded_ino=rec_ino,
                detail="cgroup_contradiction:populated_0_but_procs_nonempty",
            )
        if populated == 1 or len(procs) > 0:
            return LivenessReport(
                holder_status, pgid_status, "POPULATED", "OCCUPIED",
                pgid_alive_pids=alive_pids, cgroup_procs=procs, cgroup_populated=populated,
                observed_ino=obs_ino, recorded_ino=rec_ino,
                detail=f"cgroup_populated=1,procs_count={len(procs)},pgid_status={pgid_status}",
            )

        if holder_status == "ALIVE" or pgid_status == "NON_EMPTY":
            return LivenessReport(
                holder_status, pgid_status, "DISAPPEARED_WHILE_ALIVE", "DISAPPEARED_WHILE_ALIVE",
                pgid_alive_pids=alive_pids, cgroup_procs=(), cgroup_populated=0,
                observed_ino=obs_ino, recorded_ino=rec_ino,
                detail="cgroup_empty_but_holder_or_pgid_still_alive",
            )
        if holder_status == "UNKNOWN" or pgid_status == "UNKNOWN":
            return LivenessReport(
                holder_status, pgid_status, "EMPTY", "UNKNOWN",
                pgid_alive_pids=alive_pids, cgroup_procs=(), cgroup_populated=0,
                observed_ino=obs_ino, recorded_ino=rec_ino,
                detail="cgroup_empty_but_proc_unknown",
            )
        return LivenessReport(
            holder_status, pgid_status, "EMPTY", "EMPTY",
            pgid_alive_pids=(), cgroup_procs=(), cgroup_populated=0,
            observed_ino=obs_ino, recorded_ino=rec_ino,
            detail="cgroup_populated_0_confirmed_empty",
        )


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(str(tmp_path), mode)
        os.replace(str(tmp_path), str(path))
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _atomic_write_json(path: Path, payload: Dict[str, Any], mode: int = 0o600) -> None:
    raw = (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    _atomic_write_bytes(path, raw, mode=mode)


def _compute_state_checksum(store: Dict[str, Any]) -> str:
    body = {k: v for k, v in store.items() if k != "state_checksum"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256_hex(canonical)


def _validate_lease_store(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise StateCorruptionError("state_not_dict")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise StateCorruptionError("schema_version_mismatch")
    required = {
        "schema_version",
        "generation",
        "credentials_sha256",
        "unmanaged_drift_alert",
        "work_lease",
        "state_checksum",
    }
    missing = required - set(data.keys())
    if missing:
        raise StateCorruptionError(f"missing_keys:{','.join(sorted(missing))}")
    if not isinstance(data.get("generation"), int) or isinstance(data.get("generation"), bool) or data["generation"] < 0:
        raise StateCorruptionError("invalid_generation")
    if not isinstance(data.get("unmanaged_drift_alert"), bool):
        raise StateCorruptionError("invalid_unmanaged_drift_alert")
    if not isinstance(data.get("credentials_sha256"), str) or len(data["credentials_sha256"]) != 64:
        raise StateCorruptionError("invalid_credentials_sha256")
    if "cred_digest_version" in data:
        cdv = data.get("cred_digest_version")
        if not isinstance(cdv, int) or isinstance(cdv, bool) or cdv < 1:
            raise StateCorruptionError("invalid_cred_digest_version")
    expected_ck = _compute_state_checksum(data)
    if not isinstance(data.get("state_checksum"), str) or not hmac.compare_digest(data["state_checksum"], expected_ck):
        raise StateCorruptionError("state_checksum_mismatch")

    lease = data["work_lease"]
    if lease is not None:
        if not isinstance(lease, dict):
            raise StateCorruptionError("invalid_work_lease_type")
        lease_req = {
            "lease_id",
            "generation",
            "ticket_id",
            "state",
            "account_alias",
            "owner_token_sha256",
            "holder_pid",
            "holder_pgid",
            "holder_start_ticks",
            "boot_id",
            "acquired_wall",
            "acquired_mono",
            "expires_wall",
            "expires_mono",
            "max_deadline_wall",
            "max_deadline_mono",
            "stop_reserve_sec",
            "renew_count",
        }
        lmissing = lease_req - set(lease.keys())
        if lmissing:
            raise StateCorruptionError(f"lease_missing_keys:{','.join(sorted(lmissing))}")
        if lease["state"] not in _VALID_LEASE_STATES:
            raise StateCorruptionError("invalid_lease_state")
        if not isinstance(lease["holder_pid"], int) or isinstance(lease["holder_pid"], bool) or lease["holder_pid"] <= 0:
            raise StateCorruptionError("invalid_holder_pid")
        if not isinstance(lease["holder_pgid"], int) or isinstance(lease["holder_pgid"], bool) or lease["holder_pgid"] <= 0:
            raise StateCorruptionError("invalid_holder_pgid")
        if not isinstance(lease["generation"], int) or isinstance(lease["generation"], bool) or lease["generation"] <= 0:
            raise StateCorruptionError("invalid_lease_generation")
        if not isinstance(lease["owner_token_sha256"], str) or len(lease["owner_token_sha256"]) != 64:
            raise StateCorruptionError("invalid_owner_token_sha256")
        if not isinstance(lease["boot_id"], str) or not lease["boot_id"]:
            raise StateCorruptionError("invalid_boot_id")
        for num_key in (
            "acquired_wall", "acquired_mono", "expires_wall", "expires_mono",
            "max_deadline_wall", "max_deadline_mono", "stop_reserve_sec",
        ):
            val = lease.get(num_key)
            if not isinstance(val, (int, float)) or isinstance(val, bool):
                raise StateCorruptionError(f"invalid_numeric:{num_key}")
    return data


def _project_credential_file(name: str, data: Any) -> Optional[Any]:
    """Stable identity projection of a credential file (volatile OAuth fields excluded)."""
    if not isinstance(data, dict):
        return None
    if name == "google_accounts.json":
        old = data.get("old")
        return {
            "active": str(data.get("active") or "").strip().lower(),
            "old": sorted(str(x).strip().lower() for x in old) if isinstance(old, list) else [],
        }
    token_block = data.get("token") if isinstance(data.get("token"), dict) else None
    tok = token_block if token_block is not None else data
    if "refresh_token" not in tok and "refresh_token" not in data:
        return None
    email = data.get("id_token_email")
    if not email:
        id_token = data.get("id_token") or tok.get("id_token")
        if isinstance(id_token, str) and id_token:
            from .switcher import extract_id_token_email

            email = extract_id_token_email(id_token)
    return {
        "refresh_token": str(tok.get("refresh_token") or data.get("refresh_token") or ""),
        "email": str(email or "").strip().lower(),
    }


def compute_cli_credentials_digest(paths_dict: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Identity-only digest used for external-writer drift detection.

    Only identity-bearing fields participate (active email, refresh_token, id_token
    email). Volatile fields (access_token / expiry / raw id_token) are intentionally
    excluded: the CLI rotates them hourly on normal OAuth refresh, which used to
    trigger false `external_writer_drift_detected` quarantines and freeze all
    auto-switching. Unparseable files fall back to raw bytes so corruption is still
    detected.
    """
    paths = paths_dict or get_paths()
    bundle = sorted(
        (
            Path(paths["OAUTH_CREDS"]),
            Path(paths["GOOGLE_ACCOUNTS"]),
            Path(paths["CLI_TOKEN"]),
            Path(paths["JETSKI_TOKEN"]),
            Path(paths["ANTIGRAVITY_TOKEN"]),
        ),
        key=lambda p: str(p),
    )
    h = hashlib.sha256()
    h.update(("cred-digest-v%d\n" % CRED_DIGEST_VERSION).encode("utf-8"))
    for p in bundle:
        h.update(p.name.encode("utf-8"))
        h.update(b"\x00")
        if not p.exists():
            h.update(b"<MISSING>")
            h.update(b"\n")
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            data = None
        proj = _project_credential_file(p.name, data) if data is not None else None
        if proj is None:
            h.update(b"raw\x00")
            h.update(raw)
        else:
            h.update(b"proj\x00")
            h.update(
                json.dumps(proj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
        h.update(b"\n")
    return h.hexdigest()


def _current_cli_account_identity() -> Tuple[str, str]:
    from .switcher import cli_identity
    email, _ = cli_identity()
    clean = (email or "").strip().lower()
    return account_alias(clean) or "unknown", sha256_hex(clean) if clean else ""


class WorkLeaseManager:
    """Production work_lease coordinator sharing `agy-follow.lock` with independent `work_lease.json`."""

    def __init__(
        self,
        lease_path: Optional[Path] = None,
        policy: Optional[LeasePolicyConfig] = None,
        clock: Optional[ClockSource] = None,
        probe: Optional[CgroupV2LivenessProbe] = None,
        cred_digest_fn: Optional[Callable[[], Optional[str]]] = None,
        identity_fn: Optional[Callable[[], Tuple[str, str]]] = None,
        enabled_fn: Optional[Callable[[], bool]] = None,
    ) -> None:
        self._lease_path_override = Path(lease_path) if lease_path is not None else None
        self.policy = policy or LeasePolicyConfig()
        self.clock = clock or ClockSource()
        self.probe = probe or CgroupV2LivenessProbe()
        self._cred_digest_fn = cred_digest_fn
        self._identity_fn = identity_fn
        self._enabled_fn = enabled_fn

    @property
    def lease_path(self) -> Path:
        if self._lease_path_override is not None:
            return self._lease_path_override
        return Path(get_paths()["WORK_LEASE_PATH"])

    def get_toggle_info(self) -> Tuple[bool, str]:
        if self._enabled_fn is not None:
            return bool(self._enabled_fn()), "override"
        return get_work_lease_toggle_info()

    def is_enabled(self) -> bool:
        enabled, _ = self.get_toggle_info()
        return bool(enabled)

    def _compute_credentials_digest(self) -> Optional[str]:
        if self._cred_digest_fn is not None:
            return self._cred_digest_fn()
        return compute_cli_credentials_digest()

    def _get_current_identity(self) -> Tuple[str, str]:
        if self._identity_fn is not None:
            return self._identity_fn()
        return _current_cli_account_identity()

    def _save_store_locked(self, store: Dict[str, Any]) -> None:
        store["state_checksum"] = _compute_state_checksum(store)
        _atomic_write_json(self.lease_path, store, mode=0o600)

    def _init_empty_store(self) -> Dict[str, Any]:
        cred_sha = self._compute_credentials_digest()
        if not cred_sha:
            raise StateCorruptionError("credentials_unreadable_on_init")
        alias, email_sha = self._get_current_identity()
        return {
            "schema_version": SCHEMA_VERSION,
            "generation": 0,
            "current_account_alias": alias,
            "current_account_email_sha256": email_sha,
            "credentials_sha256": cred_sha,
            "cred_digest_version": CRED_DIGEST_VERSION,
            "unmanaged_drift_alert": False,
            "work_lease": None,
        }

    def _load_store_locked(self, create_if_missing: bool = False) -> Optional[Dict[str, Any]]:
        lp = self.lease_path
        if not lp.exists():
            if not create_if_missing:
                return None
            store = self._init_empty_store()
            self._save_store_locked(store)
            return store
        raw_bytes = lp.read_bytes()
        if not raw_bytes.strip():
            raise StateCorruptionError("state_file_empty")
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except Exception:
            raise StateCorruptionError("state_invalid_json")
        return _validate_lease_store(data)

    def _handle_corruption_locked(self, exc: StateCorruptionError, entrypoint: str) -> Dict[str, Any]:
        lp = self.lease_path
        if lp.exists():
            try:
                raw = lp.read_bytes()
                digest = sha256_hex(raw)[:12]
                bak = lp.parent / f"{lp.name}.corrupted.{digest}.bak"
                if not bak.exists():
                    _atomic_write_bytes(bak, raw, mode=0o600)
            except OSError:
                pass
        log("WORK_LEASE_CORRUPTED entrypoint=%s reason=%s" % (redact_text(entrypoint), redact_text(exc.reason)))
        return {
            "ok": False,
            "allowed": False,
            "action": "none",
            "rc": 6,
            "reason": "state_corrupted_quarantined",
            "detail": redact_text(exc.reason),
            "acp_reload_requested": False,
        }

    def _reconcile_locked(self, store: Dict[str, Any], *, allow_toggle_drain: bool = False) -> Tuple[bool, Optional[LivenessReport]]:
        mutated = False
        mono_now = self.clock.mono()
        lease = store.get("work_lease")

        actual_sha = self._compute_credentials_digest()
        digest_version_stale = store.get("cred_digest_version") != CRED_DIGEST_VERSION
        if digest_version_stale:
            # Digest algorithm upgrade: re-anchor silently, never treat as drift.
            if actual_sha:
                store["credentials_sha256"] = actual_sha
                alias, email_sha = self._get_current_identity()
                store["current_account_alias"] = alias
                store["current_account_email_sha256"] = email_sha
            store["cred_digest_version"] = CRED_DIGEST_VERSION
            if lease is None and store.get("unmanaged_drift_alert"):
                store["unmanaged_drift_alert"] = False
            mutated = True
            log(
                "WORK_LEASE_DIGEST_UPGRADED version=%d acct=%s"
                % (CRED_DIGEST_VERSION, store.get("current_account_alias") or "?")
            )
        elif actual_sha is None or actual_sha != store["credentials_sha256"]:
            if lease is not None:
                if lease.get("quarantine_reason") != "external_writer_drift_detected":
                    lease["state"] = "QUARANTINED"
                    lease["quarantine_reason"] = "external_writer_drift_detected"
                    lease.setdefault("alerts", []).append("external_writer_drift_detected")
                    mutated = True
                    log("WORK_LEASE_DRIFT_QUARANTINE lease_id=%s" % lease["lease_id"])
            elif actual_sha is not None:
                # No lease in flight: an external credential write is not a protocol
                # violation. Re-anchor the baseline instead of permanently quarantining.
                store["credentials_sha256"] = actual_sha
                alias, email_sha = self._get_current_identity()
                store["current_account_alias"] = alias
                store["current_account_email_sha256"] = email_sha
                store.pop("last_clean_reclaim", None)
                if store.get("unmanaged_drift_alert"):
                    store["unmanaged_drift_alert"] = False
                mutated = True
                log("WORK_LEASE_BASELINE_REBASED reason=no_active_lease acct=%s" % alias)

        if lease is None:
            return mutated, None

        report = self.probe.check_lease_liveness(lease)
        lease["last_verified_mono"] = round(mono_now, 6)

        if report.holder_status == "BOOT_CHANGED":
            old_id = lease["lease_id"]
            store["work_lease"] = None
            store["generation"] += 1
            store.pop("last_clean_reclaim", None)
            log("WORK_LEASE_RECLAIMED lease_id=%s reason=boot_changed" % old_id)
            return True, report

        sticky_map = {
            "PATH_REUSED": "cgroup_path_reused_identity_mismatch",
            "DISAPPEARED_WHILE_ALIVE": "scope_disappeared_while_alive",
            "ROOT_UNAVAILABLE": "cgroup_root_unavailable",
            "TIMEOUT": "cgroup_probe_timeout",
            "READ_ERROR": "cgroup_read_error",
        }
        if report.cgroup_status in sticky_map or report.effective_occupied in ("UNKNOWN", "PATH_REUSED", "DISAPPEARED_WHILE_ALIVE"):
            q_reason = sticky_map.get(report.cgroup_status, "liveness_unknown")
            if lease["state"] != "QUARANTINED" or lease.get("quarantine_reason") != q_reason:
                lease["state"] = "QUARANTINED"
                lease["quarantine_reason"] = q_reason
                lease.setdefault("alerts", []).append(redact_text(f"{q_reason}:{report.detail}"))
                mutated = True
                log("WORK_LEASE_QUARANTINED lease_id=%s reason=%s" % (lease["lease_id"], q_reason))
            return mutated, report

        if lease["state"] == "QUARANTINED" and lease.get("quarantine_reason") in _STICKY_QUARANTINE_REASONS:
            return mutated, report

        if report.effective_occupied == "EMPTY":
            old_id = lease["lease_id"]
            old_state = lease["state"]
            old_gen = int(lease["generation"])
            old_tok_sha = lease["owner_token_sha256"]
            clean_active_reclaim = (
                old_state == "ACTIVE"
                and not store.get("unmanaged_drift_alert")
                and actual_sha == store["credentials_sha256"]
                and report.holder_status in ("DEAD", "ZOMBIE", "PID_REUSED")
                and report.pgid_status == "EMPTY"
                and report.cgroup_status in ("EMPTY", "COLLECTED_EMPTY")
            )
            store["work_lease"] = None
            store["generation"] += 1
            if clean_active_reclaim:
                store["last_clean_reclaim"] = {
                    "lease_id": old_id,
                    "generation": old_gen,
                    "reclaimed_store_generation": int(store["generation"]),
                    "owner_token_sha256": old_tok_sha,
                    "prev_state": old_state,
                    "cgroup_status": report.cgroup_status,
                }
            else:
                store.pop("last_clean_reclaim", None)
            log("WORK_LEASE_RECLAIMED lease_id=%s prev_state=%s cgroup_status=%s" % (old_id, old_state, report.cgroup_status))
            return True, report

        if report.holder_status in ("DEAD", "ZOMBIE", "PID_REUSED"):
            q_reason = (
                f"holder_{report.holder_status.lower()}_cgroup_still_populated"
                if report.cgroup_status == "POPULATED"
                else f"holder_{report.holder_status.lower()}_pgid_still_alive"
            )
            if lease["state"] != "QUARANTINED" or lease.get("quarantine_reason") != q_reason:
                lease["state"] = "QUARANTINED"
                lease["quarantine_reason"] = q_reason
                lease.setdefault("alerts", []).append(q_reason)
                mutated = True
                log("WORK_LEASE_QUARANTINED lease_id=%s reason=%s" % (lease["lease_id"], q_reason))
            return mutated, report

        enabled_now, toggle_source = self.get_toggle_info()
        if enabled_now:
            if not lease.get("armed_while_enabled", False):
                lease["armed_while_enabled"] = True
                mutated = True
        elif lease["state"] == "ACTIVE" and bool(lease.get("armed_while_enabled", True)):
            if allow_toggle_drain or toggle_source == "config:work_lease_enabled":
                lease["state"] = "DRAINING"
                lease["drain_reason"] = "feature_toggle_disabled"
                mutated = True
                log("WORK_LEASE_DRAINING lease_id=%s reason=feature_toggle_disabled" % lease["lease_id"])
                return mutated, report

        if mono_now >= lease["max_deadline_mono"]:
            if lease["state"] == "ACTIVE":
                lease["state"] = "DRAINING"
                lease["drain_reason"] = "max_deadline_reached"
                mutated = True
                log("WORK_LEASE_DRAINING lease_id=%s reason=max_deadline_reached" % lease["lease_id"])
            return mutated, report

        if mono_now >= lease["expires_mono"]:
            if lease["state"] == "ACTIVE":
                lease["state"] = "DRAINING"
                lease["drain_reason"] = "ttl_expired"
                mutated = True
                log("WORK_LEASE_DRAINING lease_id=%s reason=ttl_expired" % lease["lease_id"])
            return mutated, report

        return mutated, report

    def _public_status_view(self, store: Optional[Dict[str, Any]], report: Optional[LivenessReport] = None) -> Dict[str, Any]:
        enabled = self.is_enabled()
        if store is None:
            return {
                "ok": True,
                "rc": 0,
                "enabled": enabled,
                "state": "NONE",
                "generation": 0,
                "unmanaged_drift_alert": False,
                "work_lease": None,
                "liveness": None,
            }
        lease = store.get("work_lease")
        mono_now = self.clock.mono()
        lease_view = None
        top_state = "QUARANTINED" if store.get("unmanaged_drift_alert") else "NONE"
        if lease is not None:
            top_state = lease["state"]
            rem_ttl = max(0.0, lease["expires_mono"] - mono_now)
            rem_cap = max(0.0, lease["max_deadline_mono"] - mono_now)
            eff_work_rem = max(0.0, min(lease["expires_mono"], lease["max_deadline_mono"]) - lease["stop_reserve_sec"] - mono_now)
            lease_view = {
                "lease_id": lease["lease_id"],
                "generation": lease["generation"],
                "ticket_id": lease["ticket_id"],
                "state": lease["state"],
                "account_alias": lease["account_alias"],
                "holder_pid": lease["holder_pid"],
                "holder_pgid": lease["holder_pgid"],
                "scope_unit": lease.get("scope_unit"),
                "cgroup_rel_path": lease.get("cgroup_rel_path"),
                "cgroup_dev": lease.get("cgroup_dev"),
                "cgroup_ino": lease.get("cgroup_ino"),
                "renew_count": lease.get("renew_count", 0),
                "remaining_ttl_sec": round(rem_ttl, 3),
                "remaining_cap_sec": round(rem_cap, 3),
                "remaining_work_budget_sec": round(eff_work_rem, 3),
                "drain_reason": lease.get("drain_reason"),
                "quarantine_reason": lease.get("quarantine_reason"),
                "alerts": list(lease.get("alerts", [])),
            }
        return {
            "ok": True,
            "rc": 0,
            "enabled": enabled,
            "state": top_state,
            "generation": store["generation"],
            "current_account_alias": store.get("current_account_alias"),
            "unmanaged_drift_alert": bool(store.get("unmanaged_drift_alert", False)),
            "work_lease": lease_view,
            "liveness": dataclasses.asdict(report) if report else None,
        }

    def status_readonly(self) -> Dict[str, Any]:
        """Strictly read-only status snapshot (never creates or writes work_lease.json)."""
        lp = self.lease_path
        if not lp.exists():
            return self._public_status_view(None, None)
        try:
            raw = lp.read_bytes()
            if not raw.strip():
                return {"ok": False, "rc": 6, "enabled": self.is_enabled(), "state": "QUARANTINED", "reason": "state_file_empty", "work_lease": None}
            store = _validate_lease_store(json.loads(raw.decode("utf-8")))
        except Exception as exc:
            return {"ok": False, "rc": 6, "enabled": self.is_enabled(), "state": "QUARANTINED", "reason": redact_text(str(exc)), "work_lease": None}
        lease = store.get("work_lease")
        report = self.probe.check_lease_liveness(lease) if lease is not None else None
        return self._public_status_view(store, report)

    def status(self, *, allow_toggle_drain: bool = False) -> Dict[str, Any]:
        with acquire_lock(nonblocking=False):
            if not self.lease_path.exists():
                return self._public_status_view(None, None)
            try:
                store = self._load_store_locked(create_if_missing=False)
            except StateCorruptionError as exc:
                return self._handle_corruption_locked(exc, "lease_status")
            assert store is not None
            mutated, report = self._reconcile_locked(store, allow_toggle_drain=allow_toggle_drain)
            if mutated:
                self._save_store_locked(store)
            return self._public_status_view(store, report)

    def acquire(
        self,
        ticket_id: str,
        holder_pid: int,
        holder_pgid: int,
        ttl_sec: Optional[float] = None,
        max_total_ttl_sec: Optional[float] = None,
        stop_reserve_sec: Optional[float] = None,
        expected_scope_unit: Optional[str] = None,
        require_cgroup_v2: bool = True,
        expected_account_alias: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not ticket_id or not str(ticket_id).strip():
            return {"ok": False, "rc": 2, "reason": "invalid_ticket_id"}
        ttl = self.policy.default_ttl_sec if ttl_sec is None else float(ttl_sec)
        max_total = self.policy.max_total_ttl_sec if max_total_ttl_sec is None else float(max_total_ttl_sec)
        stop_res = self.policy.stop_reserve_sec if stop_reserve_sec is None else float(stop_reserve_sec)
        if ttl < self.policy.min_ttl_sec or ttl > self.policy.max_ttl_sec:
            return {"ok": False, "rc": 2, "reason": "invalid_ttl"}
        if max_total < ttl or stop_res < 0 or stop_res >= ttl:
            return {"ok": False, "rc": 2, "reason": "invalid_ttl_params"}

        with acquire_lock(nonblocking=False):
            if not self.is_enabled():
                if self.lease_path.exists():
                    try:
                        store = self._load_store_locked(create_if_missing=False)
                        if store is not None:
                            mutated, _ = self._reconcile_locked(store)
                            if mutated:
                                self._save_store_locked(store)
                    except StateCorruptionError as exc:
                        return self._handle_corruption_locked(exc, "lease_acquire")
                return {"ok": False, "rc": 6, "reason": "work_lease_disabled"}

            try:
                store = self._load_store_locked(create_if_missing=True)
            except StateCorruptionError as exc:
                return self._handle_corruption_locked(exc, "lease_acquire")
            assert store is not None

            mutated, _ = self._reconcile_locked(store)
            if mutated:
                self._save_store_locked(store)

            if store.get("unmanaged_drift_alert"):
                return {"ok": False, "rc": 6, "reason": "external_writer_drift_quarantined"}

            existing = store.get("work_lease")
            if existing is not None:
                return {
                    "ok": False,
                    "rc": 5,
                    "reason": f"lease_busy:{existing['state'].lower()}",
                    "active_ticket_id": existing["ticket_id"],
                    "active_lease_state": existing["state"],
                    "active_generation": existing["generation"],
                    "quarantine_reason": existing.get("quarantine_reason"),
                }

            actual_sha = self._compute_credentials_digest()
            if actual_sha is None or actual_sha != store["credentials_sha256"]:
                if actual_sha is None:
                    return {"ok": False, "rc": 6, "reason": "credentials_unreadable"}
                # No lease is active here (checked above): re-anchor instead of quarantining.
                alias, email_sha = self._get_current_identity()
                store["credentials_sha256"] = actual_sha
                store["current_account_alias"] = alias
                store["current_account_email_sha256"] = email_sha
                store["cred_digest_version"] = CRED_DIGEST_VERSION
                store["unmanaged_drift_alert"] = False
                self._save_store_locked(store)
                log("WORK_LEASE_BASELINE_REBASED reason=acquire acct=%s" % alias)

            cur_alias, cur_email_sha = self._get_current_identity()
            if expected_account_alias and expected_account_alias != cur_alias:
                return {
                    "ok": False,
                    "rc": 3,
                    "reason": "expected_account_mismatch",
                    "current_account_alias": cur_alias,
                }

            holder_st, boot_id, cg_ident, err = self.probe.inspect_holder_for_acquire(
                int(holder_pid),
                int(holder_pgid),
                expected_scope_unit=expected_scope_unit,
                require_cgroup_v2=require_cgroup_v2,
            )
            if err or holder_st is None or boot_id is None:
                return {"ok": False, "rc": 2, "reason": err or "holder_invalid"}

            wall_now = self.clock.wall()
            mono_now = self.clock.mono()
            new_gen = int(store["generation"]) + 1
            lease_id = f"wl-g{new_gen}-{secrets.token_hex(6)}"
            lease_token = f"wl_tok_{secrets.token_urlsafe(24)}"

            lease = {
                "lease_id": lease_id,
                "generation": new_gen,
                "ticket_id": str(ticket_id),
                "state": "ACTIVE",
                "account_alias": cur_alias,
                "account_email_sha256": cur_email_sha,
                "owner_token_sha256": sha256_hex(lease_token),
                "holder_pid": int(holder_pid),
                "holder_pgid": int(holder_pgid),
                "holder_start_ticks": int(holder_st.starttime),
                "boot_id": boot_id,
                "scope_unit": cg_ident.scope_unit if cg_ident else None,
                "cgroup_rel_path": cg_ident.cgroup_rel_path if cg_ident else None,
                "cgroup_parent_rel_path": cg_ident.parent_rel_path if cg_ident else None,
                "cgroup_dev": cg_ident.cgroup_dev if cg_ident else None,
                "cgroup_ino": cg_ident.cgroup_ino if cg_ident else None,
                "acquired_wall": round(wall_now, 6),
                "acquired_mono": round(mono_now, 6),
                "expires_wall": round(wall_now + ttl, 6),
                "expires_mono": round(mono_now + ttl, 6),
                "max_deadline_wall": round(wall_now + max_total, 6),
                "max_deadline_mono": round(mono_now + max_total, 6),
                "stop_reserve_sec": stop_res,
                "renew_count": 0,
                "armed_while_enabled": True,
                "drain_reason": None,
                "quarantine_reason": None,
                "alerts": [],
                "last_verified_mono": round(mono_now, 6),
            }
            store["generation"] = new_gen
            store["current_account_alias"] = cur_alias
            store["current_account_email_sha256"] = cur_email_sha
            store["work_lease"] = lease
            store.pop("last_clean_reclaim", None)
            self._save_store_locked(store)
            log(
                "WORK_LEASE_ACQUIRED lease_id=%s gen=%d ticket=%s acct=%s scope=%s"
                % (lease_id, new_gen, redact_text(str(ticket_id)), cur_alias, lease["scope_unit"] or "-")
            )
            return {
                "ok": True,
                "rc": 0,
                "lease_id": lease_id,
                "generation": new_gen,
                "lease_token": lease_token,
                "account_alias": cur_alias,
                "scope_unit": lease["scope_unit"],
                "cgroup_rel_path": lease["cgroup_rel_path"],
                "cgroup_dev": lease["cgroup_dev"],
                "cgroup_ino": lease["cgroup_ino"],
                "expires_mono": lease["expires_mono"],
                "max_deadline_mono": lease["max_deadline_mono"],
                "stop_reserve_sec": stop_res,
            }

    @staticmethod
    def _verify_owner_locked(
        lease: Dict[str, Any],
        lease_id: str,
        lease_token: str,
        generation: Optional[int] = None,
    ) -> Optional[str]:
        if not lease_id or lease["lease_id"] != lease_id:
            return "not_owner:lease_id_mismatch"
        if generation is not None and int(lease["generation"]) != int(generation):
            return "not_owner:generation_mismatch"
        if not lease_token or not hmac.compare_digest(sha256_hex(str(lease_token)), lease["owner_token_sha256"]):
            return "not_owner:token_mismatch"
        return None

    def _verified_clean_reclaim_payload(
        self,
        store: Dict[str, Any],
        lease_id: str,
        lease_token: str,
        generation: Optional[int],
    ) -> Optional[Dict[str, Any]]:
        """Return verifiable same-generation clean-reclaim credential iff active->empty reclaim is proven."""
        last_clean = store.get("last_clean_reclaim")
        if not isinstance(last_clean, dict):
            return None
        if not lease_id or last_clean.get("lease_id") != lease_id:
            return None
        if generation is None or isinstance(generation, bool):
            return None
        try:
            gen_int = int(generation)
            clean_gen = int(last_clean.get("generation", -1))
            reclaimed_store_gen = int(last_clean.get("reclaimed_store_generation", -1))
        except (TypeError, ValueError):
            return None
        if clean_gen != gen_int:
            return None
        if int(store.get("generation", -1)) != reclaimed_store_gen:
            return None
        if not lease_token or not hmac.compare_digest(
            sha256_hex(str(lease_token)), str(last_clean.get("owner_token_sha256") or "")
        ):
            return None
        if last_clean.get("prev_state") != "ACTIVE":
            return None
        if last_clean.get("cgroup_status") not in ("EMPTY", "COLLECTED_EMPTY"):
            return None
        if store.get("unmanaged_drift_alert"):
            return None
        actual_sha = self._compute_credentials_digest()
        if actual_sha is None or actual_sha != store["credentials_sha256"]:
            return None
        return {
            "ok": False,
            "rc": 5,
            "reason": "not_owner:no_active_lease",
            "reclaimed_from_active_on_empty": True,
            "lease_id": lease_id,
            "generation": clean_gen,
            "reclaimed_store_generation": int(store["generation"]),
            "prev_state": last_clean.get("prev_state"),
            "cgroup_status": last_clean.get("cgroup_status"),
        }

    def renew(
        self,
        lease_id: str,
        lease_token: str,
        extend_sec: Optional[float] = None,
        generation: Optional[int] = None,
    ) -> Dict[str, Any]:
        ext = self.policy.renew_step_sec if extend_sec is None else float(extend_sec)
        if ext <= 0 or ext > self.policy.max_ttl_sec:
            return {"ok": False, "rc": 2, "reason": "invalid_extend_sec"}

        with acquire_lock(nonblocking=False):
            try:
                store = self._load_store_locked(create_if_missing=False)
            except StateCorruptionError as exc:
                return self._handle_corruption_locked(exc, "lease_renew")
            if store is None:
                return {"ok": False, "rc": 5, "reason": "not_owner:no_active_lease"}

            lease = store.get("work_lease")
            if lease is None:
                verified_clean = self._verified_clean_reclaim_payload(store, lease_id, lease_token, generation)
                if verified_clean is not None:
                    return verified_clean
                return {"ok": False, "rc": 5, "reason": "not_owner:no_active_lease", "reclaimed_from_active_on_empty": False}

            # Verify owner identity BEFORE any reconcile/mutation so wrong token/old gen has ZERO side effects
            err = self._verify_owner_locked(lease, lease_id, lease_token, generation)
            if err:
                return {"ok": False, "rc": 5, "reason": err}

            prev_state = lease["state"]
            prev_drain_reason = lease.get("drain_reason")
            prev_quarantine_reason = lease.get("quarantine_reason")
            mutated, report = self._reconcile_locked(store)
            lease = store.get("work_lease")
            if lease is None:
                if mutated:
                    self._save_store_locked(store)
                last_clean = store.get("last_clean_reclaim")
                reclaimed_clean = bool(
                    isinstance(last_clean, dict)
                    and last_clean.get("lease_id") == lease_id
                    and generation is not None
                    and not isinstance(generation, bool)
                    and int(last_clean.get("generation", -1)) == int(generation)
                    and int(store.get("generation", -1)) == int(last_clean.get("reclaimed_store_generation", -1))
                    and prev_state == "ACTIVE"
                    and not store.get("unmanaged_drift_alert")
                    and report is not None
                    and report.holder_status in ("DEAD", "ZOMBIE", "PID_REUSED")
                    and report.pgid_status == "EMPTY"
                    and report.cgroup_status in ("EMPTY", "COLLECTED_EMPTY")
                )
                payload_out: Dict[str, Any] = {
                    "ok": False,
                    "rc": 5,
                    "reason": "lease_reclaimed",
                    "prev_state": prev_state,
                    "drain_reason": prev_drain_reason,
                    "quarantine_reason": prev_quarantine_reason,
                    "cgroup_status": report.cgroup_status if report else None,
                    "reclaimed_from_active_on_empty": reclaimed_clean,
                }
                if reclaimed_clean and isinstance(last_clean, dict):
                    payload_out["lease_id"] = lease_id
                    payload_out["generation"] = int(last_clean["generation"])
                    payload_out["reclaimed_store_generation"] = int(store["generation"])
                return payload_out

            if lease["state"] != "ACTIVE":
                if mutated:
                    self._save_store_locked(store)
                return {
                    "ok": False,
                    "rc": 5,
                    "reason": f"lease_not_active:{lease['state'].lower()}",
                    "drain_reason": lease.get("drain_reason"),
                    "quarantine_reason": lease.get("quarantine_reason"),
                }

            mono_now = self.clock.mono()
            wall_now = self.clock.wall()
            if lease["expires_mono"] >= lease["max_deadline_mono"] or mono_now >= lease["max_deadline_mono"]:
                if mutated:
                    self._save_store_locked(store)
                return {"ok": False, "rc": 5, "reason": "renew_hard_cap_reached"}

            target_mono = min(mono_now + ext, lease["max_deadline_mono"])
            if target_mono <= lease["expires_mono"]:
                if mutated:
                    self._save_store_locked(store)
                return {"ok": False, "rc": 5, "reason": "renew_hard_cap_reached"}

            capped = (mono_now + ext) > lease["max_deadline_mono"]
            lease["expires_mono"] = round(target_mono, 6)
            lease["expires_wall"] = round(min(wall_now + ext, lease["max_deadline_wall"]), 6)
            lease["renew_count"] = int(lease.get("renew_count", 0)) + 1
            self._save_store_locked(store)
            log("WORK_LEASE_RENEWED lease_id=%s gen=%d count=%d" % (lease_id, lease["generation"], lease["renew_count"]))
            return {
                "ok": True,
                "rc": 0,
                "lease_id": lease_id,
                "generation": lease["generation"],
                "renew_count": lease["renew_count"],
                "expires_mono": lease["expires_mono"],
                "capped_at_max_deadline": capped,
            }

    def release(
        self,
        lease_id: str,
        lease_token: str,
        generation: Optional[int] = None,
    ) -> Dict[str, Any]:
        with acquire_lock(nonblocking=False):
            try:
                store = self._load_store_locked(create_if_missing=False)
            except StateCorruptionError as exc:
                return self._handle_corruption_locked(exc, "lease_release")
            if store is None:
                return {"ok": False, "rc": 5, "reason": "not_owner:no_active_lease"}

            lease = store.get("work_lease")
            if lease is None:
                mutated, _ = self._reconcile_locked(store)
                if mutated:
                    self._save_store_locked(store)
                if store.get("unmanaged_drift_alert"):
                    store.pop("last_clean_reclaim", None)
                    return {
                        "ok": False,
                        "rc": 6,
                        "status": "quarantined_cannot_release",
                        "reason": "external_writer_drift_detected",
                    }
                verified_clean = self._verified_clean_reclaim_payload(store, lease_id, lease_token, generation)
                if verified_clean is not None:
                    return verified_clean
                return {
                    "ok": False,
                    "rc": 5,
                    "reason": "not_owner:no_active_lease",
                    "reclaimed_from_active_on_empty": False,
                }

            # Verify owner BEFORE any liveness check or state mutation (I4)
            err = self._verify_owner_locked(lease, lease_id, lease_token, generation)
            if err:
                return {"ok": False, "rc": 5, "reason": err}

            actual_sha = self._compute_credentials_digest()
            if actual_sha is None or actual_sha != store["credentials_sha256"]:
                lease["state"] = "QUARANTINED"
                lease["quarantine_reason"] = "external_writer_drift_detected"
                lease.setdefault("alerts", []).append("external_writer_drift_detected")
                self._save_store_locked(store)
                return {
                    "ok": False,
                    "rc": 6,
                    "status": "quarantined_cannot_release",
                    "reason": "external_writer_drift_detected",
                }

            if lease["state"] == "QUARANTINED" and lease.get("quarantine_reason") in _STICKY_QUARANTINE_REASONS:
                return {
                    "ok": False,
                    "rc": 6,
                    "status": "quarantined_cannot_release",
                    "reason": lease.get("quarantine_reason"),
                }

            report = self.probe.check_lease_liveness(lease)
            if report.holder_status == "BOOT_CHANGED":
                store["work_lease"] = None
                store["generation"] += 1
                store.pop("last_clean_reclaim", None)
                self._save_store_locked(store)
                return {"ok": True, "rc": 0, "status": "released", "new_generation": store["generation"]}

            sticky_map = {
                "PATH_REUSED": "cgroup_path_reused_identity_mismatch",
                "DISAPPEARED_WHILE_ALIVE": "scope_disappeared_while_alive",
                "ROOT_UNAVAILABLE": "cgroup_root_unavailable",
                "TIMEOUT": "cgroup_probe_timeout",
                "READ_ERROR": "cgroup_read_error",
            }
            if report.cgroup_status in sticky_map or report.effective_occupied in ("UNKNOWN", "PATH_REUSED", "DISAPPEARED_WHILE_ALIVE"):
                q_reason = sticky_map.get(report.cgroup_status, "liveness_unknown")
                lease["state"] = "QUARANTINED"
                lease["quarantine_reason"] = q_reason
                self._save_store_locked(store)
                return {
                    "ok": False,
                    "rc": 6,
                    "status": "quarantined_cannot_release",
                    "reason": q_reason,
                }

            if report.effective_occupied == "EMPTY":
                store["work_lease"] = None
                store["generation"] += 1
                store.pop("last_clean_reclaim", None)
                self._save_store_locked(store)
                log("WORK_LEASE_RELEASED lease_id=%s new_gen=%d" % (lease_id, store["generation"]))
                return {"ok": True, "rc": 0, "status": "released", "new_generation": store["generation"]}

            # Still populated / occupied -> enter DRAINING (I3), return rc=7
            lease["state"] = "DRAINING"
            lease["drain_reason"] = "voluntary_release_pending_drain"
            self._save_store_locked(store)
            log("WORK_LEASE_RELEASE_DRAINING lease_id=%s cgroup=%s" % (lease_id, report.cgroup_status))
            return {
                "ok": False,
                "rc": 7,
                "status": "draining_waiting_scope_empty",
                "reason": "cgroup_still_populated" if report.cgroup_status == "POPULATED" else "pgid_still_alive",
                "cgroup_status": report.cgroup_status,
                "pgid_alive_pids": list(report.pgid_alive_pids),
            }

    def operator_recover(self, confirm_operator: bool = False, reason: str = "") -> Dict[str, Any]:
        if not confirm_operator:
            return {"ok": False, "rc": 2, "reason": "operator_confirmation_required"}
        with acquire_lock(nonblocking=False):
            try:
                store = self._load_store_locked(create_if_missing=False)
            except StateCorruptionError as exc:
                # Corrupted state recovery still requires explicit confirmation; verify credentials readable
                actual_sha = self._compute_credentials_digest()
                if not actual_sha:
                    return {"ok": False, "rc": 6, "reason": "credentials_unreadable"}
                alias, email_sha = self._get_current_identity()
                new_store = {
                    "schema_version": SCHEMA_VERSION,
                    "generation": 1,
                    "current_account_alias": alias,
                    "current_account_email_sha256": email_sha,
                    "credentials_sha256": actual_sha,
                    "cred_digest_version": CRED_DIGEST_VERSION,
                    "unmanaged_drift_alert": False,
                    "work_lease": None,
                }
                self._save_store_locked(new_store)
                log("WORK_LEASE_RECOVERED_CORRUPT reason=%s" % redact_text(reason or "operator_recover"))
                return {"ok": True, "rc": 0, "recovered": True, "new_generation": 1, "from_corrupted": exc.reason}

            if store is None:
                return {"ok": False, "rc": 3, "reason": "no_quarantine_to_recover"}

            lease = store.get("work_lease")
            if lease is not None:
                report = self.probe.check_lease_liveness(lease)
                if report.cgroup_status in ("POPULATED", "READ_ERROR", "TIMEOUT", "ROOT_UNAVAILABLE"):
                    return {
                        "ok": False,
                        "rc": 5,
                        "reason": f"cannot_recover_while_cgroup_{report.cgroup_status.lower()}",
                        "liveness": dataclasses.asdict(report),
                    }
                if report.cgroup_status != "PATH_REUSED" and report.effective_occupied != "EMPTY":
                    return {
                        "ok": False,
                        "rc": 5,
                        "reason": f"cannot_recover_while_{report.effective_occupied.lower()}",
                        "liveness": dataclasses.asdict(report),
                    }
                if report.cgroup_status == "PATH_REUSED" and (report.holder_status == "ALIVE" or report.pgid_status == "NON_EMPTY"):
                    return {
                        "ok": False,
                        "rc": 5,
                        "reason": "cannot_recover_path_reused_while_holder_or_pgid_alive",
                        "liveness": dataclasses.asdict(report),
                    }
            elif not store.get("unmanaged_drift_alert"):
                return {"ok": False, "rc": 3, "reason": "no_quarantine_to_recover"}

            actual_sha = self._compute_credentials_digest()
            if not actual_sha:
                return {"ok": False, "rc": 6, "reason": "credentials_unreadable"}
            alias, email_sha = self._get_current_identity()
            store["credentials_sha256"] = actual_sha
            store["current_account_alias"] = alias
            store["current_account_email_sha256"] = email_sha
            store["cred_digest_version"] = CRED_DIGEST_VERSION
            store["unmanaged_drift_alert"] = False
            store["work_lease"] = None
            store["generation"] = int(store["generation"]) + 1
            store.pop("last_clean_reclaim", None)
            self._save_store_locked(store)
            log("WORK_LEASE_RECOVERED new_gen=%d reason=%s" % (store["generation"], redact_text(reason or "operator_recover")))
            return {"ok": True, "rc": 0, "recovered": True, "new_generation": store["generation"]}

    def check_switch_allowed_locked(
        self,
        entrypoint: str,
        force_preempt: bool = False,
        trigger_reason: str = "routine",
    ) -> Dict[str, Any]:
        """Unified gate invoked inside `acquire_lock` by all 8 native write entrypoints."""
        lp = self.lease_path
        enabled = self.is_enabled()
        if not enabled and not lp.exists():
            return {"ok": True, "allowed": True, "action": "permitted", "reason": "work_lease_disabled"}

        try:
            store = self._load_store_locked(create_if_missing=False)
        except StateCorruptionError as exc:
            return self._handle_corruption_locked(exc, entrypoint)

        if store is None:
            return {"ok": True, "allowed": True, "action": "permitted", "reason": "no_active_lease"}

        mutated, report = self._reconcile_locked(
            store,
            allow_toggle_drain=entrypoint.startswith("daemon:"),
        )
        lease = store.get("work_lease")

        if store.get("unmanaged_drift_alert"):
            if mutated:
                self._save_store_locked(store)
            return {
                "ok": False,
                "allowed": False,
                "action": "none",
                "rc": 5,
                "reason": "external_writer_drift_quarantined",
                "lease_state": "QUARANTINED",
                "quarantine_reason": "external_writer_drift_detected",
                "entrypoint": entrypoint,
                "acp_reload_requested": False,
            }

        if lease is not None:
            if force_preempt and entrypoint.startswith("manual") and lease["state"] == "ACTIVE":
                lease["state"] = "DRAINING"
                lease["drain_reason"] = "manual_preempt_requested"
                mutated = True
                log("WORK_LEASE_MANUAL_PREEMPT_DRAIN lease_id=%s ep=%s" % (lease["lease_id"], entrypoint))
            elif trigger_reason in ("quota_zero", "http_429") and lease["state"] == "ACTIVE":
                lease["state"] = "DRAINING"
                lease["drain_reason"] = trigger_reason
                mutated = True
                log("WORK_LEASE_FAULT_DRAIN lease_id=%s reason=%s" % (lease["lease_id"], trigger_reason))

            if mutated:
                self._save_store_locked(store)

            return {
                "ok": False,
                "allowed": False,
                "action": "none",
                "rc": 5,
                "reason": f"work_lease_hold:{lease['state'].lower()}",
                "lease_state": lease["state"],
                "drain_reason": lease.get("drain_reason"),
                "quarantine_reason": lease.get("quarantine_reason"),
                "cgroup_status": report.cgroup_status if report else None,
                "entrypoint": entrypoint,
                "acp_reload_requested": False,
            }

        if mutated:
            self._save_store_locked(store)
        return {"ok": True, "allowed": True, "action": "permitted", "reason": "no_active_lease"}

    def refresh_credentials_baseline_locked(self) -> None:
        """Update stored credential digest after an authorized protocol switch (when no lease is held)."""
        lp = self.lease_path
        if not lp.exists():
            return
        try:
            store = self._load_store_locked(create_if_missing=False)
        except StateCorruptionError:
            return
        if store is None or store.get("work_lease") is not None:
            return
        actual_sha = self._compute_credentials_digest()
        if actual_sha:
            alias, email_sha = self._get_current_identity()
            store["credentials_sha256"] = actual_sha
            store["current_account_alias"] = alias
            store["current_account_email_sha256"] = email_sha
            store["cred_digest_version"] = CRED_DIGEST_VERSION
            store["unmanaged_drift_alert"] = False
            self._save_store_locked(store)


_DEFAULT_MANAGER: Optional[WorkLeaseManager] = None


def get_work_lease_manager() -> WorkLeaseManager:
    global _DEFAULT_MANAGER
    if _DEFAULT_MANAGER is None:
        _DEFAULT_MANAGER = WorkLeaseManager()
    return _DEFAULT_MANAGER


def set_work_lease_manager_for_test(mgr: Optional[WorkLeaseManager]) -> Optional[WorkLeaseManager]:
    global _DEFAULT_MANAGER
    prev = _DEFAULT_MANAGER
    _DEFAULT_MANAGER = mgr
    return prev


def gate_switch_locked(
    entrypoint: str,
    force_preempt: bool = False,
    trigger_reason: str = "routine",
) -> Dict[str, Any]:
    return get_work_lease_manager().check_switch_allowed_locked(
        entrypoint,
        force_preempt=force_preempt,
        trigger_reason=trigger_reason,
    )


def refresh_credentials_baseline_locked() -> None:
    get_work_lease_manager().refresh_credentials_baseline_locked()


def reconcile_work_lease_locked() -> Optional[Dict[str, Any]]:
    mgr = get_work_lease_manager()
    if not mgr.lease_path.exists():
        return None
    return mgr.status(allow_toggle_drain=True)


def get_work_lease_status_readonly() -> Dict[str, Any]:
    return get_work_lease_manager().status_readonly()
