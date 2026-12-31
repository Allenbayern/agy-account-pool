# Orca Dual-Pool Stdio Guard Deployment (`pool44-1231`)

> Status: **Deployed & Verified** on `orca-ide.service` only (**4+4**, `manual_cap=6` strictly **OFF**).
> No global `PATH` hijacking, no third-party package edits, no Git writes, no credential/session access.

## Architecture & Scope

- **Drop-in**: `~/.config/systemd/user/orca-ide.service.d/30-pool44-dual-guard.conf`
  - Preserves `10-v25-owner-snapshot.conf` and `20-ruoyu-neon-reviewer-verifier.conf` untouched.
  - Sets `POOL44_ORCA_WRAP_DIR=~/.local/libexec/pool44-orca-bin`, `POOL44_PROXY_BIN`, `POOL44_STATE_DIR`, `POOL44_EVENT_LOG`, and prepends `POOL44_ORCA_WRAP_DIR` to `PATH`.
- **Login-shell probe compatibility** (`~/.profile`, env-gated 7-line block between `# >>> pool44-orca-dual-guard >>>` / `<<<`):
  - `orcad-server.js` runs `bash -ilc` with `ORCA_SHELL_PATH_PROBE=1` and merges probed `PATH` ahead of `process.env.PATH`.
  - The block activates **only** when `ORCA_SHELL_PATH_PROBE=1` AND `POOL44_ORCA_WRAP_DIR` is set and exists; normal interactive/non-Orca shells resolve directly to `/home/allen/bin/codex` and `/home/allen/.local/bin/agy`.
  - Uses `case "$PATH:" in "$POOL44_ORCA_WRAP_DIR:"*)` so `POOL44_ORCA_WRAP_DIR` stays strictly at index 0 even after `~/.profile` / `~/.bashrc` prepend `$HOME/bin` and `$HOME/.local/bin`.
- **Wrapper symlinks** (`~/.local/libexec/pool44-orca-bin/`):
  - `codex` -> `/home/allen/Projects/agy-account-pool/scripts/orca-codex-launcher` (guards only stdio `app-server`, absolute target `/home/allen/bin/codex`, `--stale-quota-sec 1800 --unknown-cap 1 --sync-interval 5 --wait-timeout 600`).
  - `agy` -> `/home/allen/Projects/agy-account-pool/scripts/orca-agy-launcher` (guards only `acp`, absolute target `/home/allen/.local/bin/agy`, `--stale-quota-sec 300 --unknown-cap 0 --sync-interval 5 --wait-timeout 600`).
  - Preserves existing shims (`agy-swap`, `dsh-agy-shim v2`, `agy-account-follow` JIT, `ruoyu-acp-compact`, `agy-acp-reload`), arguments, non-target model passthrough, and non-stdio invocations (`--listen`, `--listen=*`, subcommands like `generate-ts`, `--version`, `--help`, kill switch `POOL44_PROXY_DISABLE=1`).
- **Concurrency & Tier Policy** (`manual_cap=4`, `6` OFF):
  - `>30%` -> 4 (manual 6 locked off), `(15,30]` -> 4, `(10,15]` -> 3, `(5,10]` -> 2, `<=5%` -> 0 (stop new).
  - Dynamic lead line: `max(5%, P95_burn_rate * (sample_delay + switch_p95 + drain) * safety_factor + inflight_est)`, hysteresis `2.0%`.
  - Stale Astra snapshots: `is_stale=True` with `rem > 5%` and unpaused allows 1 probe turn (`--unknown-cap 1`); `is_stale=True` with `rem <= 5%` before `resets_at` or explicit `account_quota_paused`/`status!=ok` hard-blocks (`effective_cap=0`).
  - Stale Neon snapshots: fail-closed (`--unknown-cap 0`).

## Verification Summary (2026-12-31)

- **Pre-deploy** (`scripts/pool44-deploy.py test-all`, exit `0`, `overall_ok: true`):
  - `tests/test_dual_pool_guard.py`: 16/16 OK
  - `tests/test_stdio_pool_proxy.py`: 10/10 OK (updated stale/hard-pause test to match separated `is_stale` / `stale_exhausted` / `hard_paused` semantics)
  - `stale_guard_semantics`: 4/4 OK
  - `launcher_routing`: 13/13 OK (including `codex app-server --listen` & `--listen=*` passthrough, `generate-ts`, kill switch)
  - Real-backend no-cost `initialize` handshakes: `codex` (277.4ms, 0 active leases), `agy` (314.8ms, 0 active leases), event log mode `0o600`, zero payload/email leak.
- **Deploy & restart** (`scripts/pool44-deploy.py install-and-restart`, exit `0`):
  - `orca-ide.service`: `MainPID 58056 -> 1359812`, `active (running)`, port `6768` listening.
  - Existing drop-ins intact; original binary SHA256s intact.
  - Non-Orca shell resolves `/home/allen/bin/codex` and `/home/allen/.local/bin/agy`; Orca probe shell resolves `/home/allen/.local/libexec/pool44-orca-bin/{codex,agy}`.
  - Live production sync: `astra` (`acct-98d8ab85`, `49.0%`, `manual_cap=4`, `effective_cap=4`, `lead_pct=5.3412`), `neon` (`acct-e4b3317a`, `100.0%`, `manual_cap=4`, `effective_cap=4`, `lead_pct=5.0`).
  - Post-restart no-cost handshakes: `codex` (287.2ms), `agy` (340.6ms), `active_leases_after=0`, `email_leak=false`, `event_log_mode=0o600`.
  - Live Orca process tree confirmed spawning `pool-stdio-proxy --protocol acp` (4 live proxies -> 4 child `agy acp`) and `pool-stdio-proxy --protocol codex` (1 live proxy).
  - Auto-rollback timer (`pool44-auto-rollback.timer`) disarmed (`inactive`, `rc=4`) after `VERIFIED_OK`.

## Existing Switch & 5% Protection Audit

- **Neon**: Authorized daemon `~/.local/bin/agy-account-follow --watch --mode pool --cli-only --no-notify --threshold 0.15` + `agy-acp-reload.timer` (preserves `/proc/<pid>/exe` & `/cmdline` checks for idle process recycling). The dual-pool guard consumes snapshots read-only and does **not** trigger duplicate rotations.
- **Astra**: `~/.local/bin/codex-usage-monitor --daemon --poll-interval 10` is read-only + alerting only (warn 30%, crit 15%, resume 20%). **No authorized Codex/Astra auto-switch CLI exists in `~/.local/bin`**, so the guard does not forge or automate Astra switching.

## Honest Limitations

1. **Whole-turn reservation != pure inference**: slots are held from `turn/start` -> `turn/completed` (Astra) and `session/prompt` -> matching response (Neon). Waiting on tool calls or subagents occupies a slot until the turn completes, cancels, or errors.
2. **Unknown/other models passthrough**: unrecognized or non-target models bypass pool slot accounting.
3. **Bypass paths**: non-stdio invocations (`--listen`, subcommands, `--version`, `--help`) and direct CLI calls outside `orca-ide.service` bypass the proxy. Pre-existing `codex app-server` children spawned by unrelated parent PIDs are not wrapped.
4. **No Astra auto-switch**: `<=5%` protection only blocks new Orca stdio turns; manual switching or waiting for reset is required.
5. **Simulated vs live coverage**: 5th-request queueing, dynamic tier downshifts, lease TTL recovery, and stale-429 isolation are verified in offline tests; live production verification covered startup routing, healthy restart, live quota sync, no-cost handshakes, and zero leaked leases.

## Files & Rollback

- Evidence directory: `~/.local/state/pool44-1231/deploy/`
  - `summary.txt`, `predeploy-tests.json`, `deploy-result.json`, `audit-5pct-switch.json`, `proxy-events.jsonl` (`0600`), `VERIFIED_OK`, `backup-20261231/`
- State directory: `~/.local/state/pool44-1231/state/` (`0700`)
- Rollback (idempotent, restores drop-in / `.profile` block / wrapper dir and restarts only `orca-ide.service`):

```sh
/home/allen/.local/state/pool44-1231/deploy/rollback.sh
```

## Ops Triage (read-only)

```sh
/home/allen/Projects/agy-account-pool/scripts/pool-triage            # facts + DeepSeek V4.1 Flash 归因
/home/allen/Projects/agy-account-pool/scripts/pool-triage --no-ai    # 只看事实
```

- 汇总 `pool-guard` 状态（按 launcher 同阈值：astra 1800s / neon 300s）、最近事件流、codex monitor / neon 快照、autoswitch 状态。
- 默认把事实喂 `dsh-ask`（DeepSeek V4.1 Flash，只读）出一段 ≤12 行归因；邮件等 PII 先脱敏。
- 只读：不写 guard 状态、不切号、不读凭据。

## Stale-pause fix (2026-12-31)

- `codex-usage-monitor` 在快照 >600s 未更新时会把 `account_quota_paused` 置 True（reason=`quota_stale`）。
- guard 不再把它当真实额度暂停（否则空闲 10 分钟就 cap=0，而快照只有跑一轮 turn 才会刷新 → 死锁）；
  改由 guard 自己判新鲜度：astra 1800s 内仍按额度分档，超过则回落到探针 cap（`--unknown-cap 1`）。
