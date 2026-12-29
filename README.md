# agy-account-pool (v4.0.0)

[English](README.md) | [简体中文](README.zh-CN.md)

Unified macOS / Linux auto-switcher (`v4.0.0`) that keeps **Antigravity Desktop (Classic)** and **`agy` CLI** locked onto the same healthy account across your local account pool — triggered by either **live `429` quota errors** or **configurable quota percentage thresholds** without interrupting active generations.

---

## Why This Exists

- **Eliminates Desktop vs. CLI drift**: Antigravity Tools' built-in Classic auto-switch updates the Desktop keychain/files (`oauth_creds.json`, `google_accounts.json`, `jetski-standalone-oauth-token`) without updating `~/.gemini/antigravity-cli/antigravity-oauth-token`, leaving CLI agents stuck on an exhausted account.
- **Closes the "fake healthy group" blind spot**: A quota group summary can report `6%` remaining while individual Gemini models inside `quota.models[]` have already hit `0%`. `agy-account-pool` scores `min(group_5h_weekly, primary_models_min)`.
- **Zero-disruption switching**: Mild threshold switches (`5%–15%`) wait for Desktop streaming to go quiet before reloading `language_server`; hard `429` errors or `0%`/`≤5%` exhaustion switch both clients immediately.

## Architecture

```text
  ~/.antigravity_tools/accounts/*.json      Desktop language_server.log & cli-*.log
                  │                                        │
        (quota threshold ≤ 15%)                 (429 RESOURCE_EXHAUSTED)
                  └───────────────────┬────────────────────┘
                                      ▼
                     agy-account-follow --watch (--mode pool)
                       ├─ Desktop idle-guard (60s quiet, max wait 300s)
                       ├─ Per-account quarantine (from "Resets in ...")
                       └─ Authoritative Desktop drift fix (CLI-only sync)
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  antigravity-tools switch --target classic          Sync 4 ~/.gemini/* CLI files
     (Desktop Keychain + language_server)             + current_agy_account_id
```

## Features

- **Dual triggers**:
  1. **Live 429 watcher**: Tails Desktop `language_server.log` and the newest `cli-*.log` files by `(inode, offset)`, ignores monitor/503/network noise, parses `Resets in XhYmZs`, quarantines the depleted account, and switches both targets immediately.
  2. **Dual-layer quota threshold** (default `15%` on `gemini` group): Ignores unrelated Claude/GPT exhaustion, bypasses busy wait if `≤ 5%` or any primary model hits `0%`, otherwise waits for `60s` idle (capped at `300s`).
- **Authoritative Desktop drift invariant**: If Desktop is healthy and CLI drifted, only syncs CLI credentials and cursor — never restarts Desktop `language_server`.
- **Fast `--jit` wrapper hook**: Optional `~/.gemini/bin/agy` hook aligns CLI credentials before every `agy` invocation with a non-blocking `flock`.
- **Modular v4 architecture & read-only JSON contracts**: Core logic is split across `quota_probe.py`, `cooldown_policy.py`, `switch_decision.py`, and `daemon_loop.py` (with `engine.py` as a compatibility facade), exposing strictly read-only `status --json` (`pool-status-v1`) and `quota --model <m> --json` (`pool-quota-v1`) subcommands.
- **Manual Pin TTL lock & rotation**: `--switch-to` holds a configurable Manual Pin TTL (`--pin-ttl`) until expiry or `--unpin`; `--rotate` safely advances to the next healthy account with anti-double-hop checks.
- **Automatic log rotation, quiet stderr & failure alerts**: Rotates `~/Library/Logs/agy-account-follow.log` at 2 MB (keeping 3 backups `.log.1`–`.log.3` by default), sets `AGY_FOLLOW_QUIET=1` in LaunchAgent, and supports external failure alerts via `AGY_FOLLOW_ALERT_CMD` (`./install.sh --alert-cmd ...` or `alert_command` in `config.json`).
- **Hydrogen + Neon dual-model entitlement hard gate**: Verifies per-account entitlements read-only via the native `fetchAvailableModels` endpoint (never switching global accounts to probe). Accounts confirmed as Hydrogen-only without Neon are persistently disabled (`missing_neon_only_hydrogen`) across restarts and re-imports until restored; transient errors/incomplete lists/caches become `unknown` (never banning, never newly selected).
- **Zero external Python dependencies**: Standard library only (`Python 3.9+` on macOS / Linux).

## Prerequisites

- **macOS**: uses `launchd`, `osascript` notifications, **Antigravity.app**, and **[Antigravity Tools](https://github.com/lbjlaq/Antigravity-Manager)** (`antigravity-tools` CLI available in `PATH`, `~/.local/bin/`, or `/Applications/Antigravity Tools.app/Contents/MacOS/antigravity-tools`).
- **Linux (Pure CLI `--cli-only`)**: uses `systemd --user` (no Antigravity Desktop or `antigravity-tools` binary required). Sync allowed account JSONs into `~/.antigravity_tools/accounts/`, run `./install.sh --cli-only --no-notify`, and optionally pass `--extra-log <path_or_glob>` (or `AGY_EXTRA_LOGS` / `extra_logs` in `config.json`) to monitor `dsh` / `gemini` CLI 429 logs.
- **Python 3.9+** (standard library only; `/usr/bin/python3` works out of the box)

## Quick Start

```bash
git clone https://github.com/Allenbayern/agy-account-pool.git
cd agy-account-pool
./install.sh

# On Linux (Pure CLI mode with systemd --user + optional extra 429 log watcher):
./install.sh --cli-only --no-notify --extra-log "$HOME/.dsh/logs/*.log"
```

Recommended **Antigravity Tools** settings on macOS (prevents two switchers from fighting):

1. **Disable** built-in **Classic Auto-Switch** (`classic_auto_switch.enabled = false`)
2. **Keep Auto-Refresh enabled** and set **Refresh Interval** to **5 minutes**
3. **Enable Launch at Login** (so quota JSON keeps refreshing after reboot)

## Account Filtering (Optional)

By default, every valid account in `~/.antigravity_tools/accounts/` is eligible. To exclude a personal account or restrict to an explicit allowlist, create `~/.config/agy-account-follow/config.json` (see `config.example.json`):

```json
{
  "allowed_accounts": [],
  "excluded_accounts": ["personal@example.com"]
}
```

Environment overrides `AGY_EXCLUDED_ACCOUNTS` and `AGY_ALLOWED_ACCOUNTS` (comma-separated) are also supported.

## Common Commands

```bash
# Read-only v4.0.0 JSON contracts (never mutates credentials or state)
agy-account-follow status --json
agy-account-follow quota --model gemini-4-hydrogen --json
agy-account-follow verify-models --cli-only --redact --json

# Inspect Desktop vs. CLI status and pool quota table
agy-account-follow --check --mode pool --threshold 0.15

# Inspect Linux pure-CLI status
agy-account-follow --check --mode pool --cli-only --threshold 0.15

# Manually switch (with Manual Pin TTL lock), rotate, or release pin
agy-account-follow --switch-to acct2@example.com
agy-account-follow --rotate --respect-busy
agy-account-follow --unpin

# Clear per-account 429/threshold quarantine timers
agy-account-follow --clear-cooldowns

# Check or reinstall the ~/.gemini/bin/agy JIT hook
agy-follow-wrapper-hook --status
agy-follow-wrapper-hook --install

# Follow live daemon logs (macOS / Linux)
tail -f ~/Library/Logs/agy-account-follow.log
tail -f ~/.local/state/agy-account-follow/agy-account-follow.log

# Run unit tests
python3 -m unittest discover -s tests -v

# Uninstall LaunchAgent / systemd --user unit, wrapper hook, and symlinks
./uninstall.sh
```

## Smoke-test / state-path isolation (required)

Any ad-hoc smoke test or acceptance script that calls `write_active_quota_snapshot()` or
`evaluate_pool_once(..., dry_run=False)` MUST point state files at a temp directory via
`AGY_ACTIVE_QUOTA_SNAPSHOT_PATH` (plus `AGY_STATE_PATH` / `AGY_FOLLOW_HOME`) and must never
write to the production `~/.local/state/agy-account-follow/active-quota-snapshot.json`.
Writing with a fake clock used to poison the snapshot's anti-rollback epoch and silently
freeze all auto-switching. Two guards now backstop this: writes whose `now` is >300s ahead of
wall clock are rejected (`SNAPSHOT_WRITE_REJECTED`), and future-epoch snapshots are reset on
read (`SNAPSHOT_CORRUPT_EPOCH_RESET`).

## Security, Privacy & Disclaimer

- Operates strictly locally for read-only `status`/`quota`/`--check`; `verify-models` and daemon entitlement checks query only the native per-account `fetchAvailableModels` endpoint using existing local OAuth authorization (no telemetry).
- Token-like strings (`ya29.*`, `1//*`, `eyJ*`, `Bearer ...`) are automatically redacted in logs.
- Designed solely for managing your own authorized accounts across local clients; use responsibly in accordance with applicable Terms of Service.

## License

[MIT](LICENSE)
