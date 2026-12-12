#!/usr/bin/env bash
# Deterministic post-edit verification and service reload helper for agy-account-pool (BUG-20261211-09).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

python3 -m unittest discover -s tests -q

if [[ "$(uname -s)" == "Linux" ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user restart agy-account-follow.service
    systemctl --user status agy-account-follow.service --no-pager -n 10
  else
    echo "WARN: systemctl not found; tests passed but service was not restarted." >&2
  fi
else
  UID_VAL="$(id -u)"
  launchctl kickstart -k "gui/$UID_VAL/com.agy.account-follow"
fi
