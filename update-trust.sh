#!/usr/bin/env bash
#
# Updates the installed broker from this folder. Goes back to the old version if the new one fails.
#   sudo ./update-trust.sh

set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run this with sudo: sudo $0" >&2; exit 1; }
SRC=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
APP=/opt/trust-broker STATE=/var/lib/trust-broker BACKUPS=/var/backups/trust-broker
[[ -d $APP && -f $STATE/vault.db ]] || { echo "Not installed yet. Run setup-trust.sh first." >&2; exit 1; }

healthy() {
    for _ in {1..30}; do
        curl -fsS --max-time 3 --unix-socket /run/trust-approve.sock http://localhost/ >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

systemctl stop trust-broker
backup=$BACKUPS/$(date +%Y%m%d-%H%M%S)
install -d -m 700 "$BACKUPS" "$backup"
cp -a "$STATE/vault.db" "$backup/"          # still encrypted
rm -rf "$APP.old"
cp -a "$APP" "$APP.old"

if "$SRC/setup-trust.sh" "$@" && healthy; then
    rm -rf "$APP.old"
    find "$BACKUPS" -mindepth 1 -maxdepth 1 -type d -name '20*' | sort | head -n -5 | xargs -r rm -rf --
    echo "Updated. The previous vault is saved in $backup"
else
    echo "The update failed. Going back to the previous version." >&2
    systemctl stop trust-broker || true
    rm -rf "$APP"
    mv "$APP.old" "$APP"
    cp -a "$backup/vault.db" "$STATE/vault.db"
    systemctl start trust-broker
    systemctl try-restart trust-worker 2>/dev/null || true
    healthy && echo "The previous version is running." >&2 || echo "It does not answer. See: journalctl -u trust-broker -e" >&2
    exit 1
fi
