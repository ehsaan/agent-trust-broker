#!/usr/bin/env bash
#
# Updates the installed broker from this folder. Goes back to the old version if the new one fails.
# Used by: sudo trust-broker update. Run it directly only for a version that does not have that command.

set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run this with sudo: sudo $0" >&2; exit 1; }
SRC=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
APP=/opt/trust-broker STATE=/var/lib/trust-broker BACKUPS=/var/backups/trust-broker
if [[ -f $APP/admin/update.sh && $SRC != /var/lib/trust-source/new ]]; then
    echo "Use: sudo trust-broker update --from $SRC" >&2; exit 1
fi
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
rm -rf "${APP:?}.old"
cp -a "$APP" "$APP.old"

if TRUST_UPDATING=1 bash "$SRC/setup-trust.sh" "$@" && healthy; then
    "$APP/admin/update.sh" remember "$SRC"
    rm -rf "${APP:?}.old"
    find "${BACKUPS:?}" -mindepth 1 -maxdepth 1 -type d -name '20*' | sort | head -n -5 | xargs -r rm -rf --
    echo "Updated. The previous vault is saved in $backup"
else
    echo "The update failed. Going back to the previous version." >&2
    systemctl stop trust-broker || true
    rm -rf "${APP:?}"
    mv "$APP.old" "$APP"
    cp -a "$backup/vault.db" "$STATE/vault.db"
    systemctl start trust-broker
    systemctl try-restart trust-worker 2>/dev/null || true
    healthy && echo "The previous version is running." >&2 || echo "It does not answer. See: journalctl -u trust-broker -e" >&2
    exit 1
fi
