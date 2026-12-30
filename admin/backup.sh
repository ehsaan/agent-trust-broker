#!/usr/bin/env bash
#
#   sudo trust-broker backup FILE         writes an encrypted copy of the vault, and FILE.policy.yaml
#   sudo trust-broker check-backup FILE   checks that your recovery key opens it. Changes nothing

set -euo pipefail
APP=/opt/trust-broker
ETC=/etc/trust-broker
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
as_you() { if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then runuser -u "$SUDO_USER" -- "$@"; else "$@"; fi; }
write() { as_you bash -c 'set -C; umask 077; cat > "$1"' _ "$1"; }   # with your rights, and never over a file

[[ $EUID -eq 0 ]] || die "Run this with sudo."
[[ $# -eq 2 ]] || die "Use: sudo trust-broker $1 FILE"
FILE=$2
case $1 in
    backup)
        for f in "$FILE" "$FILE.policy.yaml"; do [[ ! -e $f ]] || die "$f exists already."; done
        if ! /usr/local/bin/trust-broker backup-data | write "$FILE" || [[ ! -s $FILE ]]; then
            die "The backup failed. Do not use $FILE."
        fi
        write "$FILE.policy.yaml" < "$ETC/policy.yaml"
        echo "Written: $FILE and $FILE.policy.yaml"
        echo "Values are encrypted; item names and the history are not. Keep both on another device, apart from the recovery key."
        echo "Then check it: sudo trust-broker check-backup FILE" ;;
    check-backup)
        read -rsp "Recovery key: " KEY; echo
        KEY=$(tr -d ' -' <<< "$KEY" | tr 'A-F' 'a-f')
        [[ $KEY =~ ^[0-9a-f]{64}$ ]] || die "The recovery key has 64 characters, 0-9 and a-f."
        # As a user that exists only for this, without network and without access to the real vault.
        { printf '%s\n' "$KEY"; as_you cat -- "$FILE"; } | systemd-run --pipe --wait --collect --quiet \
            -p DynamicUser=yes -p PrivateNetwork=yes -p ProtectHome=yes -p ProtectSystem=strict -p LimitCORE=0 \
            -p NoNewPrivileges=yes -p WorkingDirectory=$APP -E PYTHONPATH=$APP -E PYTHONDONTWRITEBYTECODE=1 \
            $APP/venv/bin/python -P -m broker check-backup ;;
    *) die "Unknown command: $1" ;;
esac
