#!/usr/bin/env bash
#
# Removes the broker and its Caddy site. Keeps the vault, key and policy unless you add --delete-vault.
#   sudo ./uninstall-trust.sh [--delete-vault]

set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run this with sudo: sudo $0" >&2; exit 1; }
[[ $# -eq 0 || $* == --delete-vault ]] || { echo "Unknown option: $*" >&2; exit 1; }
[[ ! -e /etc/trust-agents.conf ]] || { echo "First give the agents' folders back to you: sudo trust-broker agents --undo" >&2; exit 1; }
TRUST_USER=$(systemctl show -p User --value trust-broker.service)
if [[ ${1:-} == --delete-vault ]]; then
    read -rp "This deletes all stored secrets for good. Type DELETE to continue: " answer
    [[ $answer == DELETE ]] || { echo "Nothing was changed."; exit 1; }
fi

systemctl disable --now trust-broker.service trust-broker-mcp.socket trust-broker-approve.socket || true
systemctl disable --now trust-login.socket trust-login.service trust-web-off.path 2>/dev/null || true
rm -f /etc/systemd/system/trust-login{.service,.socket}{,.bak.*} /etc/systemd/system/trust-web-off{.service,.path}{,.bak.*}
systemctl disable --now trust-worker.socket trust-worker.service 2>/dev/null || true
rm -f /etc/systemd/system/trust-worker{.service,.socket}{,.bak.*}
if [[ -f /etc/apparmor.d/trust-browser ]]; then
    apparmor_parser -R /etc/apparmor.d/trust-browser || true
    rm -f /etc/apparmor.d/trust-browser{,.bak.*}
fi
id user-trust-web >/dev/null 2>&1 && userdel user-trust-web      # it owns no files
rm -f /etc/systemd/system/trust-broker{.service,-mcp.socket,-approve.socket}{,.bak.*} /usr/local/bin/trust-broker{,.bak.*} /usr/local/bin/trust-menu
rm -rf /opt/trust-broker /var/lib/trust-source

if [[ -f /etc/caddy/Caddyfile ]]; then
    cp -a /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak.$(date +%Y%m%d-%H%M%S)"
    sed -i '\#^import /etc/caddy/trust\.d/\*\.caddy$#d' /etc/caddy/Caddyfile
fi
rm -rf /etc/caddy/trust.d
rm -f /etc/systemd/system/caddy.service.d/trust-admin.conf{,.bak.*}
systemctl daemon-reload
systemctl restart caddy

if [[ ${1:-} == --delete-vault ]]; then
    rm -rf /var/lib/trust-broker /etc/trust-broker /var/backups/trust-broker /var/lib/trust-login*
    ! id user-trust-login >/dev/null 2>&1 || userdel user-trust-login
    [[ -z $TRUST_USER || $TRUST_USER == root ]] || userdel "$TRUST_USER"
    echo "Removed everything."
else
    echo "Removed. Kept: /var/lib/trust-broker, /etc/trust-broker, /var/backups/trust-broker and the system user."
fi
echo "For Claude Code, also run: claude mcp remove --scope user trust-broker"
echo "For Gemini CLI: gemini mcp remove --scope user trust-broker"
