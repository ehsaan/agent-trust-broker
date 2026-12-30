#!/usr/bin/env bash
#
# A menu for the trust broker. Installed by setup-trust.sh as 'trust-menu'. Run it as yourself, not with sudo.
#   trust-menu                 choose from the menu
#   trust-menu deploy          or any other name in the menu: do that and stop
#
# It belongs to root. Do not run a copy from a folder that agents can change: it could keep your sudo password.

set -uo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin
BROKER=/usr/local/bin/trust-broker
AGENTS=/usr/local/bin/agents
POLICY=/etc/trust-broker/policy.yaml
BACKUPS=$HOME/trust-backups
PUBLISH=/opt/trust-broker/admin/publish.sh

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ $EUID -ne 0 ]] || die "Run this as yourself, without sudo. It asks for your password when needed."
[[ $(id -un) != agents ]] || die "This is for your own account, not the agents' one."

run() { printf '\n\033[2m$ %s\033[0m\n' "$*"; "$@"; }     # shows what it does
ask() { local answer; read -rp "$1 " answer || return 1; [[ $answer == yes ]]; }

deploy() {   # stops if the release fails, so that an older one is not installed by mistake
    if [[ -x $AGENTS ]]; then run "$AGENTS" release || return; fi
    run sudo "$BROKER" update
}
session() {   # ends the menu: an agent controls this window while it runs, and could imitate the menu or a password prompt
    local code
    [[ -x $AGENTS ]] || { echo "Agents have no user of their own yet. See: trust-broker help"; return 1; }
    echo "Do not type your password in this window from now on, even if Claude seems to have closed. Use a new window for that."
    run "$AGENTS" "$@"; code=$?
    printf '\nThe menu is closed. Close this window too, and open a new one for anything that needs your password.\n'
    exit "$code"
}
claude() { session claude; }
resume() { session claude --resume; }
status() {
    run sudo "$BROKER" status
    echo
    local unit
    for unit in trust-broker trust-worker caddy; do printf '%-13s %s\n' "$unit" "$(systemctl is-active "$unit")"; done
    run sudo "$BROKER" web status
}
policy() {
    run sudoedit "$POLICY" || return
    if ! run sudo "$BROKER" check-policy; then
        echo "The policy has a mistake. The broker still runs with the old one, but would not start again. Fix it now."
        return 1
    fi
    ask "Restart the broker to use it? Waiting requests are dropped. Type yes:" || { echo "Not restarted."; return 0; }
    run sudo systemctl restart trust-broker && echo "Restarted."
}
passkey() { run sudo "$BROKER" enroll-code; }
web() {
    local choice
    run sudo "$BROKER" web status
    read -rp "Type on, off, or press Enter to leave it: " choice || return
    case $choice in on|off) run sudo "$BROKER" web "$choice" ;; "") ;; *) echo "Nothing was changed." ;; esac
}
backup() {
    local file
    file=$BACKUPS/vault-$(date +%Y%m%d-%H%M%S).db
    mkdir -p "$BACKUPS" && chmod 700 "$BACKUPS" && run sudo "$BROKER" backup "$file" || return
    ask "Check it now? You need the recovery key. Type yes:" || return 0
    run sudo "$BROKER" check-backup "$file"
}
check() {
    local files=() file
    for file in "$BACKUPS"/*.db; do [[ ! -f $file ]] || files+=("$file"); done
    (( ${#files[@]} )) || { echo "No backups in $BACKUPS."; return 1; }
    file=${files[-1]}                                  # the names sort by date
    echo "The newest backup is $file"
    run sudo "$BROKER" check-backup "$file"
}
log() { run sudo journalctl -u trust-broker -u trust-worker -u trust-login -n 60 --no-pager; }
publish() { run bash "$PUBLISH"; }

NAMES=(deploy claude resume status log policy web passkey backup check publish)
TEXTS=("Install finished changes, after showing them" "Start Claude Code as the agents' user, and close the menu" "The same, with an earlier conversation"
       "Status: agents, passkeys, values, services" "Show the log" "Edit the policy: what agents may do"
       "Turn web access on or off" "Add a passkey: get a one-time code" "Make a backup" "Check the newest backup"
       "Publish finished changes on GitHub, without your personal details")

if (( $# )); then
    for name in "${NAMES[@]}"; do [[ $name != "$1" || $# -ne 1 ]] || { "$name"; exit; }; done
    die "Choose one of: ${NAMES[*]}"
fi
trap 'echo' INT       # Ctrl+C stops a command, not the menu
while true; do
    printf '\n\033[1mTrust broker\033[0m\n'
    for i in "${!NAMES[@]}"; do printf ' %3s  %-8s %s\n' $((i + 1)) "${NAMES[i]}" "${TEXTS[i]}"; done
    printf ' %3s  %-8s %s\n' q quit "Leave"
    choice=""
    read -rp "Choose: " choice || (( $? > 128 )) || { echo; exit 0; }
    [[ $choice != q && $choice != quit ]] || exit 0
    found=""
    for i in "${!NAMES[@]}"; do [[ $choice != "$((i + 1))" && $choice != "${NAMES[i]}" ]] || found=${NAMES[i]}; done
    if [[ -z $found ]]; then [[ -z $choice ]] || echo "There is no '$choice' in the menu."; continue; fi
    "$found" || printf '\nThis did not finish. See the messages above.\n'
done
