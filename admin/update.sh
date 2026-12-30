#!/usr/bin/env bash
#
# Updates the broker from your source folder, after showing what changed. Installed by setup-trust.sh.
#   sudo trust-broker update [--from FOLDER] [--repin-model]
#
# Programs that run as you, such as agents, can change the source folder. So this copies the files first,
# to a place only root can write, shows you the difference with what is installed, and installs that copy.

set -euo pipefail
umask 022
KEEP=/var/lib/trust-source       # current: the files last installed; new: the ones you are asked about
FILES=(setup-trust.sh update-trust.sh uninstall-trust.sh requirements.txt policy.example.yaml trust.conf
       broker browser_worker clients web admin)
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
as_you() { if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then runuser -u "$SUDO_USER" -- "$@"; else "$@"; fi; }

copy() {   # copy FOLDER NAME: read with your rights, so that a link cannot fetch a file of root's
    rm -rf "${KEEP:?}/${2:?}"
    install -d -m 700 "$KEEP" "$KEEP/$2"
    as_you tar -C "$1" --exclude=__pycache__ --exclude='*.pyc' -cf - "${FILES[@]}" \
        | tar -C "$KEEP/$2" --no-same-owner --no-same-permissions -xf - || die "Could not read the files in $1."
    [[ -z $(find "$KEEP/$2" ! -type f ! -type d) ]] || die "$1 holds links or special files. Nothing was installed."
}

readable() {   # show control and direction characters as codes, so that a change cannot hide itself
    /usr/bin/python3 -I -c '
import sys, unicodedata
for line in sys.stdin.buffer:
    line = line.decode("utf-8", "backslashreplace")
    print("".join(c if c in "\n\t" or unicodedata.category(c)[0] != "C" else "\\u{%x}" % ord(c) for c in line), end="")'
}

[[ $EUID -eq 0 ]] || die "Run this with sudo."
if [[ ${1:-} == remember ]]; then   # used by the installer, when it is done
    if [[ $2 == "$KEEP/new" ]]; then     # already a copy, which only root can read
        rm -rf "${KEEP:?}/kept" && cp -a "$2" "${KEEP:?}/kept"
    else
        copy "$2" kept
    fi
    rm -rf "${KEEP:?}/current" && mv "${KEEP:?}/kept" "${KEEP:?}/current"
    printf '%s\n' "${TRUST_SOURCE:-$2}" > "$KEEP/folder"
    exit
fi

FROM=$(cat "$KEEP/folder" 2>/dev/null || true)
OPTIONS=()
while (( $# )); do
    case $1 in
        --from) FROM=$(realpath -- "${2:?}"); shift 2 ;;
        --repin-model) OPTIONS+=("$1"); shift ;;
        *) die "Unknown option: $1" ;;
    esac
done
[[ -n $FROM && -d $FROM ]] || die "Add --from FOLDER, the folder with setup-trust.sh."
exec 9> /run/trust-update.lock && flock -n 9 || die "Another update is still running."
copy "$FROM" new
install -d -m 700 "$KEEP/current"
if changes=$(cd "$KEEP" && diff -ruN current new); then
    echo "The files in $FROM are the same as the installed ones."
    (( ${#OPTIONS[@]} )) || exit 0
else
    (( $? == 1 )) || die "Could not compare the files."
    changes=$(readable <<< "$changes")
    if [[ -t 1 ]] && command -v less >/dev/null; then LESSSECURE=1 less <<< "$changes"; else printf '%s\n' "$changes"; fi
    echo "Files that differ from the installed version:"
    (cd "$KEEP" && diff -rqN current new || true) | sed -E 's/^Files current\/(.*) and new\/.* differ$/    \1/' | readable
fi
echo "This runs as root. Continue only if you expected every change. An agent may have made some of them."
read -rp "Type yes to install: " answer
[[ $answer == yes ]] || { rm -rf "${KEEP:?}/new"; echo "Nothing was installed."; exit 1; }
TRUST_SOURCE=$FROM bash "$KEEP/new/update-trust.sh" "${OPTIONS[@]}"
rm -rf "${KEEP:?}/new"
