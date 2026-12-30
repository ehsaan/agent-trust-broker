#!/usr/bin/env bash
#
# Publishes the commits on 'main', without your personal details, after showing them. Used by: trust-menu publish
#
# It needs two things of your own, and asks for them the first time:
#   - a script that writes a cleaned copy of 'main' to the bundle FOLDER.bundle, when called with FOLDER. It runs as the
#     agents' user. Keep it out of this repository, because it names what it removes
#   - your clone of the public repository. Only you can push from it: agents do not get your GitHub login

set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin
AGENTS=/usr/local/bin/agents
CONF=$HOME/.config/trust-publish       # SCRIPT <tab> CLONE
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
readable() {   # show control and direction characters as codes, so that a change cannot hide itself
    /usr/bin/python3 -I -c '
import sys, unicodedata
for line in sys.stdin.buffer:
    line = line.decode("utf-8", "backslashreplace")
    print("".join(c if c in "\n\t" or unicodedata.category(c)[0] != "C" else "\\u{%x}" % ord(c) for c in line), end="")'
}

[[ $EUID -ne 0 ]] || die "Run this as yourself, without sudo."
[[ -x $AGENTS ]] || die "Agents have no user of their own yet. See: trust-broker help"
if [[ ! -e $CONF ]]; then
    read -rp "Full path of the script that makes the cleaned copy: " script
    read -rp "Full path of your clone of the public repository: " clone
    [[ $script == /* && $clone == /* ]] || die "Both must be full paths, starting with /."
    [[ -d $clone/.git ]] || die "$clone is not a Git clone."
    mkdir -p "$HOME/.config"
    printf '%s\t%s\n' "$script" "$clone" > "$CONF"
    echo "Saved in $CONF. Edit or delete that file to change it."
fi
IFS=$'\t' read -r script clone < "$CONF" || true
[[ $script == /* && $clone == /* && -d $clone/.git ]] || die "$CONF is wrong. Delete it, then run this again."
git() { command git -C "$clone" "$@"; }

echo "Making a cleaned copy of 'main'..."
[[ -z $("$AGENTS" git status --porcelain) ]] || echo "Note: uncommitted changes are not included."
bundle=$(mktemp)
folder=$("$AGENTS" mktemp -d)
clean_up() { rm -f -- "${bundle:?}"; "$AGENTS" rm -rf -- "${folder:?}"; }
[[ $folder =~ ^/tmp/[A-Za-z0-9._-]+$ ]] || { rm -f -- "${bundle:?}"; die "Could not create a temporary folder."; }
trap clean_up EXIT
"$AGENTS" "$script" "$folder/copy" || die "The cleaned copy was not made. Nothing was published."
"$AGENTS" cat "$folder/copy.bundle" > "$bundle"

git fetch -q origin main || die "Could not read the public repository."
old=$(git rev-parse FETCH_HEAD)
git -c fetch.fsckObjects=true fetch -q --no-tags "$bundle" main
new=$(git rev-parse FETCH_HEAD)      # what you read is what is pushed, even if the copy changes meanwhile
[[ $old != "$new" ]] || { echo "Nothing to publish: the public repository is up to date."; exit 0; }
git merge-base --is-ancestor "$old" "$new" \
    || die "The cleaned copy does not continue the public history. Nothing was published."

# Every commit, not only the end result: what a later commit removed would be public too.
changes=$(git log --reverse --no-color --format=fuller --stat -p --diff-merges=first-parent --no-ext-diff --no-textconv "$old..$new" | readable)
if [[ -t 1 ]] && command -v less >/dev/null; then LESSSECURE=1 less <<< "$changes"; else printf '%s\n' "$changes"; fi
echo "These commits will be published at $(git remote get-url --push origin):"
git log --reverse --no-color --format='  %h %an <%ae>: %s' "$old..$new" | readable
echo "This cannot be undone: others can copy them at once. Look for names, addresses, domains and keys."
read -rp "Type yes to publish: " answer || answer=""
[[ $answer == yes ]] || { echo "Nothing was published."; exit 1; }
git push -q origin "$new:refs/heads/main"
echo "Published."
if [[ $(git symbolic-ref -q --short HEAD) != main ]] || ! git merge -q --ff-only "$new"; then
    echo "Note: your clone in $clone was not updated. Run 'git pull' there."
fi
