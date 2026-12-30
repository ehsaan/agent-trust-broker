#!/usr/bin/env bash
#
# Gives your AI agents their own Linux user, 'agents': no sudo, no password, no access to your files.
# Installed by setup-trust.sh. Close your agents first, then:
#   sudo trust-broker agents [FOLDER]         set up; FOLDER is where they develop the trust broker
#   sudo trust-broker agents --share FOLDER   also let them work in another folder
#   sudo trust-broker agents --undo           give the folders back to you; keeps /home/agents
#
# - The files move to /home/agents/projects and belong to 'agents'. Your old path becomes a link to them, so you can still
#   open and edit them there. The original folder is kept next to it, as FOLDER.before-agents-DATE.
# - /srv/trust-release belongs to you. 'agents release' copies finished changes there; updates are installed from it.
#   It is not in the agents' home, because they could change it there, and updates run as root.
# - Afterwards, start agents with: agents claude
# Safe to run again.
#
# Every path that is deleted or changed recursively is written as ${NAME:?}: if it is empty, the script stops.

set -euo pipefail
umask 022
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
AGENTS=agents
HOME_DIR=/home/agents
PROJECTS=$HOME_DIR/projects
RELEASE=/srv/trust-release
CONF=/etc/trust-agents.conf
SUDOERS=/etc/sudoers.d/trust-agents
COMMAND=/usr/local/bin/agents
KEEP=/var/lib/trust-source
DATE=$(date +%Y%m%d-%H%M%S)
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)

PROBLEMS=0
step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '    ok    %s\n' "$*"; }
bad()  { printf '    FAIL  %s\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run this with sudo."
YOU=${SUDO_USER:-}
[[ -n $YOU && $YOU != root && $YOU != "$AGENTS" ]] || die "Run this with sudo from your own account."
YOUR_HOME=$(getent passwd "$YOU" | cut -d: -f6)
[[ $YOUR_HOME == /*/* ]] || die "The home folder of $YOU was not found."
as_you()    { ( cd / && runuser -u "$YOU" -- env HOME="$YOUR_HOME" "$@" ); }
as_agents() { ( cd / && runuser -u "$AGENTS" -- env HOME="$HOME_DIR" PATH="$HOME_DIR/.local/bin:$PATH" "$@" ); }

# Asks the system. The 'test' program of newer Ubuntu versions looks only at the basic permissions, not at setfacl's.
# shellcheck disable=SC2016
can_write() { "$1" bash -c '[[ -w $1 ]]' _ "$2"; }

check_folder() {   # prints the full path. It may be a link only if this script made it
    local f
    f=$(realpath -e -- "$(dirname -- "$1")")/$(basename -- "$1") || die "$1 does not exist."
    [[ $1 != */. && $1 != . && $1 != *.. ]] || f=$(realpath -e -- "$1")
    [[ -d $f && $f == "$YOUR_HOME"/*/* ]] || die "$f is not a folder at least two levels below $YOUR_HOME."
    [[ $f =~ ^[A-Za-z0-9._/-]+$ && $f != */.* ]] || die "$f: the path may hold only letters, digits, - and _, and no hidden folders."
    if [[ -L $f ]]; then
        grep -qsxF -- "$f"$'\t'"$PROJECTS/$(basename "$f")" "$CONF" || die "$f is a link. Use the real folder."
    else
        [[ $(stat -c %U "$f") == "$YOU" ]] || die "$f does not belong to you."
    fi
    printf '%s' "$f"
}

check_pair() {     # a line of $CONF, before anything is changed or deleted because of it
    [[ $1 == "$YOUR_HOME"/*/* && $2 == "$PROJECTS"/?* && $1 != *..* && $2 != *..* ]] || die "$CONF is damaged. Nothing was changed."
}

content() { tar -C "${1:?}" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=0 -cf - . | sha256sum; }

# copy_folder FROM_USER FROM TO_USER TO: copies with the rights of each side, never root's, and compares the result.
copy_folder() {
    local from=$1 source=$2 to=$3 target=$4 part=$4.copying-$DATE
    "$to" mkdir -- "$part"
    "$from" tar -C "$source" -cf - . </dev/null | "$to" tar -C "$part" -xf - || die "The copy failed. The original was not changed. Left over: $part"
    [[ $("$from" bash -c "$(declare -f content); content \"\$1\"" _ "$source") == "$("$to" bash -c "$(declare -f content); content \"\$1\"" _ "$part")" ]] \
        || die "The copy differs from the original, which was not changed. Is a program still writing there? Left over: $part"
    "$to" mv -nT -- "$part" "$target"
}

share() {
    local folder=$1 seen
    seen=$PROJECTS/$(basename "$folder")
    check_pair "$folder" "$seen"
    if [[ -L $folder ]]; then ok "$folder is already in $seen"; return; fi
    as_agents test ! -e "$seen" || die "$seen exists already."
    copy_folder as_you "$folder" as_agents "$seen"
    # Agents own it, so Git refuses to run there as you: an agent could otherwise add a hook that runs with your rights.
    as_agents setfacl -R -P -m "u:$YOU:rwX,u:$AGENTS:rwX" "$seen"
    as_agents setfacl -R -P -d -m "u:$YOU:rwX,u:$AGENTS:rwX" "$seen"
    move_venv "$seen" "$folder" "$seen"
    as_you mv -nT -- "$folder" "$folder.before-agents-$DATE"
    as_you ln -sT -- "$seen" "$folder"
    printf '%s\t%s\n' "$folder" "$seen" >> "$CONF"
    ok "$folder is now in $seen"
    ok "the original is kept in $folder.before-agents-$DATE"
}

move_venv() {   # move_venv WHERE OLD NEW: a Python environment holds its own path
    # shellcheck disable=SC2016
    as_agents bash -c 'cd "${1:?}" && [[ -d .venv/bin ]] || exit 0
        grep -rlIF -- "$2/.venv" .venv/bin | while IFS= read -r f; do [[ -L $f ]] || sed -i "s#$2/.venv#$3/.venv#g" "$f"; done' _ "$@" </dev/null
}

undo() {
    [[ -f $CONF ]] || die "Not set up."
    ! pgrep -u "$AGENTS" >/dev/null || die "Programs of $AGENTS are still running. Close them first: ps -u $AGENTS"
    local folder seen line lines
    mapfile -t lines < "$CONF"
    for line in "${lines[@]}"; do IFS=$'\t' read -r folder seen <<< "$line"; check_pair "$folder" "$seen"; done
    for line in "${lines[@]}"; do
        IFS=$'\t' read -r folder seen <<< "$line"
        if [[ ! -L $folder ]]; then ok "$folder is already a normal folder"; continue; fi
        copy_folder as_agents "$seen" as_you "$folder.back"
        ( as_agents() { as_you "$@"; }; move_venv "$folder.back" "$seen" "$folder" )
        as_you rm -- "${folder:?}"          # only the link
        as_you mv -nT -- "$folder.back" "$folder"
        as_agents mv -nT -- "$seen" "$seen.undone-$DATE"
        ok "$folder is yours again. The agents' copy is kept in $seen.undone-$DATE"
    done
    [[ ! -d $KEEP ]] || head -n 1 "$CONF" | cut -f1 > "$KEEP/folder"
    rm -f -- /etc/sudoers.d/trust-agents /usr/local/bin/agents /etc/trust-agents.conf
    cat <<EOF
Undone. Kept: $HOME_DIR and $RELEASE. To delete the user and its files: sudo userdel -r $AGENTS
Agents could change .git/config and .git/hooks in these folders. Look at both before you use Git there as yourself.
Your own agents need new tokens: sudo trust-broker client-add claude-code, then clients/connect.sh claude-code
EOF
}

for tool in setfacl tar runuser visudo git; do command -v "$tool" >/dev/null || die "$tool is missing."; done
case ${1:-} in
    --undo) undo; exit ;;
    --share)
        [[ -f $CONF ]] || die "Run this without --share first."
        [[ $# -eq 2 ]] || die "Use: sudo trust-broker agents --share FOLDER"
        folder=$(check_folder "$2")
        share "$folder"; exit ;;
    -*) die "Unknown option: $1" ;;
esac

################################################################################
FOLDER=${1:-$(cut -f1 "$CONF" 2>/dev/null | head -n 1 || true)}
FOLDER=${FOLDER:-$(cat "$KEEP/folder" 2>/dev/null || true)}
[[ -n $FOLDER ]] || die "Add the folder of the trust broker: sudo trust-broker agents FOLDER"
FOLDER=$(check_folder "$FOLDER")
SEEN=$PROJECTS/$(basename "$FOLDER")
[[ -d $FOLDER/.git && -f $FOLDER/setup-trust.sh ]] || die "$FOLDER is not the folder of the trust broker."
# Releases are made from 'main'. Without these scripts in it, the next update would remove this command again.
if [[ -L $FOLDER ]]; then in_folder() { as_agents git -C "$SEEN" "$@"; }; else in_folder() { as_you git -C "$FOLDER" "$@"; }; fi
in_folder cat-file -e main:admin/setup-agents.sh 2>/dev/null \
    || die "Commit the current changes on 'main' first."
[[ ! -f $CONF || $(head -n 1 "$CONF" | cut -f1) == "$FOLDER" ]] || die "Already set up for another folder. Use --share, or --undo first."
if pgrep -u "$YOU" -x 'claude|gemini' >/dev/null; then
    echo "Claude Code or Gemini CLI is running under your account. Close it first, so that nothing changes while this runs."
    read -rp "Type yes to continue anyway: " answer
    [[ $answer == yes ]] || exit 1
fi

step "1/6 User"
id "$AGENTS" >/dev/null 2>&1 || useradd --create-home --home-dir "$HOME_DIR" --user-group --shell /bin/bash --comment "AI agents" "$AGENTS"
[[ $(id -Gn "$AGENTS") == "$AGENTS" ]] || die "$AGENTS is in extra groups: $(id -Gn "$AGENTS")"
chmod 700 "$HOME_DIR"
ok "$AGENTS has no password, no sudo and no extra groups"

setfacl -m "u:$YOU:x" "${HOME_DIR:?}"        # you may pass through it to the projects; the rest stays closed
step "2/6 Development folder"
as_agents mkdir -p "$PROJECTS"
as_agents setfacl -m "u:$YOU:rx" "$PROJECTS"
share "$FOLDER"

step "3/6 Command"
install -m 755 "$HERE/agents" "$COMMAND"
rule=$(mktemp)
echo "$YOU ALL=($AGENTS) NOPASSWD: ALL" > "$rule"      # from you to agents, which is less; never the other way
visudo -cqf "$rule" >/dev/null || die "The sudo rule is not valid. It was not installed."
install -m 440 "$rule" "$SUDOERS"
rm -f -- "${rule:?}"
ok "you can start programs as $AGENTS without a password"

step "4/6 Programs and settings"
FIRST=0
if [[ ! -e $HOME_DIR/.claude/.moved ]]; then
    FIRST=1
    # Read with your rights and written with theirs, so that a link cannot fetch or overwrite anything else.
    program=$(as_you readlink -f "$YOUR_HOME/.local/bin/claude" || true)
    if [[ $program == "$YOUR_HOME"/.local/share/claude/versions/* && -f $program ]]; then
        # shellcheck disable=SC2016
        as_you cat "$program" | as_agents bash -c 'mkdir -p ~/.local/bin ~/.local/share/claude/versions && cat > "$1" && chmod 755 "$1" && ln -sf "$1" ~/.local/bin/claude' \
            _ "$HOME_DIR/.local/share/claude/versions/$(basename "$program")"
        ok "copied Claude Code $(basename "$program")"
    else
        bad "Claude Code was not found in $YOUR_HOME/.local. Install it with: agents bash"
    fi
    key() { sed 's/[^A-Za-z0-9]/-/g' <<< "$1"; }     # how Claude Code names a project's folder
    old=.claude/projects/$(key "$FOLDER") new=.claude/projects/$(key "$SEEN")
    # Logins, other projects and prompt history stay with you.
    files=()
    for f in .claude/CLAUDE.md .claude/settings.json .claude/skills .claude/plugins .claude/plans "$old" .gemini/GEMINI.md .gemini/settings.json; do
        [[ ! -e $YOUR_HOME/$f ]] || files+=("$f")
    done
    if (( ${#files[@]} )); then
        as_you tar -C "$YOUR_HOME" -cf - "${files[@]}" | as_agents tar -C "$HOME_DIR" -xf -
    fi
    # shellcheck disable=SC2016
    as_agents bash -c 'cd "${HOME:?}" && mkdir -p .claude && { [[ ! -d $1 || -e $2 ]] || mv "$1" "$2"; }
        for f in .claude/settings.json .claude/plugins/*.json .gemini/settings.json; do [[ ! -f $f ]] || sed -i "s#$3/#$HOME/#g" "$f"; done
        chmod -R go= .claude; [[ ! -d .gemini ]] || chmod -R go= .gemini; touch .claude/.moved' _ "$old" "$new" "$YOUR_HOME"
    ok "copied settings, skills, plugins and the notes and conversations of this project"
else
    ok "already copied"
fi

step "5/6 Release folder"
[[ -d $RELEASE ]] || install -d -m 750 -o "$YOU" -g "$(id -gn "$YOU")" "$RELEASE"
as_you "$COMMAND" release || bad "the release could not be made"
if [[ -f $FOLDER/trust.conf && ! -e $RELEASE/trust.conf ]]; then
    as_you cp "$FOLDER/trust.conf" "$RELEASE/trust.conf"
    ok "trust.conf is now in $RELEASE. Change it there; the one in the development folder is no longer used"
fi
if [[ -d $KEEP ]]; then printf '%s\n' "$RELEASE" > "$KEEP/folder"; fi
ok "updates are installed from $RELEASE"

step "6/6 Tokens and checks"
if (( FIRST )); then
    PORT=$(sed -n 's/^MCP_PORT=//p' /etc/trust-broker/trust.env)
    known=$(/usr/local/bin/trust-broker status | sed -n 's/^agents: *//p')
    for agent in claude-code gemini-cli; do
        [[ ", $known, " == *", $agent, "* ]] || continue
        # A new token: the one in your own settings stops working.
        if token=$(/usr/local/bin/trust-broker client-add "$agent") \
            && as_agents /bin/bash /opt/trust-broker/clients/connect.sh "$agent" --url "http://127.0.0.1:$PORT" <<< "$token" >/dev/null; then
            ok "$agent has a new token; the old one no longer works"
        else
            bad "$agent could not be connected; run connect.sh again"
        fi
        unset token
    done
fi
closed=1
for path in "$YOUR_HOME" "$YOUR_HOME/.claude" "$YOUR_HOME/.claude.json" "$YOUR_HOME/.ssh" "$RELEASE" /var/lib/trust-broker /etc/trust-broker "$KEEP"; do
    if as_agents ls "$path" >/dev/null 2>&1 || can_write as_agents "$path"; then bad "$AGENTS can open $path"; closed=0; fi
done
(( ! closed )) || ok "$AGENTS cannot open your home folder, the release folder or the broker's files"
if as_agents sudo -n true >/dev/null 2>&1; then bad "$AGENTS can use sudo"; else ok "$AGENTS cannot use sudo"; fi
if as_agents git -C "$SEEN" status --short >/dev/null 2>&1 && can_write as_agents "$SEEN"; then ok "$AGENTS can work in $SEEN"; else bad "$AGENTS cannot work in $SEEN"; fi
if can_write as_you "$FOLDER/README.md"; then ok "you can edit the files in $FOLDER"; else bad "you cannot edit the files in $FOLDER"; fi
if as_you git -C "$FOLDER" status --short >/dev/null 2>&1; then bad "Git still runs in $FOLDER as $YOU; is there a safe.directory setting?"; else ok "Git does not run in $FOLDER as $YOU. Use: agents git"; fi
if as_agents claude --version >/dev/null 2>&1; then ok "Claude Code starts as $AGENTS"; else bad "Claude Code does not start as $AGENTS"; fi

cat <<EOF

Next:
  1. agents claude            log in once with /login
  2. agents claude --resume   to continue an earlier conversation of this project
  3. agents release           when changes on 'main' are ready, then: sudo trust-broker update
Do not run programs from $FOLDER as yourself, and do not start 'claude' without 'agents'.
To go back: sudo trust-broker agents --undo
EOF
(( PROBLEMS == 0 )) || { printf '\n%s problem(s) above.\n' "$PROBLEMS"; exit 1; }
