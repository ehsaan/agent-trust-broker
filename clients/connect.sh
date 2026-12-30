#!/usr/bin/env bash
#
# Connects an agent to the trust broker for your account. Run it as yourself, not with sudo.
#   ./connect.sh claude-code|gemini-cli [--url https://MCP_DOMAIN]
#
# Get a token first, on the broker's machine:  sudo trust-broker client-add NAME
# On another machine, copy this folder there and add --url.

set -euo pipefail
usage() { echo "Usage: $0 claude-code|gemini-cli [--url https://MCP_DOMAIN]" >&2; exit 1; }
[[ $EUID -ne 0 ]] || { echo "Run this as yourself, not with sudo." >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
AGENT=${1:-} URL=""
case $AGENT in claude-code) PROGRAM=claude ;; gemini-cli) PROGRAM=gemini ;; *) usage ;; esac
if [[ $# -eq 3 && $2 == --url ]]; then URL=${3%/}; elif [[ $# -ne 1 ]]; then usage; fi
if [[ -z $URL ]]; then
    PORT=$(sed -n 's/^MCP_PORT="\([0-9]*\)".*/\1/p' "$HERE/../trust.conf" 2>/dev/null || true)
    [[ -n $PORT ]] || { echo "On another machine than the broker's, add: --url https://MCP_DOMAIN" >&2; exit 1; }
    URL=http://127.0.0.1:$PORT
fi
# The token must not cross the network without encryption.
[[ $URL =~ ^https://[a-z0-9.-]+$ || $URL =~ ^http://127\.0\.0\.1:[0-9]+$ ]] || { echo "The address must look like https://mcp.example.com" >&2; exit 1; }
for tool in "$PROGRAM" python3 curl; do
    command -v "$tool" >/dev/null || { echo "$tool is not installed." >&2; exit 1; }
done

read -rsp "Token for $AGENT: " TOKEN; echo
[[ $TOKEN =~ ^tb_[A-Za-z0-9_-]{43}$ ]] || { echo "That is not a trust broker token." >&2; exit 1; }
# Passed on standard input, so other users cannot see the token in the process list.
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X POST -H @- "$URL/mcp" <<< "Authorization: Bearer $TOKEN" || true)
case $code in
    000) echo "No answer from $URL. From another machine, it must be on the same network as the broker." >&2; exit 1 ;;
    401) echo "The broker did not accept this token. From another machine, the client needs 'remote: true' in the policy." >&2; exit 1 ;;
    4[0-9][0-9]) ;;     # signed in; the empty request itself is refused
    *) echo "Unexpected answer from the broker (HTTP $code)." >&2; exit 1 ;;
esac

# The installed copy belongs to root, so agents cannot change it. Other machines get their own copy.
HOOK=/opt/trust-broker/clients/prompt_check.py
if [[ ! -f $HOOK ]]; then
    HOOK=$HOME/.local/share/trust-broker/prompt_check.py
    mkdir -p "$(dirname "$HOOK")"
    cp "$HERE/prompt_check.py" "$HOOK"
fi

if [[ $AGENT == claude-code ]]; then
    claude mcp remove --scope user trust-broker >/dev/null 2>&1 || true
    claude mcp add --scope user --transport http trust-broker "$URL/mcp" --header "Authorization: Bearer $TOKEN" >/dev/null
fi

# Adds or refreshes our settings, and leaves the rest of the files alone.
TRUST_TOKEN=$TOKEN python3 - "$AGENT" "$URL" "$HERE/instructions.md" "$HOOK" <<'EOF'
import json, os, re, shlex, shutil, sys, time
from pathlib import Path

agent, url, instructions, hook = sys.argv[1:]
gemini = agent == "gemini-cli"
if gemini:
    home, memory_name, event = Path(os.environ.get("GEMINI_CLI_HOME") or Path.home()) / ".gemini", "GEMINI.md", "BeforeAgent"
else:
    home, memory_name, event = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude"), "CLAUDE.md", "UserPromptSubmit"
home.mkdir(parents=True, exist_ok=True)

def save(path, text, private=False):
    if path.exists():
        if path.read_text() == text:
            return
        shutil.copy2(path, f"{path}.bak.{time.strftime('%Y%m%d-%H%M%S')}")
    elif private:
        path.touch(mode=0o600)
    if private:
        path.chmod(0o600)
    path.write_text(text)

settings = home / "settings.json"
try:
    data = json.loads(settings.read_text()) if settings.exists() else {}
except ValueError:
    sys.exit(f"{settings} is not plain JSON (it may have comments), so it was not changed. Remove them and try again.")
command = f"python3 -I {shlex.quote(hook)}"
hooks = data.setdefault("hooks", {}).setdefault(event, [])
if not any(h.get("command") == command for group in hooks for h in group.get("hooks", [])):
    # Gemini counts in milliseconds, Claude Code in seconds.
    hooks.append({"hooks": [{"type": "command", "command": command, "timeout": 10000 if gemini else 10}]})
if gemini:
    data.setdefault("mcpServers", {})["trust-broker"] = {
        "httpUrl": f"{url}/mcp", "headers": {"Authorization": "Bearer " + os.environ["TRUST_TOKEN"]}, "timeout": 120000}
save(settings, json.dumps(data, indent=2) + "\n", private=gemini)

start, end = "<!-- trust-broker start -->", "<!-- trust-broker end -->"
section = f"{start}\n{Path(instructions).read_text().strip()}\n{end}"
memory = home / memory_name
old = memory.read_text() if memory.exists() else ""
pattern = re.escape(start) + ".*?" + re.escape(end)
save(memory, re.sub(pattern, lambda _: section, old, flags=re.S) if start in old else f"{old.rstrip()}\n\n{section}\n".lstrip())
EOF
echo "Done. Restart $PROGRAM, then ask it: which private items can you use?"
