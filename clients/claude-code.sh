#!/usr/bin/env bash
#
# Connects Claude Code to the trust broker for your account. Run it as yourself, not with sudo.
# Get a token first:  sudo trust-broker client-add claude-code

set -euo pipefail
[[ $EUID -ne 0 ]] || { echo "Run this as yourself, not with sudo." >&2; exit 1; }
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
PORT=$(sed -n 's/^MCP_PORT="\([0-9]*\)".*/\1/p' "$HERE/../trust.conf")
HOOK=/opt/trust-broker/clients/prompt_check.py
[[ -n $PORT && -f $HOOK ]] || { echo "Run setup-trust.sh first." >&2; exit 1; }

read -rsp "Token for claude-code: " TOKEN; echo
[[ $TOKEN =~ ^tb_[A-Za-z0-9_-]{43}$ ]] || { echo "That is not a trust broker token." >&2; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X POST -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/mcp" || true)
[[ $code != 401 && $code != 000 ]] || { echo "The broker did not accept this token (HTTP $code)." >&2; exit 1; }

claude mcp remove --scope user trust-broker >/dev/null 2>&1 || true
claude mcp add --scope user --transport http trust-broker "http://127.0.0.1:$PORT/mcp" --header "Authorization: Bearer $TOKEN" >/dev/null

# Adds or refreshes our section and hook; leaves the rest of both files alone.
python3 - "$HERE/instructions.md" "$HOOK" <<'EOF'
import json, os, re, shutil, sys, time
from pathlib import Path

home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
home.mkdir(exist_ok=True)

def save(path, text):
    if path.exists():
        if path.read_text() == text:
            return
        shutil.copy2(path, f"{path}.bak.{time.strftime('%Y%m%d-%H%M%S')}")
    path.write_text(text)

start, end = "<!-- trust-broker start -->", "<!-- trust-broker end -->"
section = f"{start}\n{Path(sys.argv[1]).read_text().strip()}\n{end}"
memory = home / "CLAUDE.md"
old = memory.read_text() if memory.exists() else ""
pattern = re.escape(start) + ".*?" + re.escape(end)
new = re.sub(pattern, lambda _: section, old, flags=re.S) if start in old else f"{old.rstrip()}\n\n{section}\n".lstrip()
save(memory, new)

settings = home / "settings.json"
data = json.loads(settings.read_text()) if settings.exists() else {}
command = f"python3 -I {sys.argv[2]}"
hooks = data.setdefault("hooks", {}).setdefault("UserPromptSubmit", [])
if not any(h.get("command") == command for group in hooks for h in group.get("hooks", [])):
    hooks.append({"hooks": [{"type": "command", "command": command, "timeout": 10}]})
    save(settings, json.dumps(data, indent=2) + "\n")
EOF
echo "Done. Restart Claude Code, then ask it: which private items can you use?"
