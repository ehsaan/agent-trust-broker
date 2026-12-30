#!/usr/bin/env bash
#
# Installs the trust broker: a local service that uses your secrets for AI agents
# without showing them.
#
#   cp trust.conf.example trust.conf     # then edit it
#   Review this script, then run:   sudo ./setup-trust.sh
#
#   agents -> 127.0.0.1:MCP_PORT -> broker -> local model -> your approval -> action
#   your phone -> Caddy (HTTPS) -> /run/trust-approve.sock -> broker
#
#   --restore-key   ask for the recovery key instead of making a new master key
#   --repin-model   accept the installed version of MODEL as the trusted one
#
# Safe to run again. Never overwrites the vault, the master key or policy.yaml.

set -euo pipefail
umask 022

SRC=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
APP=/opt/trust-broker
ETC=/etc/trust-broker
STATE=/var/lib/trust-broker
CRED=$ETC/master-key.cred
SOCK=/run/trust-approve.sock
WEB_USER="user-trust-web"          # runs the browser; cannot read the vault
WORKER_SOCK=/run/trust-worker.sock
# Chromium for Playwright (see requirements.in). Change all three together; see README, Development.
BROWSER_VERSION=161.0.8219.4
BROWSER_SHA256=5a72bbd73f9031eaca95a604d8e0c2a88286bf35109f2036928ca28c0152a430
BROWSER_URL=https://storage.googleapis.com/chrome-for-testing-public/$BROWSER_VERSION/linux64/chrome-headless-shell-linux64.zip
CADDYFILE=/etc/caddy/Caddyfile
CADDY_IMPORT="import /etc/caddy/trust.d/*.caddy"

WARNINGS=0
step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mok\033[0m    %s\n' "$*"; }
warn() { printf '    \033[33mWARN\033[0m  %s\n' "$*"; WARNINGS=$((WARNINGS + 1)); }
die()  { printf '\n\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

# write_file PATH MODE < content. Keeps a timestamped backup of a changed file.
write_file() {
    local path=$1 mode=$2 tmp
    tmp=$(mktemp)
    cat > "$tmp"
    if [[ -e $path ]] && ! cmp -s "$tmp" "$path"; then
        cp -a "$path" "$path.bak.$(date +%Y%m%d-%H%M%S)"
    fi
    install -m "$mode" "$tmp" "$path"
    rm -f "$tmp"
}

wait_for() {   # SECONDS COMMAND...
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        (( SECONDS < deadline )) || return 1
        sleep 1
    done
}

################################# 1. Settings ##################################

step "1/7 Checking settings"

[[ $EUID -eq 0 ]] || die "Run this with sudo: sudo $0"
RESTORE_KEY=0 REPIN=0
for arg in "$@"; do
    case $arg in
        --restore-key) RESTORE_KEY=1 ;;
        --repin-model) REPIN=1 ;;
        *) die "Unknown option: $arg" ;;
    esac
done

# shellcheck disable=SC2034  # LOGIN_DOMAIN is for a later phase
APPROVE_DOMAIN="" MCP_DOMAIN="" LOGIN_DOMAIN="" TRUST_USER="" MCP_PORT="" OLLAMA_URL="" MODEL=""
MODEL_TIMEOUT="" APPROVAL_MINUTES="" MCP_ALLOW="private_ranges"
[[ -f $SRC/trust.conf ]] || die "Copy trust.conf.example to trust.conf and edit it first."
# Read, not sourced: trust.conf is writable by your account, and this runs as root.
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^[[:space:]]*(#.*)?$ ]] && continue
    [[ $line =~ ^([A-Z_]+)=\"([^\"\$\`\\]*)\"[[:space:]]*(#.*)?$ ]] || die "trust.conf: cannot read this line: $line"
    case ${BASH_REMATCH[1]} in
        APPROVE_DOMAIN|MCP_DOMAIN|LOGIN_DOMAIN|TRUST_USER|MCP_PORT|OLLAMA_URL|MODEL|MODEL_TIMEOUT|APPROVAL_MINUTES|MCP_ALLOW)
            printf -v "${BASH_REMATCH[1]}" '%s' "${BASH_REMATCH[2]}" ;;
        *) die "trust.conf: unknown setting ${BASH_REMATCH[1]}" ;;
    esac
done < "$SRC/trust.conf"

domain_re='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
[[ $APPROVE_DOMAIN =~ $domain_re ]] || die "APPROVE_DOMAIN is not a valid domain name."
[[ -z $MCP_DOMAIN || $MCP_DOMAIN =~ $domain_re && $MCP_DOMAIN != "$APPROVE_DOMAIN" ]] \
    || die "MCP_DOMAIN must be a domain name other than APPROVE_DOMAIN, or empty."
[[ $MCP_ALLOW =~ ^(private_ranges|[0-9a-f.:/]+)(\ (private_ranges|[0-9a-f.:/]+))*$ ]] \
    || die "MCP_ALLOW must be private_ranges and/or IP addresses, separated by spaces."
[[ $TRUST_USER =~ ^[a-z][a-z0-9-]{0,30}$ ]] || die "TRUST_USER is not a valid user name."
[[ $MCP_PORT =~ ^[0-9]+$ ]] && (( MCP_PORT >= 1024 && MCP_PORT <= 65535 )) || die "MCP_PORT must be 1024 to 65535."
[[ $OLLAMA_URL =~ ^http://(127\.0\.0\.1|localhost):[0-9]+$ ]] || die "OLLAMA_URL must be on this machine."
[[ $MODEL =~ ^[A-Za-z0-9._:/-]+$ ]] || die "MODEL is not valid."
[[ $MODEL_TIMEOUT =~ ^[0-9]+$ && $APPROVAL_MINUTES =~ ^[0-9]+$ ]] || die "MODEL_TIMEOUT and APPROVAL_MINUTES must be numbers."

for tool in python3 caddy curl jq systemd-creds sha256sum ldd; do
    command -v "$tool" >/dev/null || die "$tool is missing."
done
python3 -c 'import venv, ensurepip' 2>/dev/null || die "Run first: apt-get install python3-venv"
[[ -f $CADDYFILE ]] || die "$CADDYFILE does not exist."
[[ -c /dev/tpmrm0 ]] || die "This machine has no usable TPM."
ok "settings are valid; approval site: https://$APPROVE_DOMAIN"

if systemctl is-active -q snap.lxd.daemon.unix.socket snap.lxd.daemon.service lxd-installer.socket 2>/dev/null; then
    warn "LXD (or its installer) is active. Members of the lxd group can become root and read the vault."
fi

################################## 2. User #####################################

step "2/7 System users"

[[ $TRUST_USER != "$WEB_USER" ]] || die "TRUST_USER cannot be $WEB_USER: the browser needs its own user."
for user in "$TRUST_USER" "$WEB_USER"; do
    if id "$user" >/dev/null 2>&1; then
        (( $(id -u "$user") != 0 && $(id -u "$user") < 1000 )) || die "$user exists and is not a system user."
        [[ $(id -Gn "$user") == "$user" ]] || die "$user is in extra groups: $(id -Gn "$user")"
    else
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
    fi
    ok "$user has no login, no sudo and no extra groups"
done

################################# 3. Program ###################################

step "3/7 Program"

# A copy owned by root, so that programs running as you cannot change it.
install -d -m 755 "$APP"
rm -rf "$APP/new"
install -d -m 755 "$APP/new"
( cd "$SRC" && find broker browser_worker clients -type f ! -path '*/__pycache__/*' -exec install -D -m 644 {} "$APP/new/{}" \; )
install -m 644 "$SRC/requirements.txt" "$APP/new/requirements.txt"

if [[ ! -x $APP/venv/bin/python ]] || ! cmp -s "$APP/new/requirements.txt" "$APP/requirements.txt"; then
    rm -rf "$APP/venv.new"
    python3 -m venv "$APP/venv.new"
    # Every package must match the hash in requirements.txt.
    "$APP/venv.new/bin/python" -m pip install -q --disable-pip-version-check --no-cache-dir \
        --only-binary :all: --require-hashes -r "$APP/new/requirements.txt" \
        || die "Could not install the Python packages. The installed version was not changed."
    rm -rf "$APP/venv"
    mv "$APP/venv.new" "$APP/venv"
fi
if [[ $(cat "$APP/browser/VERSION" 2>/dev/null) != "$BROWSER_VERSION $BROWSER_SHA256" ]]; then
    zip=$(mktemp)
    curl -fsS --max-time 600 -o "$zip" "$BROWSER_URL" || die "Could not download the browser."
    sha256sum --quiet -c <<< "$BROWSER_SHA256  $zip" >/dev/null 2>&1 \
        || { rm -f "$zip"; die "The browser download does not match its expected hash. Nothing was changed."; }
    rm -rf "$APP/browser.new"
    install -d -m 755 "$APP/browser.new"
    python3 -m zipfile -e "$zip" "$APP/browser.new"
    rm -f "$zip"
    mv "$APP/browser.new"/chrome-headless-shell-linux64/* "$APP/browser.new/"
    rmdir "$APP/browser.new/chrome-headless-shell-linux64"
    chmod -R u=rwX,go=rX "$APP/browser.new"
    chmod 755 "$APP/browser.new/chrome-headless-shell"      # zipfile does not keep permissions
    echo "$BROWSER_VERSION $BROWSER_SHA256" > "$APP/browser.new/VERSION"
    rm -rf "$APP/browser"
    mv "$APP/browser.new" "$APP/browser"
fi
if missing=$(ldd "$APP/browser/chrome-headless-shell" | grep "not found"); then
    warn "The browser needs system libraries that are not installed:"$'\n'"$missing"
fi
rm -rf "$APP/broker" "$APP/browser_worker" "$APP/clients"
mv "$APP/new/broker" "$APP/new/browser_worker" "$APP/new/clients" "$APP/new/requirements.txt" "$APP/"
rm -rf "$APP/new"
( cd "$APP" && venv/bin/python -m compileall -q broker browser_worker )
ok "installed in $APP, with browser $BROWSER_VERSION"

############################ 4. Configuration and key ###########################

step "4/7 Configuration and master key"

install -d -m 750 -g "$TRUST_USER" "$ETC"
install -d -m 700 -o "$TRUST_USER" -g "$TRUST_USER" "$STATE"
if [[ ! -e $ETC/policy.yaml ]]; then
    install -m 640 -g "$TRUST_USER" "$SRC/policy.example.yaml" "$ETC/policy.yaml"
    ok "created $ETC/policy.yaml; edit it to suit you"
fi

installed_digest() {
    curl -fsS --max-time 10 "$OLLAMA_URL/api/tags" \
        | jq -r --arg m "$MODEL" '[.models[] | select(.name == $m) | .digest][0] // ""'
}
OLD_MODEL=$(sed -n 's/^MODEL=//p' "$ETC/trust.env" 2>/dev/null || true)
DIGEST=$(sed -n 's/^MODEL_DIGEST=//p' "$ETC/trust.env" 2>/dev/null || true)
NOW=$(installed_digest || true)
if [[ -z $NOW ]]; then
    warn "$MODEL was not found in Ollama. Until it is, every request will ask you."
elif [[ -z $DIGEST || $OLD_MODEL != "$MODEL" || $REPIN == 1 ]]; then
    DIGEST=$NOW
    ok "pinned $MODEL at ${DIGEST:0:12}"
elif [[ $DIGEST != "$NOW" ]]; then
    warn "$MODEL has changed. If you updated it yourself, run: sudo $0 --repin-model"
fi
write_file "$ETC/trust.env" 644 <<EOF
APPROVE_DOMAIN=$APPROVE_DOMAIN
OLLAMA_URL=$OLLAMA_URL
MODEL=$MODEL
MODEL_DIGEST=$DIGEST
MODEL_TIMEOUT=$MODEL_TIMEOUT
APPROVAL_MINUTES=$APPROVAL_MINUTES
MCP_DOMAIN=$MCP_DOMAIN
EOF

seal_key() {   # reads the key on stdin; no PCRs, so firmware updates do not lock the vault
    ( umask 077; systemd-creds encrypt --with-key=host+tpm2 --tpm2-pcrs= --name=master-key - "$CRED.new" )
    mv "$CRED.new" "$CRED"
}
NEW_KEY=""
if (( RESTORE_KEY )); then
    [[ -t 0 ]] || die "Run --restore-key in a terminal."
    read -rsp "    Recovery key: " KEY; echo
    KEY=$(tr -d ' -' <<< "$KEY" | tr 'A-F' 'a-f')
    [[ $KEY =~ ^[0-9a-f]{64}$ ]] || die "The recovery key has 64 characters, 0-9 and a-f."
    [[ ! -e $CRED ]] || cp -a "$CRED" "$CRED.bak.$(date +%Y%m%d-%H%M%S)"
    printf '%s' "$KEY" | seal_key
    unset KEY
elif [[ ! -e $CRED ]]; then
    [[ ! -e $STATE/vault.db ]] || die "A vault exists but its key is missing. Run: sudo $0 --restore-key"
    NEW_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32), end="")')
    printf '%s' "$NEW_KEY" | seal_key
fi
[[ $(systemd-creds decrypt --name=master-key "$CRED" - | wc -c) == 64 ]] || die "The TPM could not unseal the master key."
ok "master key is sealed to this machine's TPM"

################################# 5. Service ###################################

step "5/7 Services"

# Ubuntu lets only named programs use the kernel feature that Chromium's own sandbox needs.
# This is the same kind of profile that Ubuntu ships for Chrome.
if [[ -d /etc/apparmor.d ]] && command -v apparmor_parser >/dev/null; then
    write_file /etc/apparmor.d/trust-browser 644 <<EOF
abi <abi/4.0>,
include <tunables/global>

profile trust-browser $APP/browser/chrome-headless-shell flags=(unconfined) {
  userns,
}
EOF
    apparmor_parser -r /etc/apparmor.d/trust-browser || warn "Could not load the AppArmor profile for the browser."
fi

write_file /etc/systemd/system/trust-worker.service 644 <<EOF
[Unit]
Description=Trust broker, browser and PDF worker
After=network-online.target
Wants=network-online.target
Requires=trust-worker.socket

[Service]
User=$WEB_USER
Group=$WEB_USER
WorkingDirectory=$APP
ExecStart=$APP/venv/bin/python -P -m browser_worker
Environment=PYTHONPATH=$APP PYTHONDONTWRITEBYTECODE=1 HOME=/tmp TRUST_BROWSER=$APP/browser/chrome-headless-shell
UMask=0077
Restart=on-failure
RestartSec=5
LimitCORE=0
MemoryMax=3G
TasksMax=500

NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
InaccessiblePaths=$ETC $STATE
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
# Chromium's sandbox is built from these.
RestrictNamespaces=user pid net
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service @sandbox chroot
SystemCallErrorNumber=EPERM
IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10
EOF
write_file /etc/systemd/system/trust-worker.socket 644 <<EOF
[Unit]
Description=Trust broker, browser and PDF worker (only for the broker)

[Socket]
ListenStream=$WORKER_SOCK
SocketUser=root
SocketGroup=$TRUST_USER
SocketMode=0660

[Install]
WantedBy=sockets.target
EOF

write_file /etc/systemd/system/trust-broker.service 644 <<EOF
[Unit]
Description=Trust broker for AI agents
After=network-online.target ollama.service
Wants=network-online.target
Requires=trust-broker-mcp.socket trust-broker-approve.socket

[Service]
User=$TRUST_USER
Group=$TRUST_USER
WorkingDirectory=$APP
ExecStart=$APP/venv/bin/python -P -m broker serve
Environment=PYTHONPATH=$APP PYTHONDONTWRITEBYTECODE=1
EnvironmentFile=$ETC/trust.env
LoadCredentialEncrypted=master-key:$CRED
Sockets=trust-broker-mcp.socket trust-broker-approve.socket
StateDirectory=trust-broker
StateDirectoryMode=0700
UMask=0077
Restart=on-failure
RestartSec=5
LimitCORE=0
MemoryMax=1G

NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
# It never needs other machines on your network.
IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10

[Install]
WantedBy=multi-user.target
EOF

# systemd holds these listeners, so no other program can take them over while the broker is down.
write_file /etc/systemd/system/trust-broker-mcp.socket 644 <<EOF
[Unit]
Description=Trust broker, agent side

[Socket]
ListenStream=127.0.0.1:$MCP_PORT
FileDescriptorName=mcp
Service=trust-broker.service

[Install]
WantedBy=sockets.target
EOF
write_file /etc/systemd/system/trust-broker-approve.socket 644 <<EOF
[Unit]
Description=Trust broker, approval site (only for Caddy)

[Socket]
ListenStream=$SOCK
SocketUser=root
SocketGroup=caddy
SocketMode=0660
FileDescriptorName=approve
Service=trust-broker.service

[Install]
WantedBy=sockets.target
EOF

write_file /usr/local/bin/trust-broker 755 <<EOF
#!/usr/bin/env bash
# Runs a trust-broker command with the vault key. Installed by setup-trust.sh.
set -euo pipefail
[[ \$EUID -eq 0 ]] || { echo "Run this with sudo: sudo trust-broker \$*" >&2; exit 1; }
[[ \${1:-} != serve ]] || { echo "Use: sudo systemctl start trust-broker" >&2; exit 1; }
args=(--pipe --wait --collect --quiet -p EnvironmentFile=$ETC/trust.env
    -p LoadCredentialEncrypted=master-key:$CRED -p PrivateNetwork=yes -p LimitCORE=0 -p UMask=0077
    -p NoNewPrivileges=yes -p ProtectSystem=strict -p WorkingDirectory=$APP
    -E PYTHONPATH=$APP -E PYTHONDONTWRITEBYTECODE=1)
if [[ \${1:-} == scan ]]; then            # needs root to read your files; can write nothing
    [[ \$# -eq 2 ]] && set -- scan "\$(realpath -- "\$2")"
    args+=(-p ProtectHome=read-only)
else
    args+=(-p User=$TRUST_USER -p Group=$TRUST_USER -p ProtectHome=yes -p ReadWritePaths=$STATE)
fi
exec systemd-run "\${args[@]}" $APP/venv/bin/python -P -m broker "\$@"
EOF

systemctl daemon-reload
trust-broker check-policy || die "Fix $ETC/policy.yaml, then run this again."
systemctl stop trust-broker.service 2>/dev/null || true
systemctl enable -q trust-broker.service trust-broker-mcp.socket trust-broker-approve.socket
systemctl restart trust-broker-mcp.socket trust-broker-approve.socket \
    || die "Could not open the listeners. Is port $MCP_PORT in use? See: ss -ltnp"
systemctl start trust-broker.service
systemctl stop trust-worker.service 2>/dev/null || true
systemctl enable -q trust-worker.socket
systemctl restart trust-worker.socket
ok "trust-broker is started"

################################## 6. Caddy ####################################

step "6/7 Caddy (HTTPS)"

# Caddy's admin API has no login. On its default port, any local program could replace
# the approval site with a fake one. Move it to a socket that only Caddy can use.
install -d -m 755 /etc/systemd/system/caddy.service.d
write_file /etc/systemd/system/caddy.service.d/trust-admin.conf 644 <<'EOF'
[Service]
Environment=CADDY_ADMIN=unix//run/caddy/admin.sock
RuntimeDirectory=caddy
RuntimeDirectoryMode=0700
EOF

install -d -m 755 /etc/caddy/trust.d
MCP_SITE=""
if [[ -n $MCP_DOMAIN ]]; then
    # The header tells the broker that the request is from another machine. Caddy replaces any
    # value the caller sent, and adds the header if there was none.
    MCP_SITE="
$MCP_DOMAIN {
	header Strict-Transport-Security \"max-age=31536000\"
	@outside not remote_ip $MCP_ALLOW
	abort @outside
	request_body {
		max_size 11MB
	}
	reverse_proxy 127.0.0.1:$MCP_PORT {
		header_up X-Trust-Remote 1
	}
}"
fi
write_file /etc/caddy/trust.d/trust.caddy 644 <<EOF
$APPROVE_DOMAIN {
	header Strict-Transport-Security "max-age=31536000"
	reverse_proxy unix/$SOCK
}
$MCP_SITE
EOF
# write_file's backups end in .bak.DATE, so the import below does not load them.

if ! grep -qxF "$CADDY_IMPORT" "$CADDYFILE"; then
    candidate=$(mktemp "$CADDYFILE.XXXXXX")
    { cat "$CADDYFILE"; printf '\n%s\n' "$CADDY_IMPORT"; } > "$candidate"
    if ! caddy validate --config "$candidate" --adapter caddyfile >/dev/null 2>&1; then
        rm -f "$candidate"
        die "The new Caddy configuration is not valid. $CADDYFILE was not changed."
    fi
    write_file "$CADDYFILE" 644 < "$candidate"
    rm -f "$candidate"
fi
caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1 \
    || die "Caddy's configuration is not valid. See: caddy validate --config $CADDYFILE"
systemctl daemon-reload
systemctl restart caddy
ok "Caddy serves https://$APPROVE_DOMAIN${MCP_DOMAIN:+ and, for your network only, https://$MCP_DOMAIN}"

################################# 7. Checks ####################################

step "7/7 Checking everything"

mcp_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X POST "http://127.0.0.1:$MCP_PORT/mcp"; }
mcp_ready() { [[ $(mcp_code) == 401 ]]; }
if wait_for 30 mcp_ready; then ok "agents need a token"; else warn "The broker does not answer. See: journalctl -u trust-broker -e"; fi

if [[ $(curl -fsS --max-time 5 --unix-socket "$SOCK" http://localhost/ 2>/dev/null) == *"Trust broker"* ]]; then
    ok "the approval site answers"
else
    warn "The approval site does not answer. See: journalctl -u trust-broker -e"
fi
if [[ $(curl -s --max-time 60 --unix-socket "$WORKER_SOCK" -H "Content-Type: application/json" -d '{}' \
        http://localhost/health) == *'"ok":true'* ]]; then
    ok "the browser starts, inside its own sandbox"
else
    warn "The browser does not start, so web forms will not work. See: journalctl -u trust-worker -e"
fi
if curl -s --max-time 3 http://127.0.0.1:2019/config/ >/dev/null; then
    warn "Caddy's admin API is still open on port 2019. Local programs could fake the approval site."
else
    ok "Caddy's admin API is private"
fi
if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    exposed=0
    for path in "$STATE/vault.db" "$CRED" "$ETC/policy.yaml" "$SOCK" "$WORKER_SOCK" \
                "/proc/$(systemctl show -p MainPID --value trust-broker)/mem"; do
        if runuser -u "$SUDO_USER" -- test -r "$path"; then warn "$SUDO_USER can read $path"; exposed=1; fi
    done
    if runuser -u "$WEB_USER" -- test -r "$STATE/vault.db"; then warn "$WEB_USER can read the vault"; exposed=1; fi
    (( exposed )) || ok "$SUDO_USER cannot read the vault, key, policy, sockets or broker memory"
fi
if ! getent hosts "$APPROVE_DOMAIN" >/dev/null; then
    warn "$APPROVE_DOMAIN has no DNS record yet. Add one that points to this machine's public address."
elif [[ $(curl -fsS --max-time 10 --resolve "$APPROVE_DOMAIN:443:127.0.0.1" "https://$APPROVE_DOMAIN/" 2>/dev/null) == *"Trust broker"* ]]; then
    ok "https://$APPROVE_DOMAIN works"
else
    warn "https://$APPROVE_DOMAIN does not work yet. The certificate can take a minute. See: journalctl -u caddy -e"
fi
if [[ -n $MCP_DOMAIN ]]; then
    remote_code() {
        curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X POST --resolve "$MCP_DOMAIN:443:127.0.0.1" "https://$MCP_DOMAIN/mcp"
    }
    remote_ready() { [[ $(remote_code) == 401 ]]; }
    if ! getent hosts "$MCP_DOMAIN" >/dev/null; then
        warn "$MCP_DOMAIN has no DNS record yet, so agents on other machines cannot connect."
    elif wait_for 40 remote_ready; then
        ok "https://$MCP_DOMAIN works, and needs a token"
    else
        warn "https://$MCP_DOMAIN does not work yet. See: journalctl -u caddy -e"
    fi
fi

if [[ -n $NEW_KEY ]]; then
    cat <<EOF

  RECOVERY KEY. Write it down and keep it offline. It is shown only now, and is the
  only way to open a backup of the vault if this machine's board fails:

    $(sed 's/.\{8\}/& /g' <<< "$NEW_KEY")

  Then clear the screen and scrollback:  clear && printf '\\033[3J'
EOF
fi
cat <<EOF

Next:
  1. sudo trust-broker enroll-code           then add your passkey at https://$APPROVE_DOMAIN
  2. sudoedit $ETC/policy.yaml               then: sudo systemctl restart trust-broker
  3. Enter your values on the approval site
  4. sudo trust-broker client-add claude-code
  5. $SRC/clients/connect.sh claude-code     as yourself, not with sudo; asks for that token
Run the sudo commands in your own terminal, not through an agent.
EOF
(( WARNINGS == 0 )) || printf '\n%s warning(s) above.\n' "$WARNINGS"
