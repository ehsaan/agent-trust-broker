#!/usr/bin/env bash
#
# Turns the internet side of the trust broker on and off. Installed by setup-trust.sh. Use it as:
#   sudo trust-broker web on|off|status
#   sudo trust-broker web login-link     a one-time link to add a login passkey, or replace a lost one
#   sudo trust-broker web new-secret     a new secret for the connector in Claude; the old one stops working
#
# On needs both WEB_ACCESS="yes" in trust.conf and no earlier 'web off'. Off is remembered.

set -uo pipefail   # no -e: when turning off, a failed step must not stop the later ones
umask 022

APP=/opt/trust-broker
ETC=/etc/trust-broker
STATE=/var/lib/trust-broker
CADDY=/etc/caddy
RUN=/run
LOGIN_SOCK=$RUN/trust-login.sock
ON_FILE=$ETC/web.json            # the broker accepts web logins only while this exists
OFF_ROOT=$ETC/web-off            # 'web off' was used
OFF_BUTTON=$STATE/web-off        # the button on the approval site; the broker can write only this one

setting() { sed -n "s/^$1=//p" "$ETC/trust.env"; }
WEB_ACCESS=$(setting WEB_ACCESS) MCP_DOMAIN=$(setting MCP_DOMAIN) LOGIN_DOMAIN=$(setting LOGIN_DOMAIN)
MCP_ALLOW=$(setting MCP_ALLOW) WEB_ALLOW=$(setting WEB_ALLOW) MCP_PORT=$(setting MCP_PORT) TRUST_USER=$(setting TRUST_USER)

ok()  { printf '    \033[32mok\033[0m    %s\n' "$*"; }
bad() { printf '    \033[31mFAIL\033[0m  %s\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }
die() { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
PROBLEMS=0

put() {   # put PATH < content, in one step
    local new
    new=$(mktemp "$1.XXXXXX") && cat > "$new" && chmod 644 "$new" && mv "$new" "$1"
}

caddy_sites() {   # caddy_sites on|off
    local web=""
    [[ $1 != on ]] || web="
	@web remote_ip $WEB_ALLOW
	handle @web {
		reverse_proxy 127.0.0.1:$MCP_PORT {
			header_up X-Trust-Remote web
		}
	}
	# Claude's code sandbox sends files from addresses that Anthropic does not list. The random
	# one-time address is the permission; nothing else is open to everyone.
	@upload {
		method PUT
		path_regexp ^/documents/[A-Za-z0-9_-]{32}\$
	}
	handle @upload {
		reverse_proxy 127.0.0.1:$MCP_PORT {
			header_up X-Trust-Remote upload
		}
	}"
    [[ -d $CADDY/trust.d ]] || return 1
    if [[ -z $MCP_DOMAIN ]]; then
        rm -f "${CADDY:?}/trust.d/mcp.caddy"
    else
        # Each request matches the first block that fits. The header tells the broker where it came
        # from; Caddy replaces any value that the caller sent.
        put "$CADDY/trust.d/mcp.caddy" <<EOF
$MCP_DOMAIN {
	header Strict-Transport-Security "max-age=31536000"
	request_body {
		max_size 11MB
	}
	@network remote_ip $MCP_ALLOW
	handle @network {
		reverse_proxy 127.0.0.1:$MCP_PORT {
			header_up X-Trust-Remote 1
		}
	}$web
	handle {
		abort
	}
}
EOF
    fi || return 1
    if [[ $1 == on ]]; then
        # Managing Pocket ID is possible only from your own network.
        put "$CADDY/trust.d/login.caddy" <<EOF
$LOGIN_DOMAIN {
	header Strict-Transport-Security "max-age=31536000"
	@admin {
		path /api/admin/* /api/signup/* /api/api-keys /api/api-keys/*
		not remote_ip $MCP_ALLOW
	}
	handle @admin {
		respond 403
	}
	handle {
		reverse_proxy unix/$LOGIN_SOCK {
			header_up X-Real-IP {remote_host}
		}
	}
}
EOF
    else
        rm -f "${CADDY:?}/trust.d/login.caddy"
    fi || return 1
    caddy validate --config "$CADDY/Caddyfile" --adapter caddyfile >/dev/null 2>&1 || return 1
    systemctl restart caddy      # not reload: this also drops open connections
}

turn_off() {   # turn_off [remember]
    # The broker first: this takes effect at once, whatever happens next.
    rm -f "${ON_FILE:?}" || bad "could not remove $ON_FILE"
    if [[ ${1:-} == remember ]]; then
        touch "$OFF_ROOT" || bad "could not write $OFF_ROOT"
        [[ -e $OFF_BUTTON ]] || install -m 600 -o "$TRUST_USER" -g "$TRUST_USER" /dev/null "$OFF_BUTTON" || bad "could not write $OFF_BUTTON"
    fi
    caddy_sites off || bad "Caddy could not be changed. See: journalctl -u caddy -e"
    systemctl disable -q --now trust-login.socket trust-login.service 2>/dev/null   # checked below
    systemctl stop trust-login.service 2>/dev/null
    check_off
}

check_off() {
    [[ -e $ON_FILE ]] && bad "the broker still accepts web logins" || ok "the broker refuses web logins"
    if [[ -e $CADDY/trust.d/login.caddy ]] || grep -q '@web' "$CADDY/trust.d/mcp.caddy" 2>/dev/null; then
        bad "Caddy still has the internet sites"
    elif ! systemctl is-active -q caddy; then
        bad "Caddy is not running, so the approval site is down too"
    elif [[ -n $LOGIN_DOMAIN ]] && curl -sk -o /dev/null --max-time 5 --resolve "$LOGIN_DOMAIN:443:127.0.0.1" "https://$LOGIN_DOMAIN/"; then
        bad "https://$LOGIN_DOMAIN still answers"
    else
        ok "Caddy is closed to the internet, except for the approval site"
    fi
    if systemctl is-active -q trust-login.service || systemctl is-active -q trust-login.socket; then
        bad "Pocket ID is still running"
    elif systemctl is-enabled -q trust-login.socket 2>/dev/null; then
        bad "Pocket ID would start again after a reboot"
    else
        ok "Pocket ID is stopped, also after a reboot"
    fi
}

wait_login() {
    local i
    for ((i = 0; i < 60; i++)); do
        curl -fsS -o /dev/null --max-time 2 --unix-socket "$LOGIN_SOCK" http://login/.well-known/jwks.json 2>/dev/null && return 0
        sleep 0.5
    done
    return 1
}

PROVISIONED=""
provision() {   # sets PROVISIONED. Pocket ID has an admin key only while this runs.
    local key result
    key=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    trap 'rm -f "${RUN:?}/trust-login.env"' EXIT
    ( umask 077; echo "STATIC_API_KEY=$key" > "$RUN/trust-login.env" ) || return 1
    systemctl restart trust-login.socket trust-login.service && wait_login \
        && PROVISIONED=$(PROVISION_KEY=$key python3 -I "$APP/web/provision.py" "$LOGIN_SOCK" "https://$MCP_DOMAIN/mcp" "$@")
    result=$?
    rm -f "${RUN:?}/trust-login.env"
    systemctl restart trust-login.service && wait_login && return "$result"
}

show_secret() {
    local secret
    secret=$(jq -r '.secret // ""' <<< "$PROVISIONED")
    [[ -n $secret ]] || return 0
    cat <<EOF

  In Claude, go to Settings > Connectors > Add custom connector, and enter:

    URL:                  https://$MCP_DOMAIN/mcp
    OAuth Client ID:      $(jq -r .client_id <<< "$PROVISIONED")
    OAuth Client Secret:  $secret

  The secret is shown only now. For a new one: sudo trust-broker web new-secret
EOF
}

turn_on() {
    getent hosts "$LOGIN_DOMAIN" >/dev/null || die "$LOGIN_DOMAIN has no DNS record. Add one that points to this machine's public address."
    # Pocket ID is set up before Caddy makes it public: its first visitor would become the admin.
    provision || { turn_off >/dev/null; die "Pocket ID could not be set up, so web access is off. See: journalctl -u trust-login -e"; }
    systemctl enable -q trust-login.socket || bad "Pocket ID will not start after a reboot"
    if ! caddy_sites on; then
        turn_off >/dev/null
        die "Caddy refused the new sites, so web access is off. See: caddy validate --config $CADDY/Caddyfile"
    fi
    rm -f "${OFF_ROOT:?}" "${OFF_BUTTON:?}"
    jq '{subject}' <<< "$PROVISIONED" | put "$ON_FILE" || die "could not write $ON_FILE"
    status
    show_secret
    if ! grep -qE '^[[:space:]]+web:[[:space:]]*true' "$ETC/policy.yaml"; then
        printf '\n    The policy has no client with "web: true" yet, so nothing can be used from the web.\n'
    fi
}

status() {
    if [[ -e $ON_FILE && ! -e $OFF_BUTTON ]]; then
        echo "Web access is ON."
        ok "the broker accepts web logins"
        if systemctl is-active -q trust-login.service && wait_login; then ok "Pocket ID runs"; else bad "Pocket ID does not answer. See: journalctl -u trust-login -e"; fi
        local i answer=""
        for ((i = 0; i < 20; i++)); do   # a new certificate can take a while
            answer=$(curl -fsS --max-time 5 --resolve "$LOGIN_DOMAIN:443:127.0.0.1" "https://$LOGIN_DOMAIN/.well-known/openid-configuration" 2>/dev/null | jq -r .issuer 2>/dev/null)
            [[ $answer == "https://$LOGIN_DOMAIN" ]] && break
            sleep 2
        done
        if [[ $answer == "https://$LOGIN_DOMAIN" ]]; then ok "https://$LOGIN_DOMAIN works"; else bad "https://$LOGIN_DOMAIN does not work yet. See: journalctl -u caddy -e"; fi
        echo "    Connector for Claude: https://$MCP_DOMAIN/mcp, client ID claude-web. For its secret: sudo trust-broker web new-secret"
    else
        echo "Web access is OFF${WEB_ACCESS:+ (trust.conf: WEB_ACCESS=\"$WEB_ACCESS\")}."
        check_off
    fi
}

[[ $EUID -eq 0 ]] || die "Run this with sudo."
[[ -f $ETC/trust.env ]] || die "The broker is not installed."
exec 9> "$RUN/trust-web.lock" && flock -w 120 9 || die "Another change is still running."
case ${1:-} in
    on)
        [[ $WEB_ACCESS == yes ]] || die "Set WEB_ACCESS=\"yes\" in trust.conf and run: sudo trust-broker update"
        turn_on ;;
    off) turn_off remember ;;
    status) status ;;
    apply)   # used by setup-trust.sh
        if [[ $WEB_ACCESS == yes && ! -e $OFF_ROOT && ! -e $OFF_BUTTON ]]; then turn_on; else turn_off; fi ;;
    login-link|new-secret)
        [[ -e $ON_FILE ]] || die "Web access is off."
        if [[ $1 == new-secret ]]; then
            provision --new-secret || die "Pocket ID did not answer. See: journalctl -u trust-login -e"
            show_secret
        else
            systemd-run --pipe --wait --collect --quiet --unit=trust-login-link -p User=user-trust-login -p Group=user-trust-login \
                -p EnvironmentFile="$ETC/login.env" -p LoadCredentialEncrypted="login-key:$ETC/login-key.cred" \
                -p StateDirectory=trust-login -p StateDirectoryMode=0700 -p WorkingDirectory=/var/lib/trust-login \
                -p PrivateNetwork=yes -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
                -E ENCRYPTION_KEY_FILE=/run/credentials/trust-login-link.service/login-key \
                "$APP/pocket-id/pocket-id" one-time-access-token owner || die "Pocket ID could not make a link."
            printf '\n  After adding the passkey, add the connector in Claude. For its URL, client ID and a new secret:\n    sudo trust-broker web new-secret\n'
        fi ;;
    *) die "Use: sudo trust-broker web on|off|status|login-link|new-secret" ;;
esac
(( PROBLEMS == 0 )) || { printf '\n%s problem(s) above.\n' "$PROBLEMS" >&2; exit 1; }
