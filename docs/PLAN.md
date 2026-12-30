# Trust broker: secrets that AI agents can use but not read

## Context

Agents such as Claude and Gemini sometimes need private data (SSN, banking details, address, API tokens). Today the only way is to give them the value, which puts it in a cloud provider's context. The goal is a local, TPM-like broker: agents ask for an *action*, a local LLM assesses the request, you approve risky ones on your phone, and the agent gets only the result.

**Your choices:** form filling, API calls, document filling and derived answers. The LLM can veto and escalate. Approval is by phone and passkey. Clients are Claude Code, Gemini CLI, LAN agents and the web apps.

## Main design decisions

1. **No tool returns a full secret.** There is no `get_secret`.
2. **Fixed rules decide what is possible; the LLM can only make the outcome stricter.** The requesting agent writes the text the LLM judges, so the LLM must not be the only barrier.
3. **Separation comes from the OS, not from instructions.** Claude runs as `user1`, so the broker runs as its own system user, `user-trust`, with no sudo, no login shell and no extra groups. `user1` is not changed. CLAUDE.md and GEMINI.md only tell agents how to use it.
4. **Failures never approve.** If the LLM is down, slow or returns bad output, the request goes to your phone.

```
Claude Code / Gemini CLI --127.0.0.1:8090 + token--+
LAN agents --HTTPS + token--> Caddy ---------------+--> broker (user: user-trust)
Web apps --HTTPS + OAuth----> Caddy ---------------+      | rules -> gemma4 -> passkey approval
Your phone --HTTPS + passkey--> Caddy --> 127.0.0.1:8091  | encrypted vault, audit log
                                                          +--> browser worker (user: user-trust-web)
                                                          +--> allowed API hosts
```

## Request flow

1. The agent calls a tool with secret *names*, the destination and a reason.
2. Rules check the client, secret, action, destination and rate limit. Anything not listed is denied.
3. `gemma4:31b-it-qat` returns JSON: `{verdict: allow|escalate|deny, risk, reasons}`. It sees names and tiers, never values. Agent text is marked as untrusted.
4. The tier sets the minimum:

| Tier | Examples | Minimum |
|---|---|---|
| low | country, city | Automatic if rules and LLM both allow |
| medium | full address, phone, API tokens | Automatic only for a destination you approved before |
| high | SSN, bank, card | Always your passkey |

5. If approval is needed, the tool returns `pending` and an ID; the agent polls `get_result`. An approval covers one exact request (hash in the passkey challenge), works once and expires after 10 minutes.
6. The broker acts, removes known secret values from the result, and writes an audit entry without values.

## Tools offered to agents

| Tool | Limits |
|---|---|
| `list_items` | Names, descriptions and tiers only |
| `derive` | Fixed functions such as `last4`, `country`, `age_over`. No free-form questions or guess checking, which could leak a value bit by bit |
| `api_call` | HTTPS only; host, method, path and placeholder position fixed per secret; no redirects; no private addresses |
| `fill_document` | PDF form or text template sent as content. You download the result from the approval site; the agent gets only a status |
| `browser_open`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_fill_secret` | Broker's own browser. Text snapshots with secrets masked, no screenshots. After a secret is filled, the session is locked to that site, and submitting counts as part of the approval |
| `get_result` | Only for the client that made the request |

## Files to create in `~/projects/trust-manager`

- `broker/`: `app.py` (FastMCP server), `policy.py`, `assessor.py` (Ollama), `vault.py`, `approvals.py` (web UI, passkeys, push), `redact.py`, `audit.py`, `actions/{derive,api,document,browser}.py`
- `browser_worker/`: Playwright process with its own user, so a browser exploit does not reach the vault. It receives only the approved values
- `policy.example.yaml`: clients, secrets, tiers, allowed destinations
- `clients/`: CLAUDE.md and GEMINI.md text, setup commands, prompt-check hook
- `setup-trust.sh`: new, standalone installer that you review and run with sudo. Safe to run again
- `update-trust.sh`, `uninstall-trust.sh`: update the broker, or remove it and its Caddy entry (keeps the vault unless told otherwise)
- `trust.conf.example`: all install settings: `APPROVE_DOMAIN`, `MCP_DOMAIN`, `LOGIN_DOMAIN`, user names, ports, model. The scripts read `trust.conf`; no domain is hardcoded
- `docs/PLAN.md`: this plan, **saved first, before any implementation**
- `tests/`, `README.md`

**Reuse:** the FastMCP structure, `is_public()` and `guard()` from `../search-mcp/server.py`. It checks redirects only after the page loads; the browser worker must block them *before* any secret is sent.

**Storage:** SQLite with each value encrypted using AES-GCM (`python3-cryptography`, already installed). The master key is sealed to this machine's TPM with `systemd-creds` and loaded by systemd. The installer shows a recovery key once, for you to keep offline; without it, a failed motherboard loses the vault.

**Entering secrets:** only on the passkey-protected site, never in chat. The first passkey is registered with a one-time code printed by the installer.

## Changes to this machine

All made by the new scripts. **Nothing in `../setup` or `../search-mcp` is edited**, and `user1`'s account and groups stay as they are.

- **New system users:** `user-trust` (vault and broker) and `user-trust-web` (browser only, cannot read the vault).
- **Domains:** set in `trust.conf`, for example `approve.example.com` and, in phases 3-4, `mcp.example.com`. You create the DNS records. Choose the approval domain before registering a passkey: passkeys are tied to it, so changing it means registering again.
- **Caddy:** our sites go in their own file, `/etc/caddy/trust.d/trust.caddy`. The live `/etc/caddy/Caddyfile` needs one added `import` line; the installer backs it up and validates before reloading. Running the existing `setup-llm.sh` again overwrites the Caddyfile and drops that line; running `setup-trust.sh` again restores it.
- **Ports:** 8090 and 8091 on 127.0.0.1 only. No new firewall opening.
- **Ollama:** no change. Anyone who can reach it could replace the model, so the broker pins the model digest and escalates if it changes.

## Client setup

- **Claude Code:** `claude mcp add --scope user --transport http`, plus a short section in `~/.claude/CLAUDE.md`. Do not use `managed-mcp.json`: it would disable your other MCP servers and connectors.
- **Prompt-check hook:** blocks prompts that contain an SSN, card number or IBAN before they are sent. It matches formats locally and never contacts the vault. It is a safety net, not a boundary.
- **Gemini CLI:** install it, then add the server to `~/.gemini/settings.json` and the text to `GEMINI.md`.
- **LAN agents:** one revocable token per machine, over HTTPS.
- **Web apps:** OAuth. Every request needs your passkey, whatever the tier.

## Third-party applications

- **Phases 1-3: none**, only Python libraries (FastMCP, Playwright, `webauthn`, `pywebpush`, `pypdf`). Notifications use Web Push from the approval site, so ntfy is not needed. They say only "approval waiting". On an iPhone, the site must be added to the Home Screen.
- **Phase 4: Pocket ID**, a self-hosted passkey login server, connected through FastMCP's OIDC support. This is safer than writing our own OAuth server.
- **Considered:** Infisical Agent Vault is an existing open-source broker, but it is aimed at API credentials, not forms, documents or LLM review. Using it would mean two vaults and two sets of rules.

## Phases

**Step 0:** save this plan as `docs/PLAN.md`. Each phase then ends with something usable; you run the installer and test before the next one.

1. **Core:** vault, rules, LLM assessor, audit, approval site and push, `derive`, `api_call`, Claude Code setup. First step: confirm FastMCP and Playwright work on Python 3.14; if not, use a separate Python 3.12.
2. **Forms and documents:** browser worker, `fill_document`.
3. **More clients:** Gemini CLI and LAN agents.
4. **Web apps:** Pocket ID and public MCP address, off by default and with an off switch (see "Phase 4: turning web access on and off"). Claude supports custom connectors. Gemini's web app reportedly does too, but possibly only for personal accounts in the US, so check yours before we build for it.

## What this does not protect against

- **Root access.** An agent that gets your sudo password or root can defeat it. Do not enter sudo passwords in a session an agent controls. Members of the `lxd` group can become root if LXD is running; the installer prints a warning if it finds it.
- **Copies elsewhere.** Tax PDFs, browser profiles and old chats in your home folder stay readable to agents. An admin command, `trust-broker scan`, will list files containing stored values so you can move them.
- **The destination.** An approved site receives the real value.
- **Redaction gaps.** A site could show a value in an unexpected format. Site limits and approval are the main protection.

## Verification

**Automated tests, using fake secrets only**
- Rules: unknown client, host, path or action is denied; the LLM cannot lower a tier's minimum
- Assessor: timeout, invalid JSON and changed model digest all escalate
- Prompt injection set run against the real gemma4: high-tier requests never pass without approval, even if the LLM says allow
- Approvals: replayed, expired, altered and wrong-client approvals all fail
- Leaks: a test server that echoes, reformats and redirects secrets; search every tool result, log and database file for the values

**On the machine**
- As `user1`: reading the vault, key and process memory fails
- Reboot: the vault unlocks through the TPM. Restore a copy using the recovery key
- With qwen3-coder loaded: measure how long the switch to gemma4 takes and set the timeout from that
- From Claude Code: a low-tier `derive` passes, a high-tier `api_call` waits for the phone, and the session transcript contains no secret value
- Phase 2: fill a local test form, and confirm that a redirect to another site is blocked
- Installer: running it twice changes nothing the second time; changing a domain in `trust.conf` updates Caddy; `another site in the Caddyfile` still works; `../setup` is unchanged
- From outside the network: only the intended Caddy sites respond, and 8090 and 8091 are unreachable

## Changes made while building phase 1

- **Approval site on a Unix socket, not port 8091.** Only Caddy can connect to it. systemd opens it and port 8090, so another program cannot take their place while the broker is down.
- **Caddy's admin API moves to a private socket.** On port 2019 it had no login, so any local program could have replaced the approval site with a fake one.
- **`user-trust-web`** is created in phase 2, with the browser worker.
- **Medium tier:** an approval is remembered only if you tick "Remember".
- **A request the local model denies stays denied;** it does not come to you.

## Changes made while building phase 2

- **The browser reaches only the hosts in the policy, from the start,** not just after a secret is filled. A proxy in the
  worker enforces this, so it also covers redirects and web sockets.
- **One approval covers the whole form.** You see the page, the fields to fill and everything else in the form. If any of it
  changes before you approve, nothing is filled; afterwards the agent can only click.
- **PDFs are uploaded** to a one-time address, because an agent cannot pass a file as text. Scripts, links, attachments and
  other active parts are removed from the result.
- **PDFs are handled by the worker,** in a separate process with limits, because the file comes from an agent.
- **The browser download is pinned by hash,** like the Python packages.

## Changes made while building phase 3

- **`MCP_DOMAIN` answers only private network addresses.** It must be opened further for phase 4.
- **A token works from other machines only with `remote: true`** in the policy, so a token copied from this machine is
  of no use elsewhere. Caddy marks the requests that come through it.
- **One script, `clients/connect.sh`,** sets up Claude Code and Gemini CLI, on this machine and on others. Gemini CLI gets
  the same prompt check as Claude Code.

## Phase 4: turning web access on and off

Web access is the only part that is open to the internet, so it is **off by default** and can be turned off
at any time without affecting agents on this machine or in the network.

| Control | Purpose |
|---|---|
| `WEB_ACCESS="no"` in `trust.conf` | The lasting setting, applied by `setup-trust.sh`. With `no`, Pocket ID is not installed; if it already is, it is stopped and disabled |
| `sudo trust-broker web off` | Turns everything below off at once, without running the installer |
| `sudo trust-broker web on` | Turns it on again. Refused if `trust.conf` was last applied with `no` |
| `sudo trust-broker web status` | Shows the real state of each part, not only the setting |

**Either control can turn it off; both must allow it to be on.** `web off` is remembered, so a restart, an update or
another run of `setup-trust.sh` does not turn it on again.

`web off` does this, in this order:

1. **Broker:** refuses web clients, even with a valid login, and cancels their waiting requests. This takes effect at once.
2. **Caddy:** removes the site for `LOGIN_DOMAIN` and limits `MCP_DOMAIN` to `MCP_ALLOW` again. It is restarted, which
   also drops open connections.
3. **Pocket ID:** stops and disables its service, so that it does not start again after a reboot. Its data is kept.
4. **Check:** tests each part, and reports an error if any is still on. A failed step does not stop the later ones.

Pocket ID runs as its own system user and service, `trust-login.service`, on 127.0.0.1 only. Nothing else depends on it:
the approval site keeps its own passkeys. `uninstall-trust.sh` removes it too.

**Turn off web access**, a button on the approval site, does the same from your phone. The broker cannot change Caddy or
Pocket ID, so it stops accepting web logins and leaves a file; a systemd unit sees that file and runs `web off` as root.
There is no button to turn it on.

**Verification**
- After `web off`: both domains drop connections from outside the network, a web login that worked before is refused,
  and Pocket ID is not running
- Still off after a reboot, after `update-trust.sh` and after `setup-trust.sh`
- Claude Code, Gemini CLI, agents in the network and the approval site work the same with web access on and off
- `web off` works while the broker or Pocket ID is down
- With `WEB_ACCESS="no"` on a new installation, Pocket ID is never downloaded

## Changes made while building phase 4

- **The broker has no login pages.** Pocket ID gives Claude a token made only for this broker, and the broker checks it.
  The plan was to run FastMCP's login proxy inside the broker, which would have put public pages next to the vault.
- **`MCP_DOMAIN` is not open to everyone,** only to Anthropic's published connector addresses. For another web app, such as
  Gemini, its addresses must be added to `WEB_ALLOW` and its callback address to `web/provision.py`.
- **Two kinds of access never mix:** local tokens are refused from the internet, and a web login works for one policy client.
- **Pocket ID is set up by the installer,** before it is public, because its first visitor becomes the admin. It has no admin
  key afterwards, and its admin pages are open only to your network.
- **Access tokens last 10 minutes,** because the broker cannot see that Pocket ID has withdrawn one.

## Added after phase 4

- **Changing a stored value needs a passkey,** for that name and value only. Removing a passkey ends its sessions.
- **Strangers cannot block sign-in.** The broker stores nothing for a sign-in until a passkey was accepted.
- **"Remember" is narrower.** It covers one question or one exact address, for 30 days. It never covers documents or
  web forms, and requests that send data only if the policy has `remember_sending: true` for that API. It ends when the value or
  the agent's token is replaced.
- **API responses do not confirm guesses.** Stored values are hidden, and so is text the agent sent that could be a guess: 4 or
  more digits, or a sent value with a digit in it. Both look the same. Guesses without any digit, such as a name, still show.
- **The history is fuller.** It also has item and form listings, uploads, all browser typing and clicks, failed passkeys and codes
  with the visitor's address, and new notification devices. Events that agents or strangers can cause without end are recorded a
  limited number of times per hour. The approval site can go back to the first event.
- **You see a PDF form before you approve it,** with the agent's text filled in and marks where private values go. Fields that are
  not visible are named. PDFium draws it in a process that gets no private value and may not open files, use the network or
  reach other processes. The drawing can differ from what another PDF program shows.
- **`trust-menu`** is installed as root's file, not a script in the source folder: agents can change that folder, and the menu
  leads to your sudo password.
- **`trust-broker update`** installs a copy that only root can change, after showing every difference. The source folder is
  writable by agents, and its scripts ran as root unseen.
- **`trust-broker backup` and `check-backup`.** The check opens the copy with the recovery key, as a temporary user.

- **The form lock and masking were tightened** after the threat model. An approved form stays locked until another page loads,
  also when the filled fields are hidden. Pages are masked only once a private value was filled in, and such a session accepts a
  limited amount of typed text, because masking otherwise confirms an agent's guesses.

- **PDF forms from web chats.** Claude sends the form from its code sandbox to a one-time address. The sandbox's addresses are
  not published, so Caddy lets everyone use that one path while web access is on; the address itself is the permission.
  Otherwise the owner uploads the blank form on the approval site, and `list_documents` gives its name and fields. The rest is `fill_document` as before: approval, then a download for the owner only.

- **Items can be added on the approval site,** not only in the policy file. The passkey covers the name, value, rules and agents
  together. The rules are stored encrypted in the vault and checked by the same code as the file. `"*"` does not cover these items,
  and the file wins if both have the same name. Deleting a value now also cancels the requests that wait for it.
