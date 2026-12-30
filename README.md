# Trust broker

Lets AI agents use your private data (SSN, bank details, address, API tokens) without seeing it.
An agent asks for an action. Fixed rules check it, a local model reviews it, you approve risky
requests with a passkey on your phone, and the agent gets only the result.

New here? Start with the [overview](docs/OVERVIEW.md) ([PDF](docs/overview/overview.pdf)): diagrams, use cases and secrets to add.
The design is in [docs/PLAN.md](docs/PLAN.md). **All four phases are built:**

- `derive`: fixed questions, such as "last 4 digits"
- `api_call`: HTTPS requests in which the broker adds a token
- `browser_*`: web forms, in the broker's own browser. You approve the page, the fields and the other contents of the form
- `fill_document`: PDF forms and text. You download the result from the approval site; the agent never gets it
- The approval site, and setup for Claude Code, Gemini CLI and agents on other machines in your network
- Web access for Claude on the web and in the app, off by default

## Install

You need a DNS record for the approval domain that points to this machine, and ports 80 and 443 forwarded to it.

```bash
cp trust.conf.example trust.conf      # set APPROVE_DOMAIN
sudo ./setup-trust.sh                 # review it first; note the recovery key it shows
sudo trust-broker enroll-code         # then open the approval site and add your passkey
sudoedit /etc/trust-broker/policy.yaml
sudo systemctl restart trust-broker   # then enter your values on the approval site
sudo trust-broker client-add claude-code
./clients/connect.sh claude-code      # as yourself; asks for the token
```

Run the `sudo` commands in your own terminal, not through an agent. On an iPhone, add the approval
site to the Home Screen first, then turn on notifications there.

## Update from an earlier phase

```bash
sudo trust-broker update                 # shows what changed, then asks. If it does not know 'update': sudo ./update-trust.sh
sudoedit /etc/trust-broker/policy.yaml   # see policy.example.yaml
sudo trust-broker check-policy && sudo systemctl restart trust-broker
./clients/connect.sh claude-code         # optional: updates the instructions; asks for the token
```

In the policy, add `fill_form` and `fill_document` to the client's `actions`, and `forms` or `documents: true` to the
items that may be used that way. If a site looks broken, the agent's snapshot lists the blocked hosts; add only the ones
you trust to `also`, because a script from such a host can read what is filled in.

## Connect more agents

**Gemini CLI on this machine:** install it (`npm install -g @google/gemini-cli`), add a `gemini-cli` client to the policy,
restart the broker, then run `sudo trust-broker client-add gemini-cli` and `./clients/connect.sh gemini-cli`.

**Another machine in your network:** set `MCP_DOMAIN` in `trust.conf` and run `sudo trust-broker update`. Add a client with
`remote: true` to the policy, restart the broker and create its token. Then, from this folder:

```bash
scp -r clients laptop:trust-clients
ssh -t laptop ./trust-clients/connect.sh claude-code --url https://mcp.example.com
```

Any other MCP client works too: Streamable HTTP at `https://MCP_DOMAIN/mcp`, with the header `Authorization: Bearer TOKEN`.
To cut off a machine, run `sudo trust-broker client-remove NAME`.

If a machine in your network gets no answer, your router may show its public address to Caddy. Add that address to
`MCP_ALLOW`. Some routers instead show their own address for traffic from the internet; then only the token keeps others out.

## Web access: Claude on the web and in the app

Off by default, because it is the only part that agents reach over the internet. To set it up:

1. Create a DNS record for `LOGIN_DOMAIN` that points to this machine's public address.
2. In `trust.conf`, set `WEB_ACCESS="yes"`. In `/etc/trust-broker/policy.yaml`, add a client with `web: true`.
3. Run `sudo trust-broker update`. It installs [Pocket ID](https://pocket-id.org) for the login, and at the end of step 6
   shows the URL, client ID and secret to enter in Claude under Settings > Connectors > Add custom connector.
4. Run `sudo trust-broker web login-link`, open the link and add a passkey. Then click Connect in Claude.
   If you missed the values of step 3, `sudo trust-broker web new-secret` shows them with a new secret.

| Command | Purpose |
|---|---|
| `sudo trust-broker web off` | Turn it off at once: the broker refuses web logins, Caddy closes, Pocket ID stops. Remembered after a restart or update |
| `sudo trust-broker web on` | Turn it on again |
| `sudo trust-broker web status` | Check each part |
| `sudo trust-broker web login-link` | Add a login passkey, or replace a lost one |
| `sudo trust-broker web new-secret` | Replace the connector's secret |

The approval site also has a **Turn off web access** button, for when you are away. It can only turn it off.

Who can reach what: `LOGIN_DOMAIN` is open to everyone, but its admin pages only to your network. `MCP_DOMAIN` answers only
your network and the addresses in `WEB_ALLOW`, which are Anthropic's. All Claude users share those addresses, so the login
is what identifies you. Tokens for local agents are refused from the internet. You approve every web request with your passkey.

**PDF forms in a web chat:** attach the blank form to the chat and ask Claude to fill it in with the trust broker. Claude
sends it from its code sandbox to a one-time address. For that, turn on code execution in Claude's settings and allow the
domain `MCP_DOMAIN` for it. Approve on your phone, then download the result from the approval site.

If your Claude plan does not let you allow a domain, upload the blank form on the approval site under "PDF forms" instead.
Those are kept in memory for 24 hours, and any agent whose `actions` include `fill_document` can use them.

The sandbox's addresses are not published, so while web access is on, `MCP_DOMAIN` accepts file uploads from everyone. That
needs a random address, given to your signed-in chat, that works once and for 10 minutes. Nothing else there is open.

## Commands

| Command | Purpose |
|---|---|
| `sudo trust-broker status` | Agents, passkeys and which values are stored |
| `sudo trust-broker check-policy` | Check `policy.yaml` after editing |
| `sudo trust-broker client-add NAME` / `client-remove NAME` | Create, replace or revoke an agent token |
| `sudo trust-broker enroll-code` / `passkey-remove ID` | Add or remove a passkey |
| `sudo trust-broker scan FOLDER` | List files that contain a stored value. Does not look inside PDF, Office or zip files |
| `sudo trust-broker update --repin-model` | Trust the model again after updating it in Ollama |
| `sudo trust-broker update` | Install the source folder, after showing what changed. Goes back if the new version fails. Also applies `trust.conf` |
| `sudo trust-broker agents FOLDER` | Give agents their own Linux user, see below. `--share FOLDER` adds a folder, `--undo` goes back |
| `agents claude`, `agents release` | Start an agent as that user; copy finished changes on `main` to `/srv/trust-release` |
| `sudo trust-broker backup FILE` / `check-backup FILE` | Copy the encrypted vault and the policy, or check that your recovery key opens a copy |
| `sudo ./uninstall-trust.sh` | Remove it |
| `journalctl -u trust-broker -u trust-worker -u trust-login -e` | Log |

Restarting the broker drops waiting requests and filled documents, and signs you out of the approval site.

## A separate user for agents

`sudo trust-broker agents ~/projects/trust-manager` creates the user `agents`, without sudo or a password. It cannot open your
home folder. The files move to `/home/agents/projects/trust-manager`. Your old path becomes a link to them, so you can still edit
them there, and the original is kept as `trust-manager.before-agents-DATE`. Run Git there with `agents git`, and do not run programs from it as yourself. Updates are installed from
`/srv/trust-release`, which agents cannot write to. `trust.conf` moves there too. All agents share this user, so they can still
use each other's tokens.

## Backup and recovery

Run `sudo trust-broker backup FILE`, then `sudo trust-broker check-backup FILE` with your recovery key, and keep both files
on another device. Values are encrypted, and lost without the recovery key; item names and the history are readable. On a new machine, put `vault.db` in `/var/lib/trust-broker/`, then
run `sudo ./setup-trust.sh --restore-key`.

## Changes to Caddy

- The site is in `/etc/caddy/trust.d/trust.caddy`, loaded by one `import` line at the end of the Caddyfile.
  If another script rewrites the Caddyfile, run `sudo trust-broker update --repin-model`: it also restores this line.
- Caddy's admin API moves from port 2019 to a private socket. It has no login, so on port 2019 any
  local program could replace the approval site with a fake one. `systemctl reload caddy` still works.

## What it does not protect against

- **Root.** Anyone with root can read the vault. That includes members of the `lxd` group if LXD is installed.
- **Changes you do not read.** Agents can edit the source folder. `update` shows every change before it runs as root, but only you
  can judge them.
- **Copies elsewhere,** such as PDFs, browser profiles and old chats that agents can read. `scan` helps to find some.
- **The destination.** An approved API or website receives the real value, and so do the hosts under `also`.
- **What a website does with it.** A page can show a value in a form the broker does not recognise, such as only its
  last digits, or a value under 4 characters outside the field it was filled in.
- **Unusual formats in responses.** Known values are removed from responses, including common encodings, but
  a server could disguise them. Use `returns: status` where the agent does not need the response.
- **A wrong policy.** Each `derive` answer reveals a little. Allow only what you need.

The local model is an extra check, not the barrier: it can block a request or send it to you, but it can never
skip an approval that the rules require.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/pip install pytest pytest-asyncio
.venv/bin/playwright install chromium-headless-shell   # for the browser tests, which are skipped without it
.venv/bin/python -m pytest            # offline tests
.venv/bin/python -m pytest -m live -s # the real local model
```

The installer pins Pocket ID in the same way: `LOGIN_VERSION` and `LOGIN_SHA256`, from its GitHub releases. It is open to
the internet, so follow its [releases](https://github.com/pocket-id/pocket-id/releases) while web access is on.

The installer pins the browser. To update it, change `playwright` in `requirements.in`, get the version from
`playwright install --dry-run chromium-headless-shell`, and change `BROWSER_VERSION` and `BROWSER_SHA256` in
`setup-trust.sh`. Do this regularly: old browsers have known holes.

Use fake secrets only. After changing `requirements.in`, run `pip-compile --generate-hashes --strip-extras`.
