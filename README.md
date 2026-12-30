# Trust broker

Lets AI agents use your private data (SSN, bank details, address, API tokens) without seeing it.
An agent asks for an action. Fixed rules check it, a local model reviews it, you approve risky
requests with a passkey on your phone, and the agent gets only the result.

The design and later phases are in [docs/PLAN.md](docs/PLAN.md). **Phase 1 is built:** `derive`
(fixed questions such as "last 4 digits"), `api_call`, the approval site, and Claude Code setup.

## Install

You need a DNS record for the approval domain that points to this machine, and ports 80 and 443 forwarded to it.

```bash
cp trust.conf.example trust.conf      # set APPROVE_DOMAIN
sudo ./setup-trust.sh                 # review it first; note the recovery key it shows
sudo trust-broker enroll-code         # then open the approval site and add your passkey
sudoedit /etc/trust-broker/policy.yaml
sudo systemctl restart trust-broker   # then enter your values on the approval site
sudo trust-broker client-add claude-code
./clients/claude-code.sh              # as yourself; asks for the token
```

Run the `sudo` commands in your own terminal, not through an agent. On an iPhone, add the approval
site to the Home Screen first, then turn on notifications there.

## Commands

| Command | Purpose |
|---|---|
| `sudo trust-broker status` | Agents, passkeys and which values are stored |
| `sudo trust-broker check-policy` | Check `policy.yaml` after editing |
| `sudo trust-broker client-add NAME` / `client-remove NAME` | Create, replace or revoke an agent token |
| `sudo trust-broker enroll-code` / `passkey-remove ID` | Add or remove a passkey |
| `sudo trust-broker scan FOLDER` | List files that contain a stored value. Does not look inside PDF, Office or zip files |
| `sudo ./setup-trust.sh --repin-model` | Trust the model again after updating it in Ollama |
| `sudo ./update-trust.sh` / `uninstall-trust.sh` | Update with rollback, or remove |
| `journalctl -u trust-broker -e` | Log |

Restarting the broker drops waiting requests and signs you out of the approval site.

## Backup and recovery

Copy `/var/lib/trust-broker/vault.db` and `/etc/trust-broker/policy.yaml` elsewhere. The vault is encrypted,
and useless without the recovery key. On a new machine, put `vault.db` in `/var/lib/trust-broker/`, then
run `sudo ./setup-trust.sh --restore-key`.

## Changes to Caddy

- The site is in `/etc/caddy/trust.d/trust.caddy`, loaded by one `import` line at the end of the Caddyfile.
  If another script rewrites the Caddyfile, run `setup-trust.sh` again.
- Caddy's admin API moves from port 2019 to a private socket. It has no login, so on port 2019 any
  local program could replace the approval site with a fake one. `systemctl reload caddy` still works.

## What it does not protect against

- **Root.** Anyone with root can read the vault. That includes members of the `lxd` group if LXD is installed.
- **Copies elsewhere,** such as PDFs, browser profiles and old chats that agents can read. `scan` helps to find some.
- **The destination.** An approved API receives the real value.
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
.venv/bin/pytest                      # offline tests
.venv/bin/pytest -m live -s           # the real local model
```

Use fake secrets only. After changing `requirements.in`, run `pip-compile --generate-hashes --strip-extras`.
