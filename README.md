# Trust broker

Lets AI agents use your private data (SSN, bank details, address, API tokens) without seeing it.
An agent asks for an action. Fixed rules check it, a local model reviews it, you approve risky
requests with a passkey on your phone, and the agent gets only the result.

The design and later phases are in [docs/PLAN.md](docs/PLAN.md). **Phases 1 to 3 are built:**

- `derive`: fixed questions, such as "last 4 digits"
- `api_call`: HTTPS requests in which the broker adds a token
- `browser_*`: web forms, in the broker's own browser. You approve the page, the fields and the other contents of the form
- `fill_document`: PDF forms and text. You download the result from the approval site; the agent never gets it
- The approval site, and setup for Claude Code, Gemini CLI and agents on other machines in your network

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
sudo ./update-trust.sh                   # adds the browser (about 140 MB to download) and its own system user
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

**Another machine in your network:** set `MCP_DOMAIN` in `trust.conf` and run `sudo ./setup-trust.sh`. Add a client with
`remote: true` to the policy, restart the broker and create its token. Then, from this folder:

```bash
scp -r clients laptop:trust-clients
ssh -t laptop ./trust-clients/connect.sh claude-code --url https://mcp.example.com
```

Any other MCP client works too: Streamable HTTP at `https://MCP_DOMAIN/mcp`, with the header `Authorization: Bearer TOKEN`.
To cut off a machine, run `sudo trust-broker client-remove NAME`.

If a machine in your network gets no answer, your router may show its public address to Caddy. Add that address to
`MCP_ALLOW`. Some routers instead show their own address for traffic from the internet; then only the token keeps others out.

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
| `journalctl -u trust-broker -u trust-worker -e` | Log |

Restarting the broker drops waiting requests and filled documents, and signs you out of the approval site.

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

The installer pins the browser. To update it, change `playwright` in `requirements.in`, get the version from
`playwright install --dry-run chromium-headless-shell`, and change `BROWSER_VERSION` and `BROWSER_SHA256` in
`setup-trust.sh`. Do this regularly: old browsers have known holes.

Use fake secrets only. After changing `requirements.in`, run `pip-compile --generate-hashes --strip-extras`.
