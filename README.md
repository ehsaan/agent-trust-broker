# Trust broker

**Let AI agents use your private data without showing it to them.**

Sometimes an agent such as Claude needs your social security number, address, bank details or an API key. Normally you paste it
into the chat. It is then with a cloud provider, in your chat history, and open to any trick that makes the agent repeat it.

The trust broker is a service on your own Linux machine that keeps those values, encrypted. An agent cannot ask for a value,
only for something to be *done* with it. The broker does it and returns the result.

**For example,** you ask Claude: "Fill in this tax form for me."

1. **Claude does most of the work,** with its own tools. It reads the form and your documents, does the math, and works out what
   goes in each field, such as the year, the amounts and the totals.
2. **It leaves the private fields to the broker.** Claude sees that you have an item called `ssn`, but not its value. It sends the
   form to the broker on your machine, with its own answers and a note: "put `ssn` in this field".
3. **The broker checks your rules.** May this agent use this item, in this way? An AI model on your own machine also looks for
   anything suspicious. It can block the request, but never skip your approval.
4. **Everything stops until you approve.** Your phone shows the form with Claude's answers, and marks where your number will go.
   Without your passkey (fingerprint, face or PIN), nothing private is filled in.
5. **The broker completes the form on your machine.** You download it, check it and send it. Claude only hears that it is done.

**What agents can ask for**

| Request | Example | The agent gets |
|---|---|---|
| Answer a fixed question | "What are the last 4 digits?", "Over 18?" | That answer only |
| Call an API | List my GitHub issues, with my token | The response, with your stored values hidden |
| Fill in a web form | Apply on a website, with my address | The next page, with the filled-in values hidden |
| Fill in a PDF or text | A tax form, or a letter with my IBAN | Only that it is done. You download the file |

**You decide what is stored and how it may be used.** The broker starts with a few common items, such as `ssn` and `home_address`.
Add your own on the approval site, for example a phone number, a passport number or an API key. For each new item you choose:

- **How sensitive it is:** high always asks you. Medium lets you remember an exact question or API address for 30 days, but forms,
  documents and sending data still ask every time. Low normally asks only if the local model has doubts.
- **Which agents may use it:** for example Claude Code, but not Claude on the web.
- **What it may be used for:** PDF forms and text documents, web forms on the sites you name, APIs you name, or showing only the
  last 4 characters.

Anything you did not allow is refused. A new item works at once, and your passkey confirms it.

It works with Claude Code, Gemini CLI and other MCP clients, on the same machine or in your network. Claude on the web and in the
app can use it too, but that is off by default.

**It is not a complete shield.** The website or service you approve does receive the real value, and anyone with root on the
machine can read everything. See [what it does not protect against](#what-it-does-not-protect-against).

More: [overview with diagrams and use cases](docs/OVERVIEW.md) ([PDF](docs/overview/overview.pdf)),
[common tasks and all commands](docs/README.md), [design decisions](docs/PLAN.md).

## Requirements

- **A Linux machine that is always on,** with systemd, an x86-64 processor and a TPM 2.0 chip, which protects the vault's key.
  Developed on Ubuntu 26.04; not tested on others.
- **[Caddy](https://caddyserver.com/docs/install),** installed as a service, with its configuration in `/etc/caddy/Caddyfile`.
- **A domain name** for the approval site, with a DNS record that points to this machine, and ports 80 and 443 forwarded to it.
- **A phone or computer with passkeys,** to approve requests.
- **[Ollama](https://ollama.com/download)** on the same machine, with a model to review requests. See below.
- **Some tools:** `sudo apt install python3-venv curl jq`

### The local model

The default is `gemma4:31b-it-qat`, a 19 GB download. It was developed with a graphics card with 24 GB of memory. Get it before
you install:

```bash
ollama pull gemma4:31b-it-qat
```

For a smaller machine, set another model from Ollama as `MODEL` in `trust.conf`, with its full name as `ollama list` shows it. A
smaller model misses more, and only the default was tested. If it is slow, increase `MODEL_TIMEOUT`.

**It also works without a model,** but then every request asks you, also those with tier `low` and those you chose to remember.
The installer remembers the exact version of the model. After you update it in Ollama, run
`sudo trust-broker update --repin-model`; until then, every request asks you.

## Install

```bash
cp trust.conf.example trust.conf      # then set APPROVE_DOMAIN in it; the rest can stay as it is
sudo ./setup-trust.sh                 # review it first; note the recovery key it shows
sudo trust-broker enroll-code         # then open the approval site and add your passkey
sudoedit /etc/trust-broker/policy.yaml
sudo systemctl restart trust-broker   # then enter your values on the approval site
sudo trust-broker client-add claude-code
./clients/connect.sh claude-code      # as yourself; asks for the token
```

To add other items, such as an API key or a phone number, use **Add an item** under "Private items" on the approval site.
It needs no change to the policy file.

Run the `sudo` commands in your own terminal, not through an agent. On an iPhone, add the approval
site to the Home Screen first, then turn on notifications there.

## Connect more agents

**Gemini CLI on this machine:** install it (`npm install -g @google/gemini-cli`), add a `gemini-cli` client to the policy,
restart the broker, then run `sudo trust-broker client-add gemini-cli` and `./clients/connect.sh gemini-cli`.

**Another machine in your network:** create a DNS record like the one for the approval site, set that name as `MCP_DOMAIN` in
`trust.conf`, and run `sudo trust-broker update`. Add a client with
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

1. Choose two more domain names, one for agents and one for signing in. Create DNS records for them that point to this machine's
   public address.
2. In `trust.conf`, set them as `MCP_DOMAIN` and `LOGIN_DOMAIN`, and set `WEB_ACCESS="yes"`. In `/etc/trust-broker/policy.yaml`, add a client with `web: true`.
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

Run `trust-menu` for the common tasks. All commands and step-by-step tasks are in [docs/README.md](docs/README.md).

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

## Disclaimer

This is a personal project. The views, code, and opinions expressed here are my own and do not represent those of my current or past employers.
