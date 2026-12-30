# Using the trust broker

Common tasks and all commands. Other documents: [overview with use cases](OVERVIEW.md), [design decisions](PLAN.md),
[installation](../README.md).

Run these in your own terminal, not through an agent. They ask for your password when needed.

**Which folder?** If agents have [their own user](../README.md#a-separate-user-for-agents), the broker is installed from
`/srv/trust-release`, and this guide uses that path. Otherwise, use the folder that you ran `setup-trust.sh` from instead. The
`agents` commands do not exist then, and `trust-menu deploy` installs straight from that folder.

## The menu

```bash
trust-menu            # choose from a list
trust-menu deploy     # or do one thing directly
```

| Name | What it does |
|---|---|
| `deploy` | Installs finished changes, after showing them |
| `claude`, `resume` | Starts Claude Code as the agents' user, or continues an earlier conversation. Closes the menu |
| `status` | Agents, passkeys, stored values, services and web access |
| `log` | The last 60 lines of the log |
| `policy` | Edits what agents may do, checks it, and offers to restart the broker |
| `web` | Turns web access on or off |
| `passkey` | Gives a one-time code for adding a passkey |
| `publish` | Publishes finished changes on GitHub, after removing your personal details and showing every commit |
| `backup`, `check` | Makes a backup in `~/trust-backups`, or checks the newest one |

**Do not type your password in a window where an agent has run.** The agent controls that window while it runs, and could
imitate its own end and a password prompt. Open a new window instead, also after `agents claude`.

Use this installed command, never a copy in a folder that agents can change: it leads to your sudo password.

## Common tasks

### Install changes

1. With a separate user for agents, the changes must be committed on `main`. Uncommitted changes are left out.
2. Run `trust-menu deploy`. It copies `main` to `/srv/trust-release` if there is such a user, then shows every difference with the installed version.
3. Read the differences. Press `q` to leave the list, then type `yes` to install, or anything else to stop.
4. Reload the approval site on your phone. An open page keeps running the old version.

If the new version does not start, the previous one is put back. Installing restarts the broker: waiting requests, uploaded
forms and filled documents are dropped, and you are signed out of the approval site.

The same without the menu: `agents release && sudo trust-broker update`, or only the second command without a user for agents.

### Publish changes on GitHub

Run `trust-menu publish`. It makes a cleaned copy of `main`, shows every commit that is not public yet, and pushes them when you
type `yes`. It never force-pushes, and agents do not get your GitHub login.

The first time, it asks for two paths and saves them in `~/.config/trust-publish`:

- **Your cleaning script.** It is called with the name of a new folder, and writes the cleaned `main` to `FOLDER.bundle`. It must
  give the same commits for the same input. Keep it outside this repository, because it names what it removes.
- **Your clone of the public repository,** which must already have a `main` branch.

### Change a setting

- **What agents may do:** `trust-menu policy`. See `policy.example.yaml` for what is possible.
- **A website that looks broken in the broker's browser:** the agent's snapshot lists the blocked hosts. Add only the ones you
  trust to `also` in the policy, because a script from such a host can read what is filled in.
- **Domains, ports, the model:** edit `/srv/trust-release/trust.conf`, then run `sudo trust-broker update`.
- **A stored value:** on the approval site, under "Private items". It asks for your passkey.

### Add an item, such as an API key or a phone number

1. On the approval site, open "Add an item" under "Private items".
2. Enter a name, a description and the value. Agents see the name and description, never the value.
3. Choose when it asks you, which agents may use it, and what they may do. For an API key, click "Allow an API" and enter the
   domain, path and header from the service's documentation. If you allow nothing, agents only see that the item exists.
4. Save it with your passkey. It works at once, without a restart.

- **Agents with `items: ["*"]`** are ticked beforehand, but only the agents you tick can use the item.
- **An agent can only do what its `actions` in the policy file allow,** also with these items.
- **To change what is allowed,** delete the item and add it again. "Replace value" changes only the value.
- **For other options,** such as `age_over` or `json_field`, put the item in the policy file instead. If the file gets an item with
  the same name, the file's rules replace the ones from the site.

These items are in the vault, so a backup includes them.

### Add an agent

1. Add it under `clients` with `trust-menu policy`, and restart the broker when asked.
2. Run `sudo trust-broker client-add NAME`. It shows the token once. For an existing agent, the old token stops working.
3. For Claude Code or Gemini CLI, run `agents bash /opt/trust-broker/clients/connect.sh claude-code --url http://127.0.0.1:PORT`
   (or `gemini-cli`), and paste the token. `PORT` is `MCP_PORT` in `trust.conf`.

### Add or replace a phone

1. Run `trust-menu passkey` for a one-time code.
2. On the new phone, open the approval site and choose "Add a passkey".
3. To remove the old one, find its ID with `trust-menu status`, then run `sudo trust-broker passkey-remove ID`.

### Back up

1. Run `trust-menu backup`, and check it with your recovery key when it offers to.
2. Copy both files to another device, apart from the recovery key.

To restore on a new machine, see "Backup and recovery" in the [main README](../README.md).

### Stop access quickly

| To stop | Do this |
|---|---|
| Claude on the web | "Turn off web access" on the approval site, or `sudo trust-broker web off` |
| One agent | `sudo trust-broker client-remove NAME` |
| Everything | `sudo systemctl stop trust-broker trust-broker-mcp.socket trust-broker-approve.socket` |

To start everything again: `sudo systemctl start trust-broker-mcp.socket trust-broker-approve.socket trust-broker`

## All commands

`trust-broker help` shows these in the terminal.

| Command | Purpose |
|---|---|
| `sudo trust-broker status` | Agents, passkeys and which values are stored |
| `sudo trust-broker check-policy` | Check `/etc/trust-broker/policy.yaml` |
| `sudo trust-broker client-add NAME` / `client-remove NAME` | Create, replace or revoke an agent token |
| `sudo trust-broker enroll-code` / `passkey-remove ID` | Add or remove a passkey |
| `sudo trust-broker scan FOLDER` | List files that contain a stored value. Does not look inside PDF, Office or zip files |
| `sudo trust-broker update` | Install the release folder, after showing what changed. Also applies `trust.conf` |
| `sudo trust-broker update --from FOLDER` | The same, from another folder |
| `sudo trust-broker update --repin-model` | Trust the local model again after updating it in Ollama |
| `sudo trust-broker backup FILE` / `check-backup FILE` | Copy the encrypted vault and the policy, or check that your recovery key opens a copy |
| `sudo trust-broker web status` / `on` / `off` | Web access |
| `sudo trust-broker web login-link` | A one-time link to add a login passkey for the web, or replace a lost one |
| `sudo trust-broker web new-secret` | A new secret for the connector in Claude. The old one stops working |
| `sudo trust-broker agents FOLDER` | Give agents their own Linux user, with this folder |
| `sudo trust-broker agents --share FOLDER` / `--undo` | Let agents work in another folder too, or go back |
| `agents claude`, `agents gemini`, `agents git ...`, `agents bash` | Run a program as the agents' user |
| `agents release` | Copy the commits on `main` to `/srv/trust-release` |
| `sudo journalctl -u trust-broker -u trust-worker -u trust-login -e` | Log |
| `sudo /srv/trust-release/uninstall-trust.sh` | Remove the broker. Keeps the vault, key and policy. If agents have their own user, first run `sudo trust-broker agents --undo` |
