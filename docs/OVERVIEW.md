# Trust broker: overview

**AI agents can use your private data without seeing it.** Also available as a [PDF](overview/overview.pdf).

Agents such as Claude sometimes need your SSN, address, bank details or an API token. Normally you would paste the value into
the chat, and it would end up with a cloud provider. The trust broker keeps the value on your own server. The agent asks for
an *action*, you approve it on your phone, and the agent gets only the result. No tool returns the full value.

## How a request works

![An agent asks, the rules check, the local model reviews, you approve, the broker acts, and the agent gets only the result](overview/figures/flow.svg)

## What it can do

![What the agent sees and never sees, for questions, documents, web forms and API requests](overview/figures/visibility.svg)

A question returns a small, fixed part of a value, and that answer does reach the agent. The other three keep the value out of
the chat, but the document, website or service itself receives the real value.

## Who decides

![The policy, the local model and the tier decide whether a request is refused, sent to your phone or done](overview/figures/decision.svg)

| Tier | When it asks you | Use it for |
|---|---|---|
| 🟢 low | Only if the local model has doubts | Country, "over 18?" |
| 🟠 medium | Until you tick "Remember" for that agent and exact address, for 30 days. Forms, documents and sending data always ask | Address, phone, limited API tokens |
| 🔴 high | Every time | SSN, passport, bank account |

Claude on the web and in the app asks you every time, whatever the tier.

## How it is built

![Agents and your phone connect through Caddy to the broker, which uses the vault, the local model and the browser and PDF worker](overview/figures/architecture.svg)

- **Separate system users.** The vault belongs to a user that your own account and your agents cannot read from.
- **Encrypted storage.** Each value uses AES-256-GCM. A recovery key, kept offline, opens a backup on another machine.
- **Off switch.** `sudo trust-broker web off`, or a button on the approval site, closes all web access.

## Sample use cases

The items must be in your policy and stored on the approval site. The web form also needs a `forms` rule for that website;
[policy.example.yaml](../policy.example.yaml) shows one.

| Use case | Ask your agent | What happens | The agent gets |
|---|---|---|---|
| 📞 Support call | "Get the last 4 digits of my SSN for a support call." | You approve on your phone | "6789" |
| 📄 PDF form in a web chat | "Fill in the attached form with my name and address. The year is 2026." | You see the form with the places marked, approve, and download the result | "completed" |
| 🎂 Age check | "Am I old enough for this offer? It is 21 and over." | The broker compares the stored date of birth | yes or no |
| 🚚 Country rules | "Do EU consumer rights apply to me? Check with the trust broker." | The address itself is not shown | yes or no |
| ✉️ Letter with bank details | "Write to my landlord asking for my deposit back, with my IBAN filled in by the trust broker." | The agent writes the letter with a placeholder. You download the finished text | "completed" |
| 🐙 Work with GitHub | "Use the trust broker to list the 10 newest open issues in OWNER/REPO and summarize them." | The broker adds the token to the request | the issues |
| 🌐 Web form | "Fill in the application at www.example.com/apply with my details." | The agent completes the rest. You approve the whole form before it is submitted | the next page, masked |
| 🔔 Notify me | "Run the tests, then send me a Pushover message with the outcome." | You approve the message. With `remember_sending: true` in the policy, you can tick "Remember" and it asks once in 30 days | the status code |

## Proposed secrets: personal data

"Questions" are the ones the broker can answer today. All of these can also go in PDF forms and text documents.

| Item | Tier | Questions, and tier if different | Example answer |
|---|---|---|---|
| `ssn` | 🔴 high | Last 4 | 6789 |
| `birth_date` | 🔴 high | Over 18, 21 or 65? (🟢 low) | yes |
| `passport_number`, `drivers_license` | 🔴 high | Last 4 | 4821 |
| `full_name` | 🟠 medium | None | |
| `phone` | 🟠 medium | Last 4 | 0142 |
| `home_address` | 🟠 medium | Country (🟢 low), in the EU? (🟢 low) | Netherlands, yes |
| `address_street`, `address_city`, `address_postcode` | 🟠 medium | None | |
| `bank_account` | 🔴 high | Last 4 (🟠 medium) | 3300 |
| `iban` | 🔴 high | Last 4 (🟠 medium), country (🟢 low) | 4300, NL |
| `tax_id` | 🔴 high | Last 4 | 5512 |
| `health_insurance_id` | 🔴 high | Last 4 | 7730 |
| `car_insurance_policy` | 🟠 medium | Last 4 | 0093 |
| `vin` | 🟠 medium | Last 4 (🟢 low) | 1186 |

- **Store the address in parts too.** An item always fills a whole field, and most forms have separate fields for street, city
  and postal code.
- **"Last 4" needs at least 8 letters or digits,** so a short number has no question.

## Proposed secrets: API tokens

| Item | Tier | What the agent can do | Ask, for example |
|---|---|---|---|
| `github_token` | 🟠 medium | Read issues and pull requests | "Which pull requests are waiting?" |
| `slack_token` | 🟠 medium | Post a message | "Post this summary in the team channel" |
| `cloudflare_token` | 🟠 medium | Read DNS records | "Is the DNS record for my site right?" |
| `ynab_token` | 🔴 high | Read budget categories | "How much is left for groceries?" |
| `pushover_token` | 🟠 medium | Notify you | "Tell me when the build is done" |

The agent sees the response, so a budget token shows it your budget. Give each token the fewest rights the service offers, and
check the address in the service's own documentation: these five have not been tried with the broker yet.

## Not suitable, or not yet

| Does not work | Because |
|---|---|
| Keys in the web address, OAuth logins, signed requests (AWS) | The broker only adds a fixed value to a header or JSON field |
| APIs that need another special header, such as Notion's version header | The broker sends no extra headers |
| Services in your home network | Only public HTTPS addresses are allowed |
| SSH keys, database passwords, `.env` files | A program would need the value itself |
| Card security codes, your main email or password manager password | Possible, but the damage would be too great |

**Useful questions that could be built next:** city or state of an address, "does my passport expire within 6 months?", and the
first name only.

## Add your first secret

For a single item, "Add an item" on the approval site is quicker. For several:

1. Copy the items you want from [starter-policy.yaml](overview/starter-policy.yaml) into `/etc/trust-broker/policy.yaml`, and add
   them to the `items` of each agent that may use them. Skip this for agents with `["*"]`.
2. Run `sudo trust-broker check-policy && sudo systemctl restart trust-broker`.
3. On the approval site, enter each value under **Private items**. Never type a value in a chat.
4. Ask your agent: "What can you do with the trust broker?"

```yaml
items:
  home_address:
    description: Full home address, with the country on the last line
    tier: medium
    derive:
      country: {tier: low}      # may be asked without your approval
    documents: true             # may be put in a document you download

clients:
  claude-web:
    web: true                   # Claude on the web; always asks you
    items: [home_address]
    actions: [derive, fill_document]
```

## What it does not protect against

- **Root access.** Anyone with root on the server can read the vault. Never give an agent your sudo password.
- **Copies elsewhere.** Old PDFs and chats may still hold your data. `sudo trust-broker scan FOLDER` finds some.
- **The destination.** An approved website or service receives the real value.
- **A policy that is too wide.** Every answer reveals a little, so allow only what you need.

---
To change the diagrams or the PDF, edit the files in [overview/](overview/) and run `docs/overview/build.sh`.
