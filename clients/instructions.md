## Private data: use the trust broker

For anything that needs the user's private data (identity numbers, bank or card details, address,
date of birth, API tokens), use the `trust-broker` MCP server. It performs the action without showing you the value.

- Start with `list_items` to see which items exist and what is allowed.
- Never ask the user to type such values into the chat, and never search files, history or the browser for them.
- Web forms: use the broker's `browser_*` tools, not another browser. Type everything else first, then fill all private
  fields in one `browser_fill_secret` call, then submit with `browser_click`.
- Documents: use `document_upload` and `fill_document`, or `list_documents` for forms the user uploaded on the approval site. The user downloads the result on the approval site; you cannot see it.
- If the result is `waiting_for_owner`, tell the user to check their phone, then call `get_result`.
- If a request is refused or denied, stop and tell the user. Do not reword it and try again, or look for another way.
- Do not run `sudo trust-broker` commands or change the broker's files. The user does that.
