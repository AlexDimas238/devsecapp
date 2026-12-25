# Checking the real Cloudflare configuration

The code does not show what is set in the panel. Use this file only when the project runs behind Cloudflare (`wrangler.*`, `cloudflare.config.*`, Pages, DNS there) **and** the environment has tools of the Cloudflare MCP server (`search`, `execute`, `docs`). Without them, the items below stay `partial`, naming what would settle each one, and the user is told in one line that connecting the server with **read-only** access would close them. Never install or connect it yourself.

## Rules
- **Read only.** Send nothing but GET requests, and GraphQL `query` for metrics, never `mutation`. **Some reads return secrets**, such as the tunnel token and the plain variables of Workers and Pages: do not call the first, and from the others return only names and types, filtered inside the script.
- If the server asks to sign in again with more access, accept nothing that writes: the item stays `partial`. Any change is a finding with its fix, for the user to apply. Read-only access granted at login is the real protection; if the connection can write, say so.
- Confirm account and zone with the user's project before reading. Do not look at other sites of the same account.
- **An empty answer is not proof.** It may be lack of permission. Confirm with a call that must return something; otherwise the item is `partial`.
- One script per call, joining the reads and returning only the fields needed. No full lists of DNS records or logs in the conversation.
- The address of the origin, tokens and personal data never go to the chat, a commit or a PR of a public repository.
- Find the current endpoint with `search`; do not rely on memory.

## What to check
| Check | Problem | Item it settles |
|---|---|---|
| Encryption mode between Cloudflare and the origin | `off` or `flexible`: the stretch to the origin travels without encryption. `full`: encrypted, but the certificate of the origin is not checked; the target is `strict` | normal finding |
| DNS records of the site that are not proxied | they show the origin, and whoever has it goes around the firewall and the limits | `rate-limit` |
| Origin accepts direct visits | same; needs a tunnel, a client certificate or a firewall that only accepts Cloudflare | `rate-limit` |
| Rate limit and firewall rules | absent on login, reset, search and AI routes; rule in simulation; an earlier `skip` rule that cancels it | `rate-limit` |
| Default addresses (`workers.dev`, `pages.dev`) and previews | open without login, or with production data | normal finding |
| Protection of admin areas (Access) | missing, or a rule that lets everyone through | normal finding |
| R2 buckets | public address on a bucket with private files | `storage-public` |
| Cache rules | cache of pages or answers with session data | normal finding |
| Minimum TLS version, HTTPS redirect, HSTS | old version accepted, HTTP without redirect | normal finding |
| Secrets of Workers | value in a plain variable instead of a secret; never read or print the value | normal finding |

An edge limit turns `rate-limit` into `ok` only when the rule is active **and** the origin cannot be reached around it. Evidence: name of the rule or setting, the value seen and the date, never the full response.
