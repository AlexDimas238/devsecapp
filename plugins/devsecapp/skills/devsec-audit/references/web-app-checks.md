# Manual checks for web applications, webhooks and CI

What scanners do not see, because nothing in the line looks wrong: the problem is a missing check. Used by `security-auditor` (all), `ai-security-auditor` (part D), `code-reviewer` (the rows the diff touches) and `system.md`.

**How to report.** A missing header, limit or check is not a finding by itself. Name who does what, to whom, and what they gain that they did not have. If the answer depends on something outside the repository (panel, proxy, real environment), the status is `partial` and the evidence names **the one fact that would settle it and where to see it**. An empty list or answer is not proof of absence: it may be lack of permission. Confirm with something that must exist, or keep `partial`.

## A. Compare the entry points (do this first)
1. List every way in: route handlers, server actions, RPC functions, webhooks, cron, queues, import and export, admin. The map's "Rotas" section is the start; confirm with grep.
2. Group those that do the same kind of thing or change the same data.
3. For each, mark: who is identified, permission, tenant, input validation, attempt limit, origin check, log. Follow wrappers and middleware before writing "missing".
4. **Look at the odd one out**: the one without a check its peers have, or the only one that has it. That shows what the authors intended. A check nobody has may still be required.
5. Look for the same field read in two ways: the path or header the permission check reads and the one the router or upstream reads (encoded slash, repeated slash, case, repeated header or parameter).

## B. Application
| Gap item | Look for | Correct |
|---|---|---|
| `tenant-scope` | Query, update, delete, count, join, export or job without the tenant filter; tenant id taken from body, query or header; a **second id** in the request (customer, unit, attachment) used without checking its owner; connection using the table owner or a role that ignores RLS; `SECURITY DEFINER` function or view without `security_invoker` that crosses tenants | Tenant comes from the session or membership table; every statement filters by it, or RLS enforces it under a role that cannot bypass it; each related id is loaded with the same filter; a test with two tenants |
| `mass-assignment` | `{...body}` or dynamic column list into INSERT/UPDATE; role, tenant, price, status or owner accepted from the client; whole rows returned or passed to client components | List of writable fields per role; explicit columns in the answer |
| `csrf` | Cookie session with a state-changing handler outside the auth library; GET that writes; JSON route that also accepts form or text; origin protection switched off; trusted origins with wildcard | Exact origin check or session-bound token; SameSite helps but does not stop a sibling subdomain. Not applicable with a bearer header the browser does not send by itself |
| `session-lifecycle` | Session not renewed at login or privilege change; password reset, disabled account or removed member with sessions still valid; role stored in a long token or cache; server trusting a session read from the cookie without confirming it with the auth server (Supabase `getSession()` instead of `getUser()` or `getClaims()`); refresh token reusable after rotation | Revoke at each of those events; role read when it matters or cached for a short, stated time; nothing found means denied |
| `webhook` | Signature checked after parsing, or not at all; secret chosen by the message; missing secret accepted; same event processed twice; older event overwriting newer state; acknowledged before saving | The provider's exact scheme, from its documentation: usually HMAC over the raw bytes, constant-time comparison and a signed time window. If the body is not part of what is signed, use only the id and fetch the data from the provider's API. The verification token of the first handshake does not authenticate the later messages (WhatsApp: `X-Hub-Signature-256`); unique event id written in the same transaction as the effect; state only moves forward |

Also check, reporting as normal findings:
- **Login and identity**: same answer and similar time for unknown user and wrong password, above all with CPF, phone or e-mail; identifier normalized the same way at signup, login, unique index and limiter; limit per account and per address, shared by every route that tests the same secret, without letting a stranger lock the owner out. Reset and invite tokens random, single use and with expiry; role and tenant come from the stored invite.
- **Simultaneous actions (CWE-362, CWE-367)**: read then write in separate statements for stock, vacancy, balance, coupon, approval. Expect a conditional update, unique constraint, or lock inside a transaction. **Whole-record overwrite** by two people or agents needs a version check that rejects the older one.
- **Error that opens the door (CWE-636)**: every `catch`, default and early return in authentication, permission, signature and limiter. Error, timeout or missing variable must deny.
- **Value from the client**: price, discount, quantity and total recalculated on the server; negative refused; payment answer compared with the order, amount and currency.
- **Unknown result**: timeout after sending to payment, message or booking is "unknown", not "failed". Check before repeating; use an idempotency key.
- **Names in SQL (CWE-89)**: parameters do not protect column, table or direction names. Use a fixed list.
- **Cache (CWE-524)**: answer with session data in a shared cache, or a key without user, tenant and host.
- **State between requests (CWE-488)**: module variable holding user data; pooled connection keeping the tenant setting of the previous request.
- **Other doors**: scheduled route callable by anyone (Vercel cron without checking `CRON_SECRET`); default host of the provider, preview or direct origin that bypasses the edge firewall, limiter or login; preview with production data or secrets. **An edge rule only counts as limiter if the origin cannot be reached around it.**
- **Links and headers**: reset links built from `Host`; client address read from a header that anyone can send; `next`/`returnTo` accepting `//site` or `/\site`; reflected origin with credentials.
- **SSRF (CWE-918)**: check the resolved address (private, link-local, IPv6), again after each redirect, and connect to the address that was checked.
- **Files**: type decided by the content, stored name generated, served with fixed type and `nosniff`, SVG and HTML as download. Exported cells starting with `=`, `+`, `-` or `@` written as text (CWE-1236).
- **Migration**: a new tenant or role column whose empty value in old rows means "all" or "admin".
- **Outside services**: retry without limit; paid message or model call without ceiling per user.

## C. CI and release (`ci-trust`)
- `pull_request_target`, `workflow_run` or comment trigger that checks out or runs contributor code while secrets or a write token exist.
- Text from an event, artifact or step output placed directly inside `run:`, or written to `GITHUB_ENV` or `GITHUB_PATH` (never write outside text there; use a step output with one validated line or a random delimiter).
- Third-party action by tag or branch instead of full commit SHA; image without digest; download without checksum; install that may change the lockfile (`npm install` instead of `npm ci`).
- Cache or artifact filled by an untrusted job and used by the release job.
- `permissions` absent or broader than the job needs; cloud trust that accepts any branch or PR.
- Published package different from the tagged source. Public source maps with internal code.

## D. AI and MCP
- **Every path has the same controls**: fallback model, retry, streaming and error path pass through the same filters, limits, schema and logs. The caller cannot switch them off.
- **Approval bound to the action**: the confirmation names tool, full arguments, target and who asked, expires, and cannot be reused for another call.
- **Memory and summaries**: who can write what the model will read later; summaries or adapters must not turn user text into system text.
- **Text inside files**: OCR, transcript, PDF comment and metadata stay marked as untrusted.
- **Repository that configures the agent**: hooks, MCP servers, instruction files and permissions that came with the project take effect only after the user trusts it.
- **MCP server**: identity on every call, never a token in the URL; permission checked inside each tool, on the exact object; redirect addresses from a fixed list; access that can be listed and revoked; read and write tools apart, with annotations as hints, never as protection; log client, tool and object, never content, search text or token. One tool per intention: two that overlap make the agent pick wrong.
- **Overwrite by agents**: the write carries the version that was read, and an old version is refused.
