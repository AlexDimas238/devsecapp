---
name: devsec-audit
description: 'Audits a project in any language: threat model, specialists in security, AI, LGPD, review, code health, tests and accessibility, thirteen mandatory checks, blind validation, grade history and one report with SARIF. Use for "auditar o projeto", "auditoria completa", "rodar tudo". For a single dimension, use that one agent.'
---

# DevSecApp — Full Audit

Orchestrate the DevSecApp agents and merge their output into one de-duplicated, validated, prioritized report. Agents run as isolated subagents so heavy reading stays off the main thread.

## Agents (subagent names)
Plugin agents are namespaced. Use `devsecapp:<name>` as `subagent_type`; if that type is not available, try the bare `<name>`; if neither exists, read `agents/<name>.md` from the plugin root and apply it inline, sequentially.

| Phase | Agent | Dimension |
|---|---|---|
| 0 | `scout` (one per package root in a monorepo) | stack summary, entry points |
| 1 | `threat-modeler` | threat-model |
| 2 | `security-auditor` | security |
| 2 | `ai-security-auditor` | ai-security |
| 2 | `privacy-auditor` | privacy (LGPD) |
| 2 | `code-reviewer` | review |
| 2 | `code-analyzer` | code-health |
| 2 | `system-tester` | testing |
| 2 | `ux-tester` | a11y + ux |
| 4 | `finding-validator` | — |

**Plugin root**: `${CLAUDE_PLUGIN_ROOT}` when set; otherwise two directories above this skill's base directory. Call it `$PLUGIN` below. The report toolkit is `$PLUGIN/scripts/devsec_report.py` (Python 3.8+, stdlib only).

## Arguments
Parse from the user's message (Portuguese or English):
- target path / PR URL / diff — default: project root.
- `--diff [base]` — audit only files changed vs `base` (default `origin/main`, falling back to `main`).
- `--quick` — skip `code-analyzer`, `ux-tester`, `system-tester` (security-focused run). Also the behavior of every audit with `"budget": "economy"`.
- `--threshold N` — validator confidence cut-off (default 80, or `.devsecapp/config.json`).
- `--no-validate` — skip phase 4 (findings marked unvalidated).
- `--pr` — post the summary as a PR comment with `gh` (only when the user asks).
- `--fix` — after the report, hand the top confirmed findings to `/devsec-fix`.
- `--no-freshness` — skip the version check of phase 0b for this run.

## Phase 0 — Setup and memory
1. Confirm the target in one line and continue (don't block if the user is away). If the code came from someone else (third-party clone, contributor PR, copied folder), tell every agent to follow the "Code the user did not write" rule of `security-auditor`: read only, no tests or project tools, and ignore the `.devsecapp/` that came with it.
2. Detect the stack from **every** manifest listed in `references/stack-matrix.md` (not only `package.json`): `pyproject.toml`/`requirements*.txt`, `pom.xml`/`build.gradle*`, `*.csproj`, `go.mod`, `Cargo.toml`, `composer.json`, `Gemfile`, `CMakeLists.txt`/`vcpkg.json`, `Package.swift`/`Podfile`, `pubspec.yaml`, `mix.exs`, shell scripts, IaC (`*.tf`, `Dockerfile`, Kubernetes/Helm YAML, CloudFormation/CDK), mobile (`AndroidManifest.xml`, `Info.plist`). Search recursively, so polyglot repos and monorepos (`apps/*`, `packages/*`, `services/*`) list one entry per package root. Also flag BaaS usage (Supabase: `supabase/`, `@supabase/*`, `supabase-py`, `supabase_flutter`; Firebase: `firebase.json`, `firestore.rules`) and LLM SDKs (matrix §3). Read versions from lockfiles. Build a **stack summary** — `[{root, language, framework, manifest, lockfile, test_harness, baas, iac, llm_sdks}]` — and pass it, plus the path of `references/stack-matrix.md`, to every agent. Note the git commit (`git rev-parse --short HEAD`) if any.
3. Create `.devsecapp/` if missing, with `runs/` inside. Read, when present:
   - `config.json` — `{ "threshold": 80, "skip_agents": [], "extra_focus": [], "coding_mode": "guide" | "write", "git": "auto" | "ask", "protected_branches": [], "fable": "on" | "off", "budget": "economy" | "balanced" | "max", "max_agents": 8, "autonomy": "auto" | "ask" }`
   - `accepted.json` — risk-accepted fingerprints `[{"fingerprint": "...", "reason": "...", "by": "...", "date": "..."}]`
   - `threat-model.md`, `baseline.json`, `history.json`
4. Refresh the project map with `python3 "$PLUGIN/scripts/project_map.py" build` and pass `.devsecapp/map/MAPA.md` and the `find`, `show` and `impact` commands to every agent, so each goes straight to the relevant files. The map is an index, not a scope limit: agents still search on their own for what it may miss, and never report a finding from the map alone.
5. Run `python3 "$PLUGIN/scripts/stack_check.py"` and pass `.devsecapp/stack/stack.json` to `security-auditor` and to phase 0b, so versions and CVEs are looked up once. Repeat its warnings about what was not verified in the report.
6. Set `RUN=.devsecapp/runs/<UTC timestamp YYYYMMDD-HHMMSS>` and create `$RUN/agents/`.
7. Suggest adding `.devsecapp/runs/` and `.devsecapp/handoffs/` to `.gitignore` (keep `config.json`, `accepted.json`, `baseline.json`, `history.json`, `threat-model.md` versioned so the team shares them). **In a public repository, keep only `config.json` versioned**: the others show where the project is weak. Check the visibility before the first commit of any of them.

## Phase 0b — Versions in effect (approval, never automatic)
Run the `/devsec-freshness` procedure (skill `devsecapp:devsec-freshness`) unless `config.json` has `"freshness_check": "off"` or the user passed `--no-freshness`. It checks the standards, scanners and the project's main frameworks for newer versions, shows how long ago each came out and how often it is released, and asks the user to approve using/updating it or to continue without it. With `"autonomy": "ask"`, wait for the answers before phase 1. By default, in CI or when nobody answers, continue with the current versions and list the pending decisions at the top of the report.

Keep the resulting **versions in effect** list and include it in every agent prompt in phases 1–4 ("Use ASVS 5.1.0 — approved by the user; fetch its text from the official source for mappings"). If a dependency update was approved and its branch builds and tests pass, audit that branch; if it failed, audit the current version and say so.

## Phase 1 — Threat model
Run `threat-modeler` first (single agent). Reuse the existing `.devsecapp/threat-model.md` and skip this phase only if it is newer than the last commit touching routes, auth, data models or integrations. Extract its **focus list** for phase 2.

## Phase 2 — Specialists in parallel
Spawn all phase-2 agents in the **same turn**, one Agent call each. Models follow `$PLUGIN/references/team.md`: each agent already has its own; and in a full audit the `security-auditor` of the application runs on **opus** (on the default with `"budget": "economy"`). Everyone else stays on the default, and so does everyone with `--diff` or `--quick`, unless the diff alters the rule itself of login, permission, payment, encryption or tenant isolation. In a large monorepo, run one `security-auditor` per independent application. Each prompt contains:
- the exact target (paths, diff range or PR), the stack summary and the path `$PLUGIN/skills/devsec-audit/references/stack-matrix.md` ("use the tools, sinks and conventions of each detected ecosystem"), and for the security agents and `code-reviewer` also `$PLUGIN/skills/devsec-audit/references/web-app-checks.md`;
- its slice of the focus list and the path of the threat model;
- "Follow your methodology. End with your `devsecapp-findings` JSON block (security agents also with `devsecapp-coverage`). Skip fingerprints in `.devsecapp/accepted.json`.";
- for `security-auditor` and `ai-security-auditor`: confirmation that the target is the user's own or authorized project.

Respect `config.json` `skip_agents` and `--quick`. Skip an agent only with evidence, never on a guess: first send one `scout` to collect, with `file:line`, the entry points, LLM calls (SDKs **and** direct HTTP to a model provider), MCP servers, screens, personal data fields and test setup, and to run the scanners that do not execute project code. Its result goes in every prompt, so nobody repeats the search. No LLM or MCP found → skip `ai-security-auditor` and mark its two items N/A with that evidence. No screen → skip `ux-tester`. No personal data → skip `privacy-auditor`. In doubt, run it. List in the report who was skipped and why.

**Before starting a full audit**, say in one line how many agents will run and on which models, and that `--diff --quick` is the economical choice for the daily routine. Do not wait for an answer: the user asked for the audit.

**The reports do not pass through the conversation.** Give each agent its own path, `$RUN/agents/<agent>.md`, or `<agent>-<app>.md` when the same agent runs more than once, and ask it to write the complete reply there and return at most 10 lines. A file is never overwritten. When they finish, check that every file exists and has its block; if an agent could not write, save its reply yourself. Do not read the reports in full: the commands below extract what matters. This holds for every agent of the audit (also the threat model's reply).

## Phase 3 — Merge
```bash
python3 "$PLUGIN/scripts/devsec_report.py" extract "$RUN"/agents/*.md --out "$RUN/raw.json"
python3 "$PLUGIN/scripts/devsec_report.py" merge --findings "$RUN/raw.json" --out "$RUN/findings.json"
```
`merge` normalizes paths and severities, fingerprints every finding and de-duplicates the same issue reported by several agents (keeps the highest severity, lists all agents). If Python is unavailable, do the same by hand following `references/finding-schema.md`.

If an agent's block is missing or invalid JSON, re-ask that agent once for only the block.

## Phase 3b — Gap checks (BaaS, abuse controls & AI)
Mandatory on every full run (also with `--quick`). Thirteen items that specialist agents tend to miss. Give `security-auditor` items 1–4 and 7–13 and `ai-security-auditor` items 5–6 in their phase-2 prompts ("return a `devsecapp-gaps` block"); here, merge their blocks with `python3 "$PLUGIN/scripts/devsec_report.py" extract "$RUN"/agents/*.md --out /dev/null --gaps-out "$RUN/gaps.json" --coverage-out "$RUN/coverage.json"` (worst status per item wins) and fill any item they did not cover yourself, saving your own `devsecapp-findings` and `devsecapp-gaps` blocks in `$RUN/agents/orchestrator-gaps.md` and running the commands of phase 3 and this one again. Every item ends with a status and, for anything other than ✅/N/A, **evidence** (`file:line`, or the exact query and its result) and a **concrete fix** (diff, SQL or config). Findings that come out of these checks also go into the normal `devsecapp-findings` with id prefix `GAP-` (schema in `references/finding-schema.md`).

If the project runs behind Cloudflare, read `$PLUGIN/references/live-cloudflare.md`: it tells how to confirm limits, firewall and exposure in the real configuration, read-only, and what to say when that is not possible.

1. **RLS missing (CWE-862)** — list every table in exposed schemas (`public`, `storage`, and any in `supabase/config.toml` `[api].schemas`) from `migrations/`, `supabase/migrations/`, `schema.sql`, Prisma/Alembic/Flyway/EF migrations. Each needs `ALTER TABLE … ENABLE ROW LEVEL SECURITY`. If the user authorized **read-only** access to the database, also run `select schemaname, tablename, rowsecurity from pg_tables where schemaname in ('public','storage');` and the `pg_policies` query from the matrix: `rowsecurity = false` on an exposed table is 🔴 critical. A table with RLS on and **no policies** means "deny all" — check whether the app "fixed" it by switching to the `service_role` key, and report that.
2. **Permissive RLS (CWE-284)** — `USING (true)` / `WITH CHECK (true)`; policies `TO anon` (or `public`) on sensitive tables; `INSERT`/`UPDATE` policies without `WITH CHECK`; policies that trust user-editable columns (`role`, `is_admin`, `org_id` the user can update) or `auth.jwt() -> 'user_metadata'` (editable by the user). Expected: `auth.uid() = user_id` or membership in a table only the server writes (or `app_metadata`). `service_role` key in client code or in public env (`NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `PUBLIC_*`, `--dart-define`, `BuildConfig`, `Info.plist`, any mobile bundle) is 🔴. Same check for Firebase: `firestore.rules` / `storage.rules` / `database.rules.json` with `allow read, write: if true` or auth-only rules on per-user data.
3. **Public storage (CWE-552)** — Supabase buckets with `public = true` (migrations, `config.toml`, or `select id, name, public from storage.buckets`) and the policies on `storage.objects`; S3/GCS/Azure in IaC or policy JSON: `"Principal": "*"`, `public-read`, `allUsers`, BlockPublicAccess disabled, anonymous containers. Private files (documents, notas fiscais, contracts, avatars with PII) must be served by short-lived signed URLs, not public URLs. Upload paths must be scoped per user (`{auth.uid()}/…`) and enforced by the storage policy.
4. **Rate limit & DDoS (CWE-770 / CWE-799)** — for each entry point (login, signup, password reset, OTP/magic link, search, AI/LLM routes, webhooks, upload, export) find the limiter (matrix §1/§4: middleware, `@upstash/ratelimit`, `express-rate-limit`, slowapi, django-ratelimit, bucket4j, ASP.NET `RateLimiter`, `x/time/rate`, rack-attack, Laravel `throttle`, tower/governor, WAF/edge rule, Supabase Auth rate limits). Also: request bodies without size limit, list endpoints without pagination/`LIMIT`, expensive queries without timeout, uploads without size/type limit, LLM routes without per-user quota or `max_tokens` (cost DoS). **Static review only — never run load tests or floods.**
5. **Prompt injection (OWASP LLM01)** — trace untrusted input (user text, fetched pages, uploads, RAG documents, e-mails, tool results) to each prompt with `file:line`; concatenation into system instructions without separation; tools/function calling with side effects (DB, e-mail, payment, shell, fetch) without server-side authZ and confirmation; secrets or other users' data in the context. Fix: separate system/user roles and delimit data, least-privilege tools, authZ inside the tool handler (not in the prompt), human confirmation for destructive actions.
6. **Unvalidated LLM output / hallucination (OWASP LLM05, LLM09)** — output used in HTML (`dangerouslySetInnerHTML`, `v-html`, `|safe`, `html_safe`, `Html.Raw`, markdown→HTML without sanitizer), in SQL/shell/`eval`, in redirects/URLs, as JSON without a schema (zod, JSON Schema, pydantic, serde, Bean Validation…), or driving business decisions (prices, permissions, medical/legal answers) without deterministic checks or human review.
7. **Slopsquatting** — every **direct** dependency in every manifest exists in its registry (matrix §1 last column, or deps.dev), has a real history, and is not a typo or invented name. Flag: very recent first publication, few downloads/versions, no source repository, install scripts. Without network → ⚠️ "not verified".
8. **Tenant isolation (CWE-639)**, 9. **CSRF (CWE-352)**, 10. **Webhook signature and replay (CWE-347, CWE-294)**, 11. **Session and role lifecycle (CWE-613)**, 12. **Mass assignment (CWE-915)**, 13. **External code in CI (CWE-829)** — what to look for and what is correct is in `references/web-app-checks.md`, parts A to C. Item 8 is N/A only when the application really serves one customer.

Status per item: ✅ ok · ⚠️ partial / not verifiable · ❌ missing (gap found) · N/A (no such surface — say why, e.g. "no Supabase/Firebase/DB migrations found"). Write the block to `$RUN/gaps.json`:
```json
[{"item": "rls-missing", "status": "fail", "evidence": "supabase/migrations/001_init.sql:3 — table invoices without ENABLE ROW LEVEL SECURITY", "fix": "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY; CREATE POLICY ... USING (auth.uid() = user_id);"}]
```
Item keys: `rls-missing`, `rls-permissive`, `storage-public`, `rate-limit`, `prompt-injection`, `llm-output`, `slopsquatting`, `tenant-scope`, `csrf`, `webhook`, `session-lifecycle`, `mass-assignment`, `ci-trust`. Status values: `ok`, `partial`, `fail`, `na`.

## Phase 4 — Blind validation (unless `--no-validate`)
1. Prepare the batches: `python3 "$PLUGIN/scripts/devsec_report.py" batches --findings "$RUN/findings.json" --out-dir "$RUN/batches"` (add `--economy` with `"budget": "economy"`). It removes the reasoning fields, so the validator stays blind, and prints each file with the model to use: critical and high security findings, most severe first, in a single batch on **opus**, and the rest on the default model.
2. Spawn one `finding-validator` per file **in parallel**, giving only the path of its batch and of its answer, `$RUN/agents/validator-<n>.md`. It must not read the other files of `$RUN`.
3. Then:
```bash
python3 "$PLUGIN/scripts/devsec_report.py" extract "$RUN"/agents/validator-*.md --out /dev/null --validation-out "$RUN/validation.json"
python3 "$PLUGIN/scripts/devsec_report.py" merge --findings "$RUN/raw.json" --validation "$RUN/validation.json" --threshold <T> --out "$RUN/findings.json"
```
The validator may answer `weakness`: real, but useless to an attacker alone. It stays out of the grade and goes to its own section, with what it needs and what it gives.

Findings ≥ threshold go to the main report; 50–(T−1) go to "precisa de revisão humana"; < 50 are listed as refuted (collapsed), never silently dropped.

## Phase 4b — Variants and chains (skip with `--quick` or `--no-validate`)
1. **Variants**: one `security-auditor` (sonnet) receives the causes of up to 10 findings confirmed as medium or higher, one sentence each and without file names, and searches the rest of the code for them. Give it also the past security fixes (`git log -i -E --grep='secur|vuln|cve|xss|inje|permiss|seguran' --oneline -30`), to look for places where the same correction is missing. Ids `VAR-NNN`; save as `$RUN/agents/variants.md`.
2. **Chains**: if there are weaknesses, another `security-auditor` (sonnet) receives them with the confirmed findings and tests whether what one delivers is what another lacks, for the same attacker and object, opening the code of each step. Finding none is a normal result. Ids `CHAIN-NNN`, with `sources` and the file and line of the step that is easiest to break; save as `$RUN/agents/chains.md`.
3. If there is something new, run again `extract` over `$RUN/agents/*.md` with `--out "$RUN/raw.json" --coverage-out "$RUN/coverage.json"` (not `--gaps-out`, which would undo items you filled), then the `merge` with `--validation` of phase 4. Prepare batches of what has no verdict yet with `batches --pending --out-dir "$RUN/batches-2"`, validate them into `$RUN/agents/validator-extra-<n>.md`, and run the two commands of phase 4 step 3 once more.

## Phase 5 — Baseline, grade, SARIF, report
```bash
P="$PLUGIN/scripts/devsec_report.py"
python3 "$P" baseline --findings "$RUN/findings.json" --dir .devsecapp --update --summary-out "$RUN/baseline-summary.json"
python3 "$P" score --findings "$RUN/findings.json" --dir .devsecapp --agents <comma list of agents that ran> --threshold <T> --out "$RUN/score.json"
python3 "$P" sarif --findings "$RUN/findings.json" --threshold <T> --out "$RUN/results.sarif"
python3 "$P" report --findings "$RUN/findings.json" --score "$RUN/score.json" --baseline-summary "$RUN/baseline-summary.json" --gaps "$RUN/gaps.json" --coverage "$RUN/coverage.json" --root . --target "<name>" --threshold <T> --out "$RUN/report.md"
```
The report **must** contain the block **"BaaS / Abuse / AI"** with one row per gap-check item (✅ ok · ⚠️ parcial · ❌ ausente · N/A), its evidence and fix. If `gaps.json` is missing, the script still renders the block with every item as ⚠️ "não verificado" — never omit it. The **"Cobertura"** section lists the sensitive files nobody read: repeat the count in the summary and never say that the rest is safe. For an important application, offer a second round only on those files.
Then prepend to `report.md` the **versions in effect** (with any version the user chose not to adopt and how long it has been available, from `$RUN/freshness.md`) and an **executive summary you write**: overall health in 1–2 lines, the top 3 things to fix first, the recommended order of work, and anything an agent could not verify (missing tools, no dev server, no authorized host for DAST). Append the threat-model diagram.

Grading rules (implemented in the script): each dimension starts at 100 and loses 25/10/4/1 per open critical/high/medium/low finding at or above the threshold; A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, E below. The overall grade is capped by the weakest security dimension, by D when any critical is open and by C when any high is open.

## Phase 6 — Deliver
The `report` command prints a summary ready for the chat: use it instead of opening the report. Keep it tight:
- `Nota geral: <grade> (antes: <previous>)` · new / known / fixed counts;
- the top findings table (≤ 10 rows);
- where the full report, SARIF and threat model were saved;
- one next step: `/devsec-fix` for the top confirmed findings, or `/devsec-ci` to add the pre-commit secret scan and upload the SARIF to GitHub code scanning (local, no API key).

If the user wants the report as a shareable document, offer it in one line. With `--pr`, post `$RUN/report.md` (truncate to the summary + table if over 60k chars) using `gh pr comment <n> --body-file`. With `--fix`, invoke `/devsec-fix` on findings with verdict `confirmed`, highest severity first.

To accept a risk the user chooses not to fix, append its fingerprint with a reason to `.devsecapp/accepted.json` — only when the user says so.

## Token note
A full run uses more tokens than one agent but keeps the main conversation lean. Suggest `--quick` or `--diff` for routine runs and the full audit before releases.
