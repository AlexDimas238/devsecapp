# DevSecApp finding schema (v1)

Every agent ends its report with a fenced block tagged `devsecapp-findings` holding a JSON array of objects:

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | string | yes | Agent prefix + number: `SEC-`, `AI-`, `PRV-`, `TM-`, `CR-`, `CH-`, `TST-`, `UX-`, `GAP-` (phase 3b gap checks), `VAR-` and `CHAIN-` (phase 4b) |
| `agent` | string | yes | Agent name without namespace |
| `category` | enum | yes | `security`, `ai-security`, `privacy`, `threat-model`, `review`, `code-health`, `testing`, `a11y`, `ux`, `gaps` |
| `severity` | enum | yes | `critical`, `high`, `medium`, `low`, `info` |
| `title` | string | yes | One line, specific |
| `file` | string | yes | Path relative to the project root, forward slashes |
| `line` | int | yes | 1-based; use 1 for whole-file/config findings |
| `end_line` | int | no | |
| `rule` | string | yes | Primary rule id: `CWE-89`, `WCAG-2.2:2.5.8`, `cognitive-complexity`, `pii-in-logs` … |
| `refs` | string[] | yes | All mappings: `OWASP-2025:A05`, `CWE-89`, `ASVS-5.0:V1`, `LGPD:art.46`, `OWASP-LLM-2026:<id>` |
| `evidence` | enum | yes | `confirmed` (tool output / traced in code) or `suspected` |
| `failure_scenario` | string | yes | Concrete input/state → wrong result |
| `fix` | string | yes | Concrete remediation |
| `verify` | string | yes | How to prove it is closed (preferably a test) |
| `sources` | string[] | only in `CHAIN-` | Ids of the links, in order. Findings with `sources` are never merged with others by position |

Fields added by the pipeline: `fingerprint`, `agents`, `confidence`, `verdict` (`confirmed` / `plausible` / `weakness` / `refuted` / `unvalidated`), `validation_reason`, `original_severity`, `status` (`new` / `existing`).

## Fingerprint
`sha1(category | lower(rule) | normalized file | normalized title)[:16]`, where the normalized title is lower-cased, has quotes removed and digits replaced by `#`. It survives line shifts, so the baseline can tell new from known issues across runs. GitHub code scanning receives it as `partialFingerprints["devsecapp/v1"]`.

## De-duplication
Two findings merge when they share a fingerprint, or when they are in the same file within 5 lines and share the rule or a CWE. The merged item keeps the higher severity, the union of refs and agents, and `confirmed` evidence if either had it.

## Validation block
`finding-validator` returns a block tagged `devsecapp-validation`:
```json
[{"id": "SEC-001", "fingerprint": "9f2c41d07ab3e851", "confidence": 92, "verdict": "confirmed", "severity": "critical", "reason": "..."}]
```
The answer is matched by `fingerprint`. Without it, the `id` counts only if no other finding uses the same one.

Verdict `weakness` also carries `needs` and `gives`, one sentence each. It is listed apart and does not count in the grade, in SARIF or as a new finding.

A severity in the validation replaces the agent's severity (the original is kept in `original_severity`).

## Gap-check block (`devsecapp-gaps`)
`security-auditor` (items `rls-missing`, `rls-permissive`, `storage-public`, `rate-limit`, `slopsquatting`, `tenant-scope`, `csrf`, `webhook`, `session-lifecycle`, `mass-assignment`, `ci-trust`) and `ai-security-auditor` (`prompt-injection`, `llm-output`) end with a fenced block tagged `devsecapp-gaps`; the orchestrator writes the merged result to `$RUN/gaps.json` and passes it to `report --gaps`.

| Field | Type | Required | Notes |
|---|---|---|---|
| `item` | enum | yes | `rls-missing`, `rls-permissive`, `storage-public`, `rate-limit`, `prompt-injection`, `llm-output`, `slopsquatting`, `tenant-scope`, `csrf`, `webhook`, `session-lifecycle`, `mass-assignment`, `ci-trust` |
| `status` | enum | yes | `ok` (✅), `partial` (⚠️ partial or not verifiable, e.g. no network / no DB access), `fail` (❌ gap found), `na` (no such surface) |
| `evidence` | string | yes unless `ok`/`na` | `file:line` list, or the exact read-only query and its result |
| `fix` | string | yes when `fail`/`partial` | Concrete diff, SQL policy or config change |

```devsecapp-gaps
[{"item":"rls-missing","status":"fail","evidence":"supabase/migrations/001_init.sql:3 — public.invoices has no ENABLE ROW LEVEL SECURITY","fix":"ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY; CREATE POLICY own_rows ON public.invoices FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);"},
 {"item":"slopsquatting","status":"partial","evidence":"no network: 14 direct dependencies not checked against the registry","fix":"rerun with network or check each name on deps.dev"}]
```
When the same item appears more than once, the worst status wins (`fail` > `partial` > `ok` > `na`) and evidence is concatenated. Missing items render as ⚠️ "não verificado". Each `fail` also becomes a normal finding with id `GAP-NNN`, `category: "gaps"` and the CWE/OWASP id as `rule` (e.g. `CWE-862`, `CWE-284`, `CWE-552`, `CWE-770`, `OWASP-LLM-2026:LLM01`), so it is validated, scored (dimension "BaaS / Abuso / IA", which caps the overall grade like the security dimensions) and exported to SARIF.

## Coverage block (`devsecapp-coverage`)
`security-auditor` and `ai-security-auditor` end with `{"read": ["path"], "skipped": [{"area": "...", "reason": "..."}]}`. The report compares `read` with the project map and lists the sensitive files that nobody read. It is what the agents declare, not a proof.

## Project memory (`.devsecapp/`)
| File | Versioned? | Purpose |
|---|---|---|
| `config.json` | yes | threshold, skipped agents, extra focus areas |
| `accepted.json` | yes | risk-accepted fingerprints with reason, owner, date |
| `baseline.json` | yes | fingerprints seen in the last run (first/last seen) |
| `history.json` | yes | overall and per-dimension grades per run (last 100) |
| `threat-model.md` | yes | current threat model |
| `fixes.json` | yes | fixes proven by `/devsec-fix` (finding, test file, red/green) |
| `secret-guard-ignore` | yes | globs the secret hook skips |
| `stack/` | no (ignores itself) | versions, known vulnerabilities and end of support |
| `map/` | no (ignores itself) | project map, notes and terms (`/devsec`) |
| `handoffs/` | no (gitignore) | notes to continue work in another session (`/devsec`) |
| `runs/<ts>/` | no (gitignore) | raw agent replies, findings, SARIF, report |
