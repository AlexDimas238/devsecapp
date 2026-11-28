---
name: devsec-audit
description: Runs a full DevSecApp audit — threat model first, then eight specialist agents in parallel (security, AI/LLM security, LGPD privacy, code review, code health, testing, UX/accessibility), a blind validator that scores every finding 0–100 to cut false positives, project memory with baseline and grade history, and a single prioritized report plus SARIF for GitHub. Use when the user asks to "rodar tudo", "auditar o projeto", "auditoria completa", "revisão completa", "full audit", "check everything", or wants more than one DevSecApp agent at once. For a single dimension, delegate to that one agent instead.
---

# DevSecApp — Full Audit

Orchestrate the DevSecApp agents and merge their output into one de-duplicated, validated, prioritized report. Agents run as isolated subagents so heavy reading stays off the main thread.

## Agents (subagent names)
Plugin agents are namespaced. Use `devsecapp:<name>` as `subagent_type`; if that type is not available, try the bare `<name>`; if neither exists, read `agents/<name>.md` from the plugin root and apply it inline, sequentially.

| Phase | Agent | Dimension |
|---|---|---|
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
- `--quick` — skip `code-analyzer`, `ux-tester`, `system-tester` (security-focused run).
- `--threshold N` — validator confidence cut-off (default 80, or `.devsecapp/config.json`).
- `--no-validate` — skip phase 4 (findings marked unvalidated).
- `--pr` — post the summary as a PR comment with `gh` (only when the user asks).
- `--fix` — after the report, hand the top confirmed findings to `/devsec-fix`.
- `--no-freshness` — skip the version check of phase 0b for this run.

## Phase 0 — Setup and memory
1. Confirm the target in one line and continue (don't block if the user is away).
2. Detect stack and versions (`package.json`, lockfile, framework config). Note the git commit (`git rev-parse --short HEAD`) if any.
3. Create `.devsecapp/` if missing, with `runs/` inside. Read, when present:
   - `config.json` — `{ "threshold": 80, "skip_agents": [], "extra_focus": [] }`
   - `accepted.json` — risk-accepted fingerprints `[{"fingerprint": "...", "reason": "...", "by": "...", "date": "..."}]`
   - `threat-model.md`, `baseline.json`, `history.json`
4. Set `RUN=.devsecapp/runs/<UTC timestamp YYYYMMDD-HHMMSS>` and create `$RUN/agents/`.
5. Suggest adding `.devsecapp/runs/` to `.gitignore` (keep `config.json`, `accepted.json`, `baseline.json`, `history.json`, `threat-model.md` versioned so the team shares them). Ask once; don't edit `.gitignore` without a yes.

## Phase 0b — Versions in effect (approval, never automatic)
Run the `/devsec-freshness` procedure (skill `devsecapp:devsec-freshness`) unless `config.json` has `"freshness_check": "off"` or the user passed `--no-freshness`. It checks the standards, scanners and the project's main frameworks for newer versions, shows how long ago each came out and how often it is released, and asks the user to approve using/updating it or to continue without it. Wait for the answers before phase 1 when the user is present; in CI or when nobody answers, continue with the current versions and list the pending decisions at the top of the report.

Keep the resulting **versions in effect** list and include it in every agent prompt in phases 1–4 ("Use ASVS 5.1.0 — approved by the user; fetch its text from the official source for mappings"). If a dependency update was approved and its branch builds and tests pass, audit that branch; if it failed, audit the current version and say so.

## Phase 1 — Threat model
Run `threat-modeler` first (single agent). Reuse the existing `.devsecapp/threat-model.md` and skip this phase only if it is newer than the last commit touching routes, auth, data models or integrations. Extract its **focus list** for phase 2.

## Phase 2 — Specialists in parallel
Spawn all phase-2 agents in the **same turn**, one Agent call each. Each prompt contains:
- the exact target (paths, diff range or PR) and the stack summary;
- its slice of the focus list and the path of the threat model;
- "Follow your methodology. End with your `devsecapp-findings` JSON block. Skip fingerprints in `.devsecapp/accepted.json`.";
- for `security-auditor` and `ai-security-auditor`: confirmation that the target is the user's own or authorized project.

Respect `config.json` `skip_agents` and `--quick`. Don't skip `ai-security-auditor` or `privacy-auditor` on a guess — they exit fast with "no surface" when there is nothing to check.

Save each agent's full reply verbatim to `$RUN/agents/<agent>.md` (also the threat model's reply).

## Phase 3 — Merge
```bash
python3 "$PLUGIN/scripts/devsec_report.py" extract "$RUN"/agents/*.md --out "$RUN/raw.json"
python3 "$PLUGIN/scripts/devsec_report.py" merge --findings "$RUN/raw.json" --out "$RUN/findings.json"
```
`merge` normalizes paths and severities, fingerprints every finding and de-duplicates the same issue reported by several agents (keeps the highest severity, lists all agents). If Python is unavailable, do the same by hand following `references/finding-schema.md`.

If an agent's block is missing or invalid JSON, re-ask that agent once for only the block.

## Phase 4 — Blind validation (unless `--no-validate`)
1. From `$RUN/findings.json`, strip the reasoning fields so the validator sees only `id, category, severity, title, file, line, end_line, rule, refs, failure_scenario`.
2. Split into batches of at most 15 and spawn one `finding-validator` per batch **in parallel**. Do not include any agent's report text in these prompts.
3. Save replies to `$RUN/agents/validator-<n>.md`, then:
```bash
python3 "$PLUGIN/scripts/devsec_report.py" extract "$RUN"/agents/validator-*.md --out /dev/null --validation-out "$RUN/validation.json"
python3 "$PLUGIN/scripts/devsec_report.py" merge --findings "$RUN/raw.json" --validation "$RUN/validation.json" --threshold <T> --out "$RUN/findings.json"
```
Findings ≥ threshold go to the main report; 50–(T−1) go to "precisa de revisão humana"; < 50 are listed as refuted (collapsed), never silently dropped.

## Phase 5 — Baseline, grade, SARIF, report
```bash
P="$PLUGIN/scripts/devsec_report.py"
python3 "$P" baseline --findings "$RUN/findings.json" --dir .devsecapp --update --summary-out "$RUN/baseline-summary.json"
python3 "$P" score --findings "$RUN/findings.json" --dir .devsecapp --agents <comma list of agents that ran> --threshold <T> --out "$RUN/score.json"
python3 "$P" sarif --findings "$RUN/findings.json" --threshold <T> --out "$RUN/results.sarif"
python3 "$P" report --findings "$RUN/findings.json" --score "$RUN/score.json" --baseline-summary "$RUN/baseline-summary.json" --target "<name>" --threshold <T> --out "$RUN/report.md"
```
Then prepend to `report.md` the **versions in effect** (with any version the user chose not to adopt and how long it has been available, from `$RUN/freshness.md`) and an **executive summary you write**: overall health in 1–2 lines, the top 3 things to fix first, the recommended order of work, and anything an agent could not verify (missing tools, no dev server, no authorized host for DAST). Append the threat-model diagram.

Grading rules (implemented in the script): each dimension starts at 100 and loses 25/10/4/1 per open critical/high/medium/low finding at or above the threshold; A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, E below. The overall grade is capped by the weakest security dimension, by D when any critical is open and by C when any high is open.

## Phase 6 — Deliver
In chat, keep it tight:
- `Nota geral: <grade> (antes: <previous>)` · new / known / fixed counts;
- the top findings table (≤ 10 rows);
- where the full report, SARIF and threat model were saved;
- one next step: `/devsec-fix` for the top confirmed findings, or `/devsec-ci` to add the pre-commit secret scan and upload the SARIF to GitHub code scanning (local, no API key).

If the user wants the report as a shareable document, offer it in one line. With `--pr`, post `$RUN/report.md` (truncate to the summary + table if over 60k chars) using `gh pr comment <n> --body-file`. With `--fix`, invoke `/devsec-fix` on findings with verdict `confirmed`, highest severity first.

To accept a risk the user chooses not to fix, append its fingerprint with a reason to `.devsecapp/accepted.json` — only when the user says so.

## Token note
A full run uses more tokens than one agent but keeps the main conversation lean. Suggest `--quick` or `--diff` for routine runs and the full audit before releases.
