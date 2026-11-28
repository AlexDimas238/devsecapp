---
name: devsec-fix
description: Fixes DevSecApp findings with proof — for each finding it writes a regression test that fails before the fix (red), applies the minimal fix, and shows the same test passing plus the full suite still green, then re-runs the scanner that found it. Use when the user asks to "corrigir os achados", "aplica a correção", "prova que foi corrigido", "fix the findings", "/devsec-fix SEC-001", or right after /devsec-audit with --fix.
---

# DevSecApp — Prove-and-fix

Turn findings into **verified** fixes. Nothing is reported as fixed unless a test went red → green.

**Plugin root**: `${CLAUDE_PLUGIN_ROOT}` when set; otherwise two directories above this skill's base directory (`$PLUGIN`). Subagents: use `devsecapp:<name>`, falling back to `<name>`.

## Inputs
- Finding ids (`SEC-001 AI-002`), fingerprints, or "os top N" from the latest `.devsecapp/runs/*/findings.json`.
- Default when nothing is named: every `confirmed` finding with severity critical or high from the latest run, highest first, max 5 per invocation.
- Load each finding's full JSON. If no run exists, ask the user to run `/devsec-audit` first or to describe the bug.

## Safety rules
- Work on a branch: if the working tree is on the default branch, create `devsecapp/fix-<id>` (ask first if the tree has uncommitted changes). Never commit, push or open a PR unless the user asks.
- Keep each fix minimal and scoped to its finding. No drive-by refactors.
- Regression tests assert the **secure/correct behavior**; they never contain exploit payloads beyond the minimum input needed to exercise the path.
- Stop and ask before any change to auth flows, database migrations, dependency major upgrades or public API contracts — show the plan and wait.

## Per finding
1. **Red** — spawn `system-tester` in *Mode B (regression proof)* with the finding JSON. It writes one test named after the id, tags it `// devsecapp: <fingerprint>`, runs it and returns a `devsecapp-proof` block.
   - `red: true` → continue.
   - `red: false` → the bug may not exist or the test misses the path. Ask the tester for one retry targeting the exact `file:line`; if still green, mark the finding `not-reproduced`, suggest adding it to `accepted.json` only if the user agrees, and move on.
   - Harness missing → set up the minimal harness that matches the stack (Vitest for Vite/Next, Jest if already present) only after telling the user; otherwise fall back to a scanner-based proof (step 4) and say the proof is weaker.
2. **Fix** — apply the fix described in the finding, adjusted to the real code:
   - `security` / `review` / `code-health` → `security-auditor` or `code-reviewer` style fix (you may apply it directly);
   - `ai-security` → follow `ai-security-auditor` controls: deterministic checks in tool handlers, output encoding, allowlists, rate limits — not prompt wording;
   - `privacy` → remove/mask the data, add retention or consent gates;
   - `a11y` / `ux` → markup/ARIA/CSS fixes.
3. **Green** — ask `system-tester` to rerun the new test and the full suite. Require `green: true` and `suite_ok: true`. If the suite breaks, fix or revert this finding's change before moving on.
4. **Re-scan** — rerun the tool that produced the finding when there was one (semgrep rule, `npm audit`, `gitleaks`, axe) and confirm the finding is gone. For dependency findings, the proof is the scanner plus `npm ls <pkg>` showing the patched version.
5. **Variants** — grep for the same pattern elsewhere; list variants found and offer to fix them in the same way.
6. **Record** — append to `.devsecapp/fixes.json`:
   `{"finding_id","fingerprint","title","test_file","red":true,"green":true,"suite_ok":true,"scanner_recheck":"semgrep: clean","files_changed":[...],"date":"<UTC>"}`

## Output
Summary table in chat:

| Finding | Test | Red | Green | Suite | Re-scan |
|---|---|---|---|---|---|
| SEC-001 Missing authZ on DELETE | `tests/regression/sec-001.test.ts` | ✅ | ✅ | ✅ | semgrep clean |

Then the combined diff (or file list if large), what was not fixed and why, and the next step: run `/devsec-audit --diff` to confirm the grade moved, then commit when the user is happy.
