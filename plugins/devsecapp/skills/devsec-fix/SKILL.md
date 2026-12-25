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
- Load each finding's full JSON. If no run exists, use the bug the user described; if there is none, run `/devsec-audit --quick` first.

## Safety rules
- Work on a branch: if the working tree is on the default branch, create `devsecapp/fix-<id>`. Then follow `$PLUGIN/references/git-policy.md`: on the work branch, commit, push and open or update the PR after the fix is proven; never commit on the main branch; never merge without a yes.
- If `.devsecapp/config.json` has `"coding_mode": "guide"`, do not edit source files: give the exact change and its explanation, wait for the user to type it, then verify it. Tests may still be written by `system-tester` if the user agrees.
- Keep each fix minimal and scoped to its finding. No drive-by refactors.
- Regression tests assert the **secure/correct behavior**; they never contain exploit payloads beyond the minimum input needed to exercise the path.
- Changes to auth flows, database migrations, dependency major upgrades or public API contracts are significant decisions: follow `$PLUGIN/references/decisions.md`, with a challenge by a second agent. Migrations are written and tested on a local database only; running them elsewhere is reserved to the user. With `autonomy: ask`, show the plan and wait.

## Team
Follow `$PLUGIN/references/team.md`. Findings in **different files** can go in parallel: ask `system-tester` for all the failing tests in one wave, then apply the fixes, then verify. Findings that share a file go in sequence. Models: sonnet for the tests and the fixes; opus only when the fix alters the rule itself of login, permission, payment, encryption or tenant isolation; `scout` reruns suites and scanners. The one who fixes is never the one who verifies.

## Per finding
1. **Red** — with one `system-tester` for all the findings of this run, not one per finding, in *Mode B (regression proof)* with the finding JSON. It writes one test named after the id, tags it `// devsecapp: <fingerprint>`, runs it and returns a `devsecapp-proof` block.
   - `red: true` → continue.
   - `red: false` → the bug may not exist or the test misses the path. Ask the tester for one retry targeting the exact `file:line`; if still green, mark the finding `not-reproduced`, suggest adding it to `accepted.json` only if the user agrees, and move on.
   - Harness missing → set up the minimal native harness for that ecosystem (see `skills/devsec-audit/references/stack-matrix.md`: Vitest for Vite/Next or Jest if present, pytest, JUnit 5, xUnit, `go test`, `cargo test`, PHPUnit/Pest, RSpec, ExUnit, `flutter test`, XCTest, bats; pgTAP or a client test against a local `supabase start` for RLS) only after telling the user; otherwise fall back to a scanner-based proof (step 4) and say the proof is weaker.
2. **Fix** — apply the fix described in the finding, adjusted to the real code:
   - `security` / `review` / `code-health` → `security-auditor` or `code-reviewer` style fix (you may apply it directly);
   - `ai-security` → follow `ai-security-auditor` controls: deterministic checks in tool handlers, output encoding, allowlists, rate limits — not prompt wording;
   - `privacy` → remove/mask the data, add retention or consent gates;
   - `gaps` → RLS: migration that enables RLS and adds `auth.uid()` policies with `WITH CHECK` (it is a migration: write and test it locally, never run it elsewhere); storage: make the bucket private + signed URLs + per-user path policy; rate limit: the ecosystem's limiter from the matrix; slopsquatting: remove or replace the package and regenerate the lockfile;
   - `a11y` / `ux` → markup/ARIA/CSS fixes.
3. **Green** — ask `system-tester` to rerun the new test and the full suite. Require `green: true` and `suite_ok: true`. If the suite breaks, fix or revert this finding's change before moving on.
4. **Re-scan** — rerun the tool that produced the finding when there was one (semgrep rule, `gitleaks`, axe, shellcheck, tflint/kube-linter/cfn-lint/hadolint, the RLS query on a local DB) and confirm the finding is gone. For dependency findings, update with the ecosystem's native command and prove it with its scanner plus the resolved version: `npm install <pkg>@<v>` + `npm audit` / `npm ls <pkg>`; `pip install -U` or `uv lock --upgrade-package` + `pip-audit`; Maven/Gradle version bump + `dependency-check`; `dotnet add package <id> --version <v>` + `dotnet list package --vulnerable`; `go get <mod>@<v> && go mod tidy` + `govulncheck`; `cargo update -p <crate>` + `cargo audit`; `composer update <pkg>` + `composer audit`; `bundle update <gem>` + `bundler-audit`; `dart pub upgrade <pkg>`; `mix deps.update <pkg>` + `mix deps.audit`. Always finish with `osv-scanner` on the lockfile.
5. **Variants** — grep for the same pattern elsewhere; list variants found and offer to fix them in the same way.
6. **Record** — append to `.devsecapp/fixes.json`:
   `{"finding_id","fingerprint","title","test_file","red":true,"green":true,"suite_ok":true,"scanner_recheck":"semgrep: clean","files_changed":[...],"date":"<UTC>"}`

## Output
Summary table in chat:

| Finding | Test | Red | Green | Suite | Re-scan |
|---|---|---|---|---|---|
| SEC-001 Missing authZ on DELETE | `tests/regression/sec-001.test.ts` | ✅ | ✅ | ✅ | semgrep clean |

Then the combined diff (or file list if large), what was not fixed and why, and the next step: run `/devsec-audit --diff` to confirm the grade moved, plus the branch and PR link when there is one.
