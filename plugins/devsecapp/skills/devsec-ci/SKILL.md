---
name: devsec-ci
description: Sets up DevSecApp in GitHub — a workflow that runs the audit on every pull request with Claude Code Action, uploads SARIF to GitHub code scanning so findings appear in the Security tab and inline on the PR, comments the summary, and optionally fails the check on new critical/high findings. Also sets up a local pre-commit secret scan. Use when the user asks to "colocar no CI", "rodar em todo PR", "GitHub Action", "integrar com o GitHub", "aba Security", "SARIF", "pre-commit".
---

# DevSecApp — CI setup

Install DevSecApp into the user's repository CI. Write files only inside the user's repo and only after showing what will be created.

**Plugin root**: `${CLAUDE_PLUGIN_ROOT}` when set; otherwise two directories above this skill's base directory (`$PLUGIN`). Templates are in `$PLUGIN/templates/`.

## Steps
1. **Check the repo**: `git remote get-url origin` must point to GitHub. Note the default branch. If `gh` is available, check whether code scanning is available (public repos, or private with GitHub Advanced Security / Code Security); if it isn't, the workflow still runs and comments, but skip the SARIF upload step and say why.
2. **Make the plugin installable in CI** — Claude Code Action installs plugins from marketplaces given as Git URLs or local paths. Offer two options and let the user pick:
   - **A. Own marketplace repo (recommended for several projects)**: create a repo (e.g. `<user>/devsecapp`) containing the plugin folder and `.claude-plugin/marketplace.json` from `$PLUGIN/templates/marketplace.json`. Workflow inputs: `plugin_marketplaces: https://github.com/<user>/devsecapp.git` and `plugins: devsecapp@devsecapp-marketplace`. Private repo → the action's token needs read access to it.
   - **B. Vendored in the project**: copy the plugin to `.github/devsecapp/devsecapp/` and the marketplace file to `.github/devsecapp/.claude-plugin/marketplace.json` with `"source": "./devsecapp"`. Inputs: `plugin_marketplaces: ./.github/devsecapp` and `plugins: devsecapp@devsecapp-marketplace`.
3. **Write the workflow** from `$PLUGIN/templates/github-workflow.yml` to `.github/workflows/devsecapp.yml`, filling the marketplace/plugin inputs, default branch and fail policy:
   - `fail_on: critical` (default) / `high` / `none` — the gate counts only **new** findings at or above the confidence threshold, so existing debt doesn't block every PR.
4. **Secrets**: tell the user to add `ANTHROPIC_API_KEY` (or `CLAUDE_CODE_OAUTH_TOKEN`) in *Settings → Secrets and variables → Actions*. Never write a key into any file.
5. **Baseline**: recommend committing `.devsecapp/baseline.json`, `accepted.json`, `config.json` and `threat-model.md` from a local `/devsec-audit` run on the default branch first, so PR runs report only what is new. Add `.devsecapp/runs/` to `.gitignore`.
6. **Pre-commit (optional)**: if the project uses Husky or `pre-commit`, copy `$PLUGIN/hooks/scripts/secret-guard.sh` to `.devsecapp/secret-guard.sh` and `$PLUGIN/templates/pre-commit-secrets.sh` to `.devsecapp/pre-commit-secrets.sh`, then call the latter from `.husky/pre-commit` or a `local` hook in `.pre-commit-config.yaml`. It uses `gitleaks git --pre-commit --staged` when installed, otherwise the DevSecApp pattern scan. Ask before adding a dependency.
7. **Explain cost and safety** in two lines: each PR run consumes API tokens (suggest the `--diff --quick` mode the template uses by default, and a full audit on a weekly schedule); the workflow does not run on PRs from forks, so untrusted code never reaches the secret.

## Output
List the files created/changed, the one secret to add, and how to see results (PR comment, *Security → Code scanning*, the `devsecapp-report` artifact).
