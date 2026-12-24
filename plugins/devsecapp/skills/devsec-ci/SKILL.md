---
name: devsec-ci
description: Sets up two free, local-first integrations — a pre-commit hook that blocks leaked secrets and warns about risky code (hand-typed code included), and SARIF output from DevSecApp audits that can be uploaded to GitHub code scanning (Security tab). Runs no Claude in CI, uses no API key and incurs no charges. Use when the user asks to "colocar pre-commit", "bloquear segredos no commit", "SARIF", "aba Security", "code scanning", "integrar com o GitHub".
---

# DevSecApp — Pre-commit e SARIF

Two optional pieces. Neither uses an API key, neither calls Claude from CI, and neither generates any charge. The audit always runs locally, in the user's own Claude Code session; CI (if used) only uploads a file that already exists.

Write files only inside the user's repo and only after showing what will be created.

**Plugin root**: `${CLAUDE_PLUGIN_ROOT}` when set; otherwise two directories above this skill's base directory (`$PLUGIN`). Templates are in `$PLUGIN/templates/`.

## A. Pre-commit check
Edit hooks only see what the assistant writes. This check covers everything that is committed, including code the user types.

1. Confirm the project is a git repo and see whether it uses Husky (`.husky/`) or `pre-commit` (`.pre-commit-config.yaml`). If neither, offer a plain `.git/hooks/pre-commit` that calls the script.
2. Copy `$PLUGIN/hooks/scripts/secret-guard.sh` to `.devsecapp/secret-guard.sh`, `$PLUGIN/hooks/scripts/risk-guard.py` to `.devsecapp/risk-guard.py` and `$PLUGIN/templates/pre-commit-secrets.sh` to `.devsecapp/pre-commit-secrets.sh`.
3. Call `bash .devsecapp/pre-commit-secrets.sh` from `.husky/pre-commit`, from a `local` hook (`language: system`, `pass_filenames: false`) in `.pre-commit-config.yaml`, or from `.git/hooks/pre-commit` (then `chmod +x`).
4. It uses `gitleaks git --pre-commit --staged --redact --no-banner` when gitleaks is installed (falling back to `gitleaks protect --staged --redact --no-banner` if that form is unsupported), otherwise the DevSecApp pattern scan on staged files. Ask before installing any dependency. False positives: mark the line with `devsecapp:allow-secret`.
5. Test it: stage a file with a fake key (e.g. `AKIA` followed by 16 uppercase letters/digits), confirm the commit is blocked, then unstage and delete the file.
6. The risk check (SQL built from text, shell with variables, unescaped HTML, TLS verification off, weak crypto, open RLS, destructive SQL, workflow injection) only warns. Offer `DEVSECAPP_RISK_STRICT=1` to users who want it to block. Justified exception: `devsecapp:allow-risk` on the line, or a glob in `.devsecapp/risk-guard-ignore`.

## B. SARIF and GitHub code scanning
`/devsec-audit` already writes SARIF to `.devsecapp/runs/<ts>/results.sarif`, using:
```bash
python3 "$PLUGIN/scripts/devsec_report.py" sarif --findings .devsecapp/runs/<ts>/findings.json --threshold 80 --out .devsecapp/runs/<ts>/results.sarif
```
Options: `--findings` (required), `--threshold` (minimum confidence, default 80), `--out` (default stdout). Refuted findings are never included.

1. **View locally**: SARIF opens in VS Code (SARIF Viewer extension) or any SARIF viewer. No upload needed.
2. **Upload to GitHub (optional)**: GitHub code scanning is free for public repos; private repos need GitHub Code Security. Confirm with the user that code scanning is available for the repo; if not, stop at step 1.
3. This publishes the list of open flaws to everyone who can read the repository. Check its visibility first: in a **public** repository do not commit it, use step 1. In a private one, after an explicit yes, copy the latest SARIF to `.devsecapp/results.sarif` and commit it. Do not commit the whole `runs/` folder (suggest `.devsecapp/runs/` in `.gitignore`).
4. Copy `$PLUGIN/templates/sarif-upload.yml` to `.github/workflows/devsecapp-sarif.yml`. On each push that changes `.devsecapp/results.sarif`, it only uploads that file with `github/codeql-action/upload-sarif` (permissions `security-events: write` and `contents: read`). It does not run any audit or call Claude.

Tell the user: to refresh the Security tab, run `/devsec-audit` locally, copy the new `results.sarif` over `.devsecapp/results.sarif` and commit. Findings appear in *Security → Code scanning*.

## Output
List the files created/changed and how to see the results. State plainly that no API key, secret or paid service is involved.
