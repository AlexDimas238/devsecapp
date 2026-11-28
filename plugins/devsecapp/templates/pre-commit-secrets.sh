#!/usr/bin/env bash
# DevSecApp pre-commit secret scan. Install with Husky (.husky/pre-commit) or pre-commit (local hook).
# Uses gitleaks when installed; otherwise runs DevSecApp's secret-guard on each staged file.
# /devsec-ci copies secret-guard.sh to .devsecapp/secret-guard.sh next to this script's caller.
set -u
root="$(git rev-parse --show-toplevel)"

if command -v gitleaks >/dev/null 2>&1; then
  gitleaks git --pre-commit --staged --redact --no-banner "$root" 2>/dev/null && exit 0
  rc=$?
  if [ "$rc" -eq 1 ]; then echo "DevSecApp: gitleaks encontrou segredos nos arquivos staged. Commit bloqueado." >&2; exit 1; fi
  if gitleaks protect --staged --redact --no-banner; then
    exit 0
  else
    echo "DevSecApp: commit bloqueado por gitleaks." >&2
    exit 1
  fi
fi

guard="$root/.devsecapp/secret-guard.sh"
[ -f "$guard" ] || { echo "DevSecApp: gitleaks e secret-guard ausentes; pulando a checagem." >&2; exit 0; }
status=0
while IFS= read -r -d '' f; do
  [ -f "$root/$f" ] || continue
  printf '{"tool_input":{"file_path":"%s"}}' "$root/$f" | CLAUDE_PROJECT_DIR="$root" bash "$guard" || status=1
done < <(git diff --cached --name-only --diff-filter=ACM -z)
[ "$status" -ne 0 ] && echo "DevSecApp: commit bloqueado — remova os segredos acima ou marque falsos positivos com devsecapp:allow-secret." >&2
exit $status
