#!/usr/bin/env bash
# DevSecApp pre-commit secret scan. Install with Husky (.husky/pre-commit) or pre-commit (local hook).
# Uses gitleaks when installed; otherwise runs DevSecApp's secret-guard on each staged file.
# Copy secret-guard.sh to .devsecapp/secret-guard.sh next to this script's caller.
set -u
root="$(git rev-parse --show-toplevel)"

# Risky code in the lines being committed: warns, and blocks only with DEVSECAPP_RISK_STRICT=1.
risk="$root/.devsecapp/risk-guard.py"
if [ -f "$risk" ] && command -v python3 >/dev/null 2>&1; then
  if [ "${DEVSECAPP_RISK_STRICT:-0}" = "1" ]; then
    python3 "$risk" --staged --strict || exit 1
  else
    python3 "$risk" --staged
  fi
fi

if command -v gitleaks >/dev/null 2>&1; then
  if gitleaks git --help >/dev/null 2>&1; then # older versions do not have the "git" command
    gitleaks git --pre-commit --staged --redact --no-banner "$root" && exit 0
    echo "DevSecApp: gitleaks encontrou segredos ou falhou. Commit bloqueado." >&2
    exit 1
  fi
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
# Scan what is being committed (the index), not the working copy, which may already be different.
tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/.devsecapp"
[ -f "$root/.devsecapp/secret-guard-ignore" ] && cp "$root/.devsecapp/secret-guard-ignore" "$tmp/.devsecapp/"
while IFS= read -r -d '' f; do
  case "$(basename "$f")" in
    .env.example|.env.sample|.env.template) ;;
    .env|.env.*) echo "DevSecApp: $f guarda segredos e não deve entrar no commit. Adicione ao .gitignore." >&2; status=1; continue ;;
  esac
  safe="$(printf '%s' "$f" | tr '"\\\n' '___')"
  mkdir -p "$tmp/$(dirname "$safe")"
  git show ":$f" >"$tmp/$safe" 2>/dev/null || continue
  out="$(printf '{"tool_input":{"file_path":"%s"}}' "$tmp/$safe" | CLAUDE_PROJECT_DIR="$tmp" bash "$guard" 2>&1)" || {
    status=1
    printf '%s\n' "${out//"$tmp/"/}" >&2
  }
done < <(cd "$root" && git diff --cached --name-only --diff-filter=ACMR -z)
[ "$status" -ne 0 ] && echo "DevSecApp: commit bloqueado — remova os segredos acima ou marque falsos positivos com devsecapp:allow-secret." >&2
exit $status
