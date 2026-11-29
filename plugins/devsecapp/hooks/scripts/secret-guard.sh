#!/usr/bin/env bash
# DevSecApp secret guard — PostToolUse hook for Write/Edit/MultiEdit.
# Reads the hook JSON on stdin, scans the touched file for credentials and,
# if it finds any, exits 2 so Claude sees the (redacted) warning and fixes it.
# Never prints a full secret. Fails open (exit 0) on any internal problem.
#
# Opt-outs:
#   - a line containing "devsecapp:allow-secret" is ignored
#   - DEVSECAPP_SECRET_GUARD=off disables the hook
#   - paths listed (one glob per line) in .devsecapp/secret-guard-ignore are skipped
set -u

[ "${DEVSECAPP_SECRET_GUARD:-on}" = "off" ] && exit 0

input="$(cat 2>/dev/null || true)"
[ -z "$input" ] && exit 0

# Extract tool_input.file_path without requiring jq.
file="$(printf '%s' "$input" | tr -d '\n' | sed -n 's/.*"file_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
[ -z "$file" ] && exit 0
file="${file//\\\\/\\}"
[ -f "$file" ] || exit 0

# Skip binaries, very large files and the plugin's own state folder.
case "$file" in
  */.devsecapp/*|*.png|*.jpg|*.jpeg|*.gif|*.webp|*.ico|*.pdf|*.zip|*.lock|*/package-lock.json|*/pnpm-lock.yaml) exit 0 ;;
esac
size=$(wc -c <"$file" 2>/dev/null || echo 0)
[ "$size" -gt 2000000 ] && exit 0
if command -v grep >/dev/null && ! grep -Iq . "$file" 2>/dev/null; then exit 0; fi

project_root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
ignore_file="$project_root/.devsecapp/secret-guard-ignore"
if [ -f "$ignore_file" ]; then
  rel="${file#"$project_root"/}"
  while IFS= read -r glob; do
    [ -z "$glob" ] && continue
    case "$glob" in \#*) continue ;; esac
    # shellcheck disable=SC2254
    case "$rel" in $glob) exit 0 ;; esac
  done <"$ignore_file"
fi

base="$(basename "$file")"
findings=""

redact() { # keep first 4 chars of the match, mask the rest
  sed -E 's/([A-Za-z0-9_\-]{4})[A-Za-z0-9_\/+=\-]{6,}/\1****/g' | cut -c1-160
}

add() { findings="${findings}  - ${1}"$'\n'; }

# Writing real values into an ignored .env file is legitimate; warn only if it is NOT git-ignored.
case "$base" in
  .env|.env.*)
    case "$base" in .env.example|.env.sample|.env.template) ;; *)
      if command -v git >/dev/null && git -C "$(dirname "$file")" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        if ! git -C "$(dirname "$file")" check-ignore -q "$file"; then
          add "$base não está no .gitignore — esse arquivo de segredos pode ser commitado. Adicione-o ao .gitignore."
        fi
      fi
      [ -n "$findings" ] && { printf 'DevSecApp secret guard — %s\n%s' "$file" "$findings" >&2; exit 2; }
      exit 0 ;;
    esac ;;
esac

# 1) gitleaks, when installed (most accurate).
if command -v gitleaks >/dev/null 2>&1; then
  tmp="$(mktemp 2>/dev/null || echo /tmp/devsecapp-gl.$$)"
  gitleaks dir "$file" --no-banner --redact --report-format json --report-path "$tmp" --exit-code 1 >/dev/null 2>&1
  rc=$?
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then  # older gitleaks without the "dir" command
    gitleaks detect --no-git --source "$file" --no-banner --redact --report-format json --report-path "$tmp" --exit-code 1 >/dev/null 2>&1
  fi
  if [ -s "$tmp" ] && grep -q '"RuleID"' "$tmp" 2>/dev/null; then
    while IFS= read -r rule; do add "gitleaks: $rule"; done < <(grep -o '"RuleID": *"[^"]*"' "$tmp" | sed 's/.*: *"\(.*\)"/\1/' | sort | uniq -c | sed 's/^ *//')
  fi
  rm -f "$tmp"
fi

# 2) Built-in patterns (always run; cheap).
patterns=(
  'Chave de acesso AWS|AKIA[0-9A-Z]{16}'
  'Token do GitHub|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}'
  'Chave da API Anthropic|sk-ant-[A-Za-z0-9_\-]{20,}'
  'Chave da API OpenAI|sk-(proj-|svcacct-)?[A-Za-z0-9_\-]{32,}'
  'Chave live do Stripe|(sk|rk)_live_[A-Za-z0-9]{20,}'
  'Token do Slack|xox[abprs]-[A-Za-z0-9\-]{10,}'
  'Chave de API Google|AIza[0-9A-Za-z_\-]{35}'
  'Chave privada|-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'
  'Access token do Mercado Pago|APP_USR-[0-9]{10,}-[0-9]{6}-[a-f0-9]{32}-[0-9]{6,}'
  'Segredo exposto no cliente (prefixo público)|(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN)[A-Z0-9_]*[[:space:]]*[=:][[:space:]]*["'"'"']?[^"'"'"'[:space:]]{8,}'
  'Senha/segredo fixo no código|(password|passwd|senha|secret|api_?key)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"'$\{<]{8,}["'"'"']'
)
seen=""
for entry in "${patterns[@]}"; do
  name="${entry%%|*}"; rx="${entry#*|}"
  hits="$(grep -nEi -- "$rx" "$file" 2>/dev/null | grep -v 'devsecapp:allow-secret' | grep -viE 'example|placeholder|your[_-]|xxxx|changeme|<[a-z_]+>|process\.env|import\.meta\.env|os\.environ|getenv|System\.getenv|ENV\[|Environment\.GetEnvironmentVariable|env::var|Deno\.env|Bun\.env' | head -n 3)"
  [ -z "$hits" ] && continue
  while IFS= read -r h; do
    ln="${h%%:*}"
    case " $seen " in *" $ln "*) continue ;; esac
    seen="$seen $ln"
    add "$name na linha $ln: $(printf '%s' "${h#*:}" | redact | sed 's/^[[:space:]]*//')"
  done <<<"$hits"
done

# Leitura de service_role por prefixo público
pub_rx='(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)[A-Z0-9_]*SERVICE_ROLE|--dart-define(-from-file)?[= ][A-Z0-9_]*SERVICE_ROLE'
hits="$(grep -nE -- "$pub_rx" "$file" 2>/dev/null | grep -v 'devsecapp:allow-secret' | head -n 3)"
if [ -n "$hits" ]; then
  while IFS= read -r h; do
    ln="${h%%:*}"
    case " $seen " in *" $ln "*) continue ;; esac
    seen="$seen $ln"
    add "Chave service_role em variável pública (vai para o cliente) na linha $ln: $(printf '%s' "${h#*:}" | redact | sed 's/^[[:space:]]*//')"
  done <<<"$hits"
fi

if [ -n "$findings" ]; then
  {
    printf 'DevSecApp secret guard — possível segredo em %s\n' "$file"
    printf '%s' "$findings"
    printf 'Mova o valor para uma variável de ambiente lida no servidor (process.env.X, os.environ, System.getenv, ENV[...], Environment.GetEnvironmentVariable) em um .env que esteja no .gitignore, nunca com prefixo público, e troque a chave se ela já foi exposta.\n'
    printf 'Se for falso positivo, adicione o comentário "devsecapp:allow-secret" na linha.\n'
  } >&2
  exit 2
fi
exit 0
