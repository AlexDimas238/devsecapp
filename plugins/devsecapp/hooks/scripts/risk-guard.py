#!/usr/bin/env python3
"""DevSecApp risk guard - local pattern check for risky code. No network, no model, stdlib only.

Two modes:
  (default)  PostToolUse hook: reads the hook JSON on stdin, checks only the text just written
             and exits 2 with a warning, once per file and rule in a session.
  --staged   pre-commit: checks lines added in the git index, so hand-typed code is covered too.
             Prints warnings and exits 0, or 1 with --strict.

Opt-outs: "devsecapp:allow-risk" on the line, DEVSECAPP_RISK_GUARD=off,
or globs in .devsecapp/risk-guard-ignore. Fails open on any internal problem.
"""
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".html")
PY = (".py",)
SQL = (".sql",)
SH = (".sh", ".bash", ".zsh", ".yml", ".yaml")
CODE = JS + PY + (".java", ".kt", ".cs", ".go", ".rb", ".php", ".rs", ".swift", ".dart", ".ex")

# (id, extensions, regex, warning)
RULES = [
    ("sql-concat", CODE,
     r"""(?i)\b(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:f["']|`[^`]*\$\{|["'][^"']*["']\s*(?:\+|%\s*[\w(]))""",
     "SQL montado com texto. Use parâmetros ($1, ?, :nome)."),
    ("code-eval", JS + PY, r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(",
     "Execução de código a partir de texto. Troque por um parser ou uma lista de opções permitidas."),
    ("shell-injection", JS, r"(?:(?<![\w.])|\bchild_process\.|\bcp\.)exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)",
     "Comando de shell com valor variável. Use execFile/spawn com lista de argumentos."),
    ("shell-injection", PY, r"\bshell\s*=\s*True|\bos\.system\s*\(",
     "Comando via shell. Use subprocess.run com lista de argumentos, sem shell."),
    ("html-injection", JS, r"dangerouslySetInnerHTML|\.(?:inner|outer)HTML\s*\+?=(?!=)(?!\s*(?:\"[^\"]*\"|'[^']*'|`[^`$]*`)\s*;?\s*$)|\bdocument\.write\s*\(|\bv-html\s*=|\{@html\s",
     "HTML inserido sem escape. Use textContent ou sanitize antes (ex.: DOMPurify)."),
    ("unsafe-load", PY, r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?!.*Safe)|\bmarshal\.loads?\s*\(",
     "Leitura que pode executar código. Use JSON ou yaml.safe_load."),
    ("tls-off", CODE + SH,
     r"(?i)rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*['\"\]]*\s*[=:]\s*['\"]?0|\bverify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true|\bcurl\b[^\n|;]*\s(?:-k\b|--insecure\b)|StrictHostKeyChecking[= ]no",
     "Verificação de certificado ou host desligada. Corrija o certificado em vez de ignorá-lo."),
    ("weak-crypto", CODE,
     r"(?i)createHash\s*\(\s*['\"](?:md5|sha1)['\"]|hashlib\.(?:md5|sha1)\s*\(|createCipher\s*\(|aes-\d+-ecb",
     "Hash ou cifra fraca; só serve para chave de cache ou identificador. Senhas: argon2id, scrypt ou bcrypt. Dados: AES-GCM."),
    ("weak-random", JS, r"(?i)(?:token|secret|senha|password|otp|session|code|codigo)\w*\s*[=:][^\n;]*Math\.random\s*\(",
     "Math.random não serve para segredo. Use crypto.randomUUID ou crypto.randomBytes."),
    ("jwt-unverified", CODE, r"(?i)algorithms?\s*[=:]\s*\[?\s*['\"]none['\"]|verify_signature['\"]?\s*:\s*False",
     "Token aceito sem conferir a assinatura."),
    ("rls-open", SQL, r"(?i)\bdisable\s+row\s+level\s+security\b|\b(?:using|with\s+check)\s*\(\s*true\s*\)",
     "Tabela aberta. Restrinja a política ao dono ou ao grupo do registro."),
    ("destructive-sql", SQL,
     r"(?i)^\s*(?:drop\s+(?:table|schema|database)|truncate)\b|^\s*delete\s+from\s+[\w.\"]+\s*;",
     "Comando que apaga dados. Confirme backup e plano de volta."),
    ("ci-injection", (".yml", ".yaml"),
     r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|discussion)[\w.]*\.(?:title|body|ref|label)|head_ref)\s*\}\}",
     "Texto de terceiros dentro do workflow. Passe por env: e use entre aspas no script."),
    ("ci-privileged", (".yml", ".yaml"),
     r"""^\s*(?:-\s*)?["']?pull_request_target["']?\s*(?::|$|#)|^\s*["']?on["']?\s*:[^#\n]*\bpull_request_target\b(?!-)|^\s*\[[^\]#\n]*\bpull_request_target\b(?!-)""",
     "Este gatilho dá segredos e permissão de escrita a PRs de fora. Nunca baixe nem execute o código do PR aqui; prefira pull_request."),
    ("ci-env-file", (".yml", ".yaml"),
     r"""\$\{\{\s*(?:github\.event|github\.head_ref|inputs|steps|needs)\b[^\n]*(?:>>|\btee\s+-a)\s*["']?\$\{?(?:env:)?GITHUB_(?:ENV|PATH)\b""",
     "Valor externo gravado no ambiente das próximas etapas. Não grave texto de fora aqui; use uma saída de etapa validada."),
    ("ci-unpinned", (".yml", ".yaml"),
     r"""(?i)^\s*(?:-\s*)?["']?uses["']?\s*:\s*["']?(?!\.|docker:|actions/|github/)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}(?![\w./-]))[\w./-]+""",
     "Ação de terceiros por tag, que pode mudar de conteúdo. Fixe pelo SHA completo do commit, com a versão em comentário."),
]
COMPILED = [(i, ext, re.compile(rx), msg) for i, ext, rx, msg in RULES]
SKIP = ("/node_modules/", "/.git/", "/dist/", "/build/", "/.next/", "/vendor/", "/.devsecapp/")
COMMENT = re.compile(r"^\s*(?://|#(?!!)|--|\*|/\*|<!--)")


def scan(name, lines):
    """lines: iterable of (number, text). Returns [(rule, number, message)], one per rule and line."""
    low, out = name.lower(), []
    for number, text in lines:
        if len(text) > 2000 or "devsecapp:allow-risk" in text or COMMENT.match(text):
            continue
        hit = set()
        for rule, exts, rx, msg in COMPILED:
            if rule not in hit and low.endswith(exts) and rx.search(text):
                hit.add(rule)
                out.append((rule, number, msg))
    return out


def ignored(path, root):
    try:
        rel = os.path.relpath(path, root).replace(os.sep, "/") if os.path.isabs(path) else path
        if any(s in "/" + rel for s in SKIP):  # relative: the project itself may live inside a folder called "build"
            return True
        with open(os.path.join(root, ".devsecapp", "risk-guard-ignore"), encoding="utf-8") as fh:
            globs = [g.strip() for g in fh if g.strip() and not g.startswith("#")]
        return any(fnmatch.fnmatch(rel, g) for g in globs)
    except (OSError, ValueError):
        return False


def written_lines(tool_input, path):
    """Only the text just written, numbered by where it sits in the saved file."""
    if isinstance(tool_input.get("content"), str):
        return list(enumerate(tool_input["content"].splitlines(), 1))
    parts = [tool_input.get("new_string")]
    parts += [e.get("new_string") for e in tool_input.get("edits") or [] if isinstance(e, dict)]
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            saved = fh.read()
    except OSError:
        saved = ""
    out = []
    for part in parts:
        if not isinstance(part, str) or not part:
            continue
        at = saved.find(part)
        first = saved.count("\n", 0, at) + 1 if at >= 0 else 1
        if at > 0:  # include the start of a partially replaced line
            begin = saved.rfind("\n", 0, at) + 1
            part = saved[begin:at] + part
        out += list(enumerate(part.splitlines(), first))
    return out


def new_only(findings, session, path):
    """Warn once per session, file and rule."""
    if not session:
        return findings
    key = hashlib.sha256(str(session).encode()).hexdigest()[:20]
    uid = os.getuid() if hasattr(os, "getuid") else 0
    folder = os.path.join(tempfile.gettempdir(), f"devsecapp-{uid}")
    state = os.path.join(folder, f"risk-{key}.json")
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        try:
            with open(state, encoding="utf-8") as fh:
                seen = set(json.load(fh))
        except (OSError, ValueError, TypeError):
            seen = set()
        fresh = [f for f in findings if f"{path}|{f[0]}" not in seen]
        seen |= {f"{path}|{f[0]}" for f in findings}
        with open(state, "w", encoding="utf-8") as fh:
            json.dump(sorted(seen), fh)
        return fresh
    except OSError:
        return findings


def run_hook():
    data = json.load(sys.stdin)
    tool_input = data.get("tool_input") or {}
    path = tool_input.get("file_path") or ""
    root = os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or os.getcwd()
    if not path or ignored(path, root):
        return 0
    found = new_only(scan(path, written_lines(tool_input, path)), data.get("session_id"), path)
    if not found:
        return 0
    print(f"DevSecApp - código de risco em {path}", file=sys.stderr)
    for rule, number, msg in found[:8]:
        print(f"  - linha {number} [{rule}]: {msg}", file=sys.stderr)
    print("Avalie o contexto: corrija se o valor vier de fora. Se for seguro, explique o motivo "
          "e marque a linha com devsecapp:allow-risk.", file=sys.stderr)
    return 2


def run_staged(strict):
    def git(*args):
        return subprocess.run(["git", *args], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", check=True).stdout
    root = git("rev-parse", "--show-toplevel").strip()
    names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split("\0")
    total = 0
    for name in filter(None, names):
        if ignored(name, root):
            continue
        diff = git("-C", root, "diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--", f":(top,literal){name}")
        lines, number, in_hunk = [], 0, False
        for row in diff.splitlines():
            head = re.match(r"@@ -\S+ \+(\d+)", row)
            if head:
                number, in_hunk = int(head.group(1)), True
            elif in_hunk and row.startswith("+"):
                lines.append((number, row[1:]))
                number += 1
        for rule, at, msg in scan(name, lines):
            print(f"  - {name}:{at} [{rule}] {msg}", file=sys.stderr)
            total += 1
    if total:
        end = "Commit bloqueado." if strict else "É um aviso; o commit continua."
        print(f"DevSecApp: {total} ponto(s) de risco. {end} "
              "Exceção justificada: devsecapp:allow-risk na linha.", file=sys.stderr)
    return 1 if total and strict else 0


def main():
    if os.environ.get("DEVSECAPP_RISK_GUARD", "on").lower() == "off":
        return 0
    try:
        if "--staged" in sys.argv[1:]:
            return run_staged("--strict" in sys.argv[1:])
        return run_hook()
    except Exception:  # a guard must never break the user's work
        return 0


if __name__ == "__main__":
    sys.exit(main())
