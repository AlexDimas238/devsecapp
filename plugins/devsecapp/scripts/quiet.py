#!/usr/bin/env python3
"""Run a command, keep the whole output in a file and print only what is needed to act.

  quiet.py [--max 4000] -- npm test
  quiet.py -- bash -c 'git log --oneline -50; git grep -n "TODO"'

Short output is printed whole. Long output becomes: result, error lines with their line number, the end, and the
path of the full log. Every cut is announced. The exit code is the command's own.
"""
import argparse
import collections
import contextlib
import datetime
import io
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_files  # noqa: E402

KEEP = 30
ERROR = re.compile(r"(?i)\b(?:errors?|erros?|fail(?:ed|ure|ures|ing|s)?|falhou|falharam|falhas?|exception|traceback|assert\w*|panic|fatal|critical|denied|"
                   r"refused|not ok|unhandled|expected|received|undefined reference)\b|\b\w+(?:Error|Exception)\b|ERR!|[✗✘✕×❌●]")
CLEAN = re.compile(r"(?i)\b(?:0|no|nenhum|nenhuma|sem) (?:errors?|erros?|fail(?:ed|ures?|s|ing)?|falhas?|critical)\b|\b(?:errors?|failures?|failed|erros?|falhas?)\s*[:=]\s*0\b")
# Better to hide too much on the screen: the full log is in the file.
SECRET = [
    (re.compile(r"(?i)(\bauthorization\b[\"']?\s*[:=]\s*).+"), r"\1***"),
    (re.compile(r"(?i)([\w.-]*(?:passw(?:or)?d|passphrase|\bpwd|\bpass|senha|segredo|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key)[\w.-]*[\"']?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"), r"\1***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.+/=~-]{6,}"), r"\1 ***"),
    (re.compile(r"(://[^\s/:]*:)\S+@"), r"\1***@"),
    (re.compile(r"\b(?:sk|pk|rk|whsec)[_-][\w-]{8,}|\bgh[pousr]_\w{16,}|\bgithub_pat_\w{16,}|\bxox[a-z]-[\w-]{8,}|\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\bAIza[\w-]{20,}|"
                r"\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?|\bnpm_\w{20,}|\bglpat-[\w-]{12,}"), "***"),
]
PEM = re.compile(r"-----(BEGIN|END)[A-Z ]*PRIVATE KEY")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def tidy(line):
    line = ANSI.sub("", line.rstrip("\r\n").split("\r")[-1])[:2000]
    for pattern, by in SECRET:
        line = pattern.sub(by, line)
    return line if len(line) <= 300 else line[:300] + " [linha cortada]"


def read_lines(log):
    """Numbered lines, already masked. The body of a private key never comes out."""
    inside = False
    for n, raw in enumerate(iter(lambda: log.readline(100_000), ""), 1):
        mark = PEM.search(raw)
        inside = mark[1] == "BEGIN" if mark else inside
        yield n, "*** chave privada ***" if inside or mark else tidy(raw)


def open_log(root, name):
    folder = os.path.join(root, ".devsecapp", "logs")
    guard = os.path.join(folder, ".gitignore")
    safe_files.check(folder, root)
    try:
        ignored = safe_files.read_text(guard, root) == "*\n"
    except OSError:
        ignored = False
    if not ignored:  # also when the project brought its own: a log must never enter a commit
        safe_files.write_text(guard, root, "*\n")
    old = sorted(f for f in os.listdir(folder) if re.fullmatch(r"\d{8}-\d{6}-\d+-[\w.-]+\.log", f))
    for f in old[:-KEEP + 1]:
        with contextlib.suppress(OSError):  # another run may have removed it
            os.unlink(os.path.join(folder, f))
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(folder, f"{stamp}-{os.getpid()}-{re.sub(r'[^A-Za-z0-9_.-]+', '-', name)[:40] or 'comando'}.log")
    return path, os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)


def main():
    ap = argparse.ArgumentParser(description="DevSecApp: roda um comando e mostra só o necessário")
    ap.add_argument("--max", type=int, default=4000, help="characters printed at most")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not cmd:
        ap.error("falta o comando depois de --")
    limit = max(500, a.max)
    root = safe_files.git_root(os.getcwd())
    try:
        path, fd = open_log(root, os.path.basename(cmd[0]))
    except OSError as e:
        sys.exit(f"Não criei o registro: {e}")
    where = os.path.relpath(path, os.getcwd()).replace(os.sep, "/")
    print(f"registro: {where}", flush=True)  # first, in case someone stops this before the end
    start = time.monotonic()
    first, size, total = [], 0, 0
    errors, tail = collections.deque(maxlen=400), collections.deque(maxlen=15)
    with os.fdopen(fd, "r+b") as raw:
        try:
            code = subprocess.run(cmd, stdout=raw, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL).returncode
        except OSError as e:
            sys.exit(f"Não rodei {cmd[0]}: {e.strerror}")
        code = 128 - code if code < 0 else code
        took = time.monotonic() - start
        raw.seek(0)
        with io.TextIOWrapper(raw, encoding="utf-8", errors="replace") as log:
            for total, line in read_lines(log):
                size += len(line) + 1
                if size <= limit:
                    first.append(line)
                if ERROR.search(CLEAN.sub("", line)):
                    errors.append((total, line))
                tail.append((total, line))
    print(f"{'ok' if code == 0 else f'FALHOU (código {code})'} em {took:.0f}s · {total} linhas")
    if size <= limit:
        if first:
            print("\n".join(first))
        return code
    end = [(n, x) for n, x in tail if x.strip()]
    while end and sum(len(x) + 9 for _, x in end) > limit // 2:
        end.pop(0)
    room = limit - sum(len(x) + 9 for _, x in end)
    shown, seen, picked = {n for n, _ in end}, set(), []
    for n, x in reversed(errors):  # the last ones are usually the cause and the summary
        key = re.sub(r"(?<![\w./-])\d+(?![\w/-])", "#", x)  # times and counts vary; digits in names do not
        if n in shown or key in seen or len(x) + 9 > room:
            continue
        seen.add(key)
        picked.append((n, x))
        room -= len(x) + 9
    if picked:
        print("Linhas com erro:\n" + "\n".join(f"{n}: {x}" for n, x in sorted(picked)))
    print("Final:\n" + "\n".join(f"{n}: {x}" for n, x in end))
    print(f"CORTADO: foram mostradas {len(picked) + len(end)} de {total} linhas. Para o resto, busque no arquivo; não conclua pelo que não apareceu.")
    return code


if __name__ == "__main__":
    sys.exit(main())
