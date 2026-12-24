#!/usr/bin/env python3
"""DevSecApp project map: read the project once, then look things up.

Builds a local index in .devsecapp/map/ with symbols, imports, routes, tables, environment variable
names, document headings, and notes and terms written by the assistant. Later runs re-read only the
files that changed. Stdlib only, no network. Values of environment variables are never stored.

  build [--full]            create or refresh the map
  find <words> [-n 12]      where something is: path:first-last lines
  show <file>               symbols, notes and links of one file, without opening it
  deps <file>               what the file uses
  impact <file>             what may break if the file changes (direct and indirect)
  note <file> <text>        one-line purpose of a file
  term <name> <text> [--at <path>...]   dictionary entry
  todo [-n 20]              important files whose note is missing or outdated
  hint                      one-line reminder for the session start hook
"""
import argparse
import ast
import bisect
import contextlib
import datetime
import hashlib
import json
import os
import posixpath
import re
import sys
import unicodedata
import warnings

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_files  # noqa: E402

FORMAT = 2
MAX_BYTES = 1_000_000
MAX_LINE = 600  # longer lines are generated or minified code; only their start is analysed
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "out", ".next", ".nuxt", ".venv", "venv",
             "__pycache__", "coverage", "target", ".devsecapp", ".turbo", ".cache", "Pods", ".gradle"}
SKIP_FILES = re.compile(r"(?i)(^\.env(\..*)?$|\.min\.(js|css)$|\.map$|\.lock$|^package-lock\.json$|^pnpm-lock\.yaml$"
                        r"|^go\.sum$|\.snap$|\.(pem|key|p12|pfx|keystore)$|^id_(rsa|ed25519|ecdsa)|^credentials)")
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"}
TEXT = JS | {".py", ".sql", ".html", ".css", ".scss", ".md", ".mdx", ".json", ".yml", ".yaml", ".toml", ".sh",
             ".bash", ".go", ".java", ".kt", ".cs", ".rb", ".php", ".rs", ".swift", ".dart", ".ex", ".exs", ".c",
             ".h", ".cpp", ".hpp", ".prisma", ".graphql", ".tf"}
NAMED = {"Dockerfile", "Makefile", "Procfile"}

P = r"^(?P<i>[ \t]*)"
JS_RULES = [
    ("function", P + r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(?P<n>[\w$]+)"),
    ("class", P + r"(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(?P<n>[\w$]+)"),
    ("type", P + r"(?:export\s+)?(?:declare\s+)?(?:interface|type|enum|const\s+enum)\s+(?P<n>[\w$]+)\s*[<={\s]"),
    ("function", P + r"(?:export\s+)?(?:const|let|var)\s+(?P<n>[\w$]+)\s*(?::[^=\n]+)?=\s*(?:async\s*)?(?:function\b|\([^\n]*?\)\s*(?::[^=\n]+)?=>|\([^)\n]*$|[\w$]+\s*=>)"),
    ("const", P + r"export\s+(?:const|let|var)\s+(?P<n>[\w$]+)"),
    ("method", r"^(?P<i>[ \t]+)(?:(?:public|private|protected|static|async|override|readonly)\s+)*(?P<n>#?[\w$]+)\s*\([^\n;]*\)\s*(?::[^{\n]+)?\{\s*$"),
]
GENERIC = {
    ".go": [("function", P + r"func\s+(?:\([^)]*\)\s*)?(?P<n>\w+)"), ("type", P + r"type\s+(?P<n>\w+)\s")],
    ".rs": [("function", P + r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?P<n>\w+)"),
            ("type", P + r"(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+(?P<n>\w+)")],
    ".rb": [("function", P + r"def\s+(?P<n>[\w.?!]+)"), ("class", P + r"(?:class|module)\s+(?P<n>[\w:]+)")],
    ".php": [("function", P + r"(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+(?P<n>\w+)"),
             ("class", P + r"(?:final\s+|abstract\s+)?(?:class|interface|trait)\s+(?P<n>\w+)")],
    ".swift": [("function", P + r"(?:\w+\s+)*func\s+(?P<n>\w+)"),
               ("class", P + r"(?:\w+\s+)*(?:class|struct|enum|protocol|actor)\s+(?P<n>\w+)")],
    ".sh": [("function", P + r"(?:function\s+)?(?P<n>[\w-]+)\s*\(\)\s*\{")],
    ".ex": [("function", P + r"defp?\s+(?P<n>\w+[?!]?)"), ("class", P + r"defmodule\s+(?P<n>[\w.]+)")],
    ".prisma": [("table", P + r"model\s+(?P<n>\w+)"), ("type", P + r"enum\s+(?P<n>\w+)")],
}
OO = [("class", P + r"(?:[\w@()\"]+\s+)*(?:class|interface|enum|record|struct|object|mixin)\s+(?P<n>\w+)"),
      ("function", P + r"(?:(?:suspend|override|public|private|internal|open|inline)\s+)*fun\s+(?:<[^>]+>\s*)?(?P<n>[\w.]+)\s*\("),
      ("method", r"^(?P<i>[ \t]+)(?:(?:public|private|protected|static|final|async|override|virtual|abstract)\s+)+(?:[\w<>\[\],.?]+\s+){1,6}(?P<n>\w+)\s*\(")]
for _ext in (".java", ".kt", ".cs", ".dart"):
    GENERIC[_ext] = OO
GENERIC[".bash"], GENERIC[".exs"] = GENERIC[".sh"], GENERIC[".ex"]
SQL_NAME = r"(?:if\s+(?:not\s+)?exists\s+)?(?P<n>(?:[\w\"]+\.)?[\w\"]+)"
SQL_RULES = [(k, P + r"create\s+(?:or\s+replace\s+)?" + pre + r"\s+" + SQL_NAME) for k, pre in (
    ("table", r"(?:unlogged\s+)?table"), ("view", r"(?:materialized\s+)?view"),
    ("function", r"(?:function|procedure)"), ("type", r"type"))]


def _compile(rules, flags=0):
    return [(k, re.compile(rx, re.M | flags)) for k, rx in rules]


JS_RX, SQL_RX = _compile(JS_RULES), _compile(SQL_RULES, re.I)
PY_RX = _compile([("function", P + r"(?:async\s+)?def\s+(?P<n>\w+)"), ("class", P + r"class\s+(?P<n>\w+)")])
GEN_RX = {e: _compile(r) for e, r in GENERIC.items()}
KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "function", "else", "do", "with", "await", "new"}
JS_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']([^"'\n]+)["']""")
HTML_LINK = re.compile(r"""<(?:script|link|a|iframe|form)\b[^>\n]{0,400}?\b(?:src|href|action)\s*=\s*["']([^"'#?\n]+)""", re.I)
JS_ROUTE = re.compile(r"""\b(?:app|router|server|fastify)\.(get|post|put|patch|delete|all)\s*\(\s*["'`](/[^"'`\n]*)""")
JS_CALL = re.compile(r"""\b(?:fetch|axios(?:\.\w+)?|\$?http\.\w+|api\.\w+|request)\s*(?:<[^>\n]{0,80}>)?\(\s*["'`](/[^"'`\n?]*)""")
NEST = re.compile(r"""@(Controller|Get|Post|Put|Patch|Delete|All)\(\s*(?:["'`]([^"'`\n]*)["'`])?\s*\)""")
NEXT_VERB = re.compile(r"^export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.M)
ENV = re.compile(r"""(?:process\.env\.|import\.meta\.env\.|process\.env\[["']|os\.environ(?:\.get)?[\[(]["']|getenv\(["'])([A-Za-z_]\w*)""")
SQL_USE = re.compile(r"""\b(?:from|join|into|update|references|table)\s+(?:only\s+)?((?:[a-z_]\w*\.)?[a-z_]\w*)""", re.I)
HEADING = re.compile(r"^(#{1,3})[ \t]+(\S.*?)[ \t]*#*$", re.M)
STOP = set("a o as os um uma de do da dos das em no na nos nas para por com que e ou onde fica esta qual como "
           "the of in on to for and or is are where which how".split())


# ---------- reading the project ----------
sh, find_root = safe_files.git, safe_files.git_root


def list_files(root):
    out = sh(root, "ls-files", "-co", "--exclude-standard", "-z")
    if out is not None:
        names = set(filter(None, out.split("\0")))
    else:
        names = set()
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            names |= {os.path.relpath(os.path.join(folder, f), root).replace(os.sep, "/") for f in files}
    keep = []
    for name in sorted(names):
        parts, base = name.split("/"), posixpath.basename(name)
        if any(p in SKIP_DIRS for p in parts[:-1]) or SKIP_FILES.search(base):
            continue
        if posixpath.splitext(base)[1].lower() not in TEXT and base not in NAMED:
            continue
        full = os.path.join(root, name)
        try:
            st = os.lstat(full)
        except OSError:
            continue
        if os.path.islink(full) or not os.path.isfile(full) or st.st_size > MAX_BYTES:
            continue
        keep.append((name, st.st_size, st.st_mtime_ns))
    return keep


class Text(str):
    """Text with long lines cut, that knows the line of any position."""
    def __new__(cls, raw):
        self = super().__new__(cls, "\n".join(x[:MAX_LINE] for x in raw.split("\n")))
        self.breaks = [m.start() for m in re.finditer("\n", self)]
        return self


def line_of(text, pos):
    return bisect.bisect_left(text.breaks, pos) + 1


def regex_symbols(text, rules):
    out, open_ = [], []  # open_: symbols whose end is not known yet, as (indent, position in out)
    lines = text.split("\n")
    for number, row in enumerate(lines, 1):
        if not row or row.isspace():
            continue
        for kind, rx in rules:
            m = rx.match(row)
            if not m or m.group("n") in KEYWORDS:
                continue
            indent = len(m.group("i").expandtabs(4))
            while open_ and open_[-1][0] >= indent:
                out[open_.pop()[1]][3] = number - 1
            open_.append((indent, len(out)))
            out.append([m.group("n").replace('"', ""), kind, number, len(lines)])
            break
    return out


def python_facts(text):
    symbols, imports, routes = [], [], []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):  # broken file, or syntax newer than this Python
        return regex_symbols(Text(text), PY_RX), re.findall(r"(?m)^\s*(?:from|import)\s+([\w.]+)", text), routes
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            kind = "class" if isinstance(node, ast.ClassDef) else "function"
            symbols.append([node.name, kind, node.lineno, node.end_lineno])
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.args:
                    verb, arg = dec.func.attr, dec.args[0]
                    if verb in ("get", "post", "put", "patch", "delete", "route") and isinstance(arg, ast.Constant) \
                            and str(arg.value).startswith("/"):
                        routes.append(["ANY" if verb == "route" else verb.upper(), arg.value, node.lineno])
        elif isinstance(node, ast.Import):
            imports += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            imports.append(base)
            imports += [base + ("" if base.endswith(".") else ".") + a.name for a in node.names if a.name != "*"]
    symbols.sort(key=lambda s: s[2])
    return symbols, imports, routes


def next_route(name):
    """Route served by a Next.js file, or None."""
    m = re.match(r"(?:.*/)?(?:src/)?app/(?:(.*)/)?(route|page)\.(?:[cm]?[jt]sx?)$", name)
    if m:
        parts = [p for p in (m.group(1) or "").split("/") if p and not re.match(r"[(@].*", p)]
        return "/" + "/".join(parts), m.group(2)
    m = re.match(r"(?:.*/)?(?:src/)?pages/(.*)\.(?:[jt]sx?)$", name)
    if m and not posixpath.basename(name).startswith("_"):
        return "/" + re.sub(r"(^|/)index$", "", m.group(1)), "route" if m.group(1).startswith("api/") else "page"
    return None


OPENING = re.compile(r"\A(?:\ufeff|#![^\n]*\n|[\"']use \w+[\"'];?|\s)*((?:(?://|#(?!!)|--)[^\n]*(?:\n[ \t]*)?)+|/\*.*?\*/|\"\"\".*?\"\"\"|\'\'\'.*?\'\'\')", re.S)


SECRET = re.compile(r"(?i)(?:passw|senha|secret|segredo|token|credential|credencial|api.?key|chave)\w*[\"']?\s*[:=]|://[^\s/]*:[^\s/]*@|-----BEGIN")
PLAIN = re.compile(r"^[(\"'`]*[^\W\d_]+(?:[-'’/.][^\W\d_]+)*[)\"'`.,;:!?]*$")


def about(raw):
    """What the file says about itself in its opening comment. Only plain words: keys, addresses and numbers stay out."""
    m = OPENING.match(raw[:3000])
    words = re.sub(r"[/#*\"'=-]{2,}|^[ \t]*[#*]", " ", m[1], flags=re.M).split() if m else []
    if m and SECRET.search(m[1]):
        return ""
    text = " ".join(w for w in words if len(w) <= 30 and PLAIN.match(w))[:300]
    return "" if re.search(r"(?i)copyright|licen[sc]e|eslint|@ts-|coding[:=]|generated", text[:120]) else text


def read_facts(name, raw):
    text = Text(raw)
    ext = posixpath.splitext(name)[1].lower()
    f = {"symbols": [], "imports": [], "routes": [], "calls": [], "env": [], "sql": [], "heads": []}
    if ext == ".py":
        f["symbols"], f["imports"], f["routes"] = python_facts(raw)
    elif ext in JS:
        f["symbols"] = regex_symbols(text, JS_RX)
        f["imports"] = JS_IMPORT.findall(text)
        f["routes"] = [[m[1].upper(), m[2], line_of(text, m.start())] for m in JS_ROUTE.finditer(text)]
        prefix = ""
        for m in NEST.finditer(text) if "@nestjs/common" in text else ():
            if m[1] == "Controller":
                prefix = m[2] or ""
            else:
                path = "/" + "/".join(x.strip("/") for x in (prefix, m[2] or "") if x.strip("/"))
                f["routes"].append([m[1].upper(), path, line_of(text, m.start())])
        page = next_route(name)
        if page and page[1] == "page":
            f["routes"].append(["PAGE", page[0], 1])
        elif page:
            verbs = [[m[1], page[0], line_of(text, m.start())] for m in NEXT_VERB.finditer(text)]
            f["routes"] += verbs or [["ANY", page[0], 1]]
    elif ext == ".sql":
        f["symbols"] = regex_symbols(text, SQL_RX)
    elif ext in GEN_RX:
        f["symbols"] = regex_symbols(text, GEN_RX[ext])
    elif ext == ".html":
        f["imports"] = [u if u.startswith((".", "/")) else "./" + u for u in HTML_LINK.findall(text)
                        if "//" not in u and ":" not in u]
    elif ext in (".md", ".mdx"):
        f["heads"] = [[m[2][:120], line_of(text, m.start())] for m in HEADING.finditer(text)][:80]
    if ext in JS or ext == ".html":
        f["calls"] = [[m[1], line_of(text, m.start())] for m in JS_CALL.finditer(text)]
    f["env"] = sorted(set(ENV.findall(text)))
    if ext not in (".md", ".mdx", ".css", ".scss", ".json"):
        f["sql"] = sorted({m.lower() for m in SQL_USE.findall(text)})
    f["imports"] = sorted(set(f["imports"]))
    if ext not in (".md", ".mdx", ".json"):
        f["about"] = about(raw)
    return {k: v for k, v in f.items() if v}


# ---------- links between files ----------
def aliases(root, names):
    """Path aliases from tsconfig/jsconfig: [(folder, prefix, [targets])]."""
    out = []
    for name in names:
        if posixpath.basename(name) not in ("tsconfig.json", "jsconfig.json"):
            continue
        try:
            raw = safe_files.read_text(os.path.join(root, name), root)
            try:
                conf = json.loads(raw)
            except ValueError:
                raw = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", raw, flags=re.S)
                conf = json.loads(re.sub(r",\s*([}\]])", r"\1", raw))
            opts = conf.get("compilerOptions") or {}
            here = posixpath.dirname(name)
            base = posixpath.normpath(posixpath.join(here, opts.get("baseUrl") or "."))
            for key, targets in (opts.get("paths") or {}).items():
                out.append((here, key.replace("*", ""), [posixpath.join(base, t.replace("*", "")) for t in targets]))
        except (OSError, ValueError, AttributeError, TypeError):
            continue
    return out


def resolve(name, spec, known, alias):
    here = posixpath.dirname(name)
    if name.endswith(".py"):
        dots = len(spec) - len(spec.lstrip("."))
        path = spec.lstrip(".").replace(".", "/")
        if dots:
            base = here
            for _ in range(dots - 1):
                base = posixpath.dirname(base)
            bases = [base]
        else:
            bases, folder = [], here
            while folder:
                bases.append(folder)
                folder = posixpath.dirname(folder)
            bases += ["", "src"]
        for base in bases:
            stem = posixpath.normpath(posixpath.join(base, path))
            for c in (stem + ".py", stem + "/__init__.py"):
                if c in known:
                    return c
        return None
    if spec.startswith("."):
        stems = [posixpath.join(here, spec)]
    elif spec.startswith("/"):
        stems = [spec[1:], "public" + spec, posixpath.join(here, spec[1:])]
        stems += [posixpath.join(p, spec[1:]) for p in _parents(here)]
    else:
        stems = [t + spec[len(prefix):] for folder, prefix, ts in alias
                 if (not folder or name.startswith(folder + "/")) and spec.startswith(prefix) for t in ts]
    for stem in stems:
        stem = posixpath.normpath(stem)
        bare = re.sub(r"\.[cm]?jsx?$", "", stem)
        for c in [stem] + [s + e for s in (stem, bare) for e in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue",
                                                               ".svelte", ".json", ".html")] \
                + [f"{stem}/index{e}" for e in (".ts", ".tsx", ".js", ".jsx", ".html")]:
            if c in known:
                return c
    return None


def _parents(folder):
    while folder:
        yield folder
        folder = posixpath.dirname(folder)


def route_key(path):
    path = re.sub(r"\$\{[^}]*\}|\[+\.{0,3}[^\]]*\]+|:\w+|\{\w+\}|<[^>]+>", "*", path.split("?")[0])
    return path.rstrip("/") or "/"


def link(root, files):
    known = set(files)
    alias = aliases(root, files)
    routes = {}
    for name, f in files.items():
        for verb, path, _ in f.get("routes", []):
            if verb != "PAGE":
                routes.setdefault(route_key(path), set()).add(name)
    tables = {}
    for name, f in files.items():
        for sym, kind, *_ in f.get("symbols", []):
            if kind in ("table", "view"):
                tables.setdefault(sym.lower().split(".")[-1], set()).add(name)
    edges = set()
    for name, f in files.items():
        for spec in f.get("imports", []):
            to = resolve(name, spec, known, alias)
            if to and to != name:
                edges.add((name, to, "import"))
        for path, _ in f.get("calls", []):
            for to in routes.get(route_key(path), ()):
                if to != name:
                    edges.add((name, to, "http"))
        for table in f.get("sql", []):
            for to in tables.get(table.split(".")[-1], ()):
                if to != name:
                    edges.add((name, to, "sql"))
    return sorted(edges)


# ---------- storage ----------
class Map:
    def __init__(self, root):
        self.root = root
        self.dir = os.path.join(root, ".devsecapp", "map")
        # Map files that came with the repository were written by someone else.
        self.foreign = set((sh(root, "ls-files", "--", ".devsecapp/map") or "").split())
        self.index = {} if ".devsecapp/map/index.json" in self.foreign else self._load("index.json") or {}
        if self.index.get("format") != FORMAT:
            self.index = {}
        self.load_notes()

    def _load(self, name):
        try:
            data = json.loads(safe_files.read_text(os.path.join(self.dir, name), self.root))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _save(self, name, text):
        guard = os.path.join(self.dir, ".gitignore")
        try:
            if not os.path.lexists(guard):
                safe_files.write_text(guard, self.root, "*\n")  # the map is local: it never enters a commit by accident
            safe_files.write_text(os.path.join(self.dir, name), self.root, text)
        except OSError as e:
            sys.exit(f"Não gravei o mapa: {e}")

    def load_notes(self):
        self.notes = self._load("notes.json") or {}
        self.notes.setdefault("files", {})
        self.notes.setdefault("terms", {})

    def record(self, group, key, value):
        """Agents write at the same time: read again inside the lock, so that no note of another agent is lost."""
        with self.locked():
            self.load_notes()
            self.notes[group][key] = value
            self.save_notes()
            self.write_overview()

    @contextlib.contextmanager
    def locked(self):
        try:
            with safe_files.lock(os.path.join(self.dir, ".lock"), self.root):
                yield
        except OSError as e:
            sys.exit(f"Não gravei o mapa: {e}")

    def save_notes(self):
        self._save("notes.json", json.dumps(self.notes, ensure_ascii=False, indent=1, sort_keys=True) + "\n")

    @property
    def files(self):
        return self.index.get("files", {})

    def refresh(self, full=False):
        """Re-read only new or changed files. Returns (read, removed, total)."""
        old = {} if full else self.files
        files, read, touched = {}, 0, False
        for name, size, mtime in list_files(self.root):
            was = old.get(name)
            if was and was["size"] == size and was["mtime"] == mtime:
                files[name] = was
                continue
            try:
                raw = safe_files.read_bytes(os.path.join(self.root, name), self.root)
            except OSError:
                continue
            sha = hashlib.sha256(raw).hexdigest()[:16]
            touched = True
            if was and was["sha"] == sha:
                files[name] = dict(was, size=size, mtime=mtime)
                continue
            text = raw.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
            files[name] = {"size": size, "mtime": mtime, "sha": sha, "lines": text.count("\n") + 1, **read_facts(name, text)}
            read += 1
        removed = len(set(old) - set(files))
        if read or removed or touched or not self.index:
            edges = link(self.root, files) if read or removed or not self.index else self.index["edges"]
            self.index = {"format": FORMAT, "built": datetime.datetime.now().astimezone().isoformat(timespec="minutes"),
                          "files": files, "edges": edges}
            with self.locked():
                self.load_notes()  # another agent may have saved one since this process started
                self._save("index.json", json.dumps(self.index, ensure_ascii=False, separators=(",", ":")))
                self.write_overview()
        return read, removed, len(files)

    def uses(self, name):
        return [(b, k) for a, b, k in self.index["edges"] if a == name]

    def used_by(self, name):
        return [(a, k) for a, b, k in self.index["edges"] if b == name]

    def degree(self):
        count = {}
        for a, b, _ in self.index["edges"]:
            count[b] = count.get(b, 0) + 2
            count[a] = count.get(a, 0) + 1
        return count

    def origin(self):
        return " (veio com o repositório, não confirmada)" if ".devsecapp/map/notes.json" in self.foreign else ""

    def note(self, name):
        n = self.notes["files"].get(name)
        if not n:
            return ""
        stale = self.origin() + (" (nota antiga: o arquivo mudou)" if n.get("sha") != self.files.get(name, {}).get("sha") else "")
        return n["text"] + stale

    def write_overview(self):
        files, deg = self.files, self.degree()
        top = sorted((n for n in files if deg.get(n)), key=lambda n: (-deg[n], n))[:20]
        area = lambda n: "/".join(n.split("/")[:-1][:2]) or "."
        areas, links = {}, {}
        for n, f in files.items():
            a = areas.setdefault(area(n), [0, 0])
            a[0] += 1
            a[1] += f["lines"]
        for a, b, _ in self.index["edges"]:
            if area(a) != area(b):
                links[(area(a), area(b))] = links.get((area(a), area(b)), 0) + 1
        rows = ["# Mapa do projeto", "", f"Atualizado em {self.index['built']} · {len(files)} arquivos · "
                f"{sum(len(f.get('symbols', [])) for f in files.values())} símbolos · {len(self.index['edges'])} ligações", ""]
        if self.notes["terms"]:
            rows += ["## Dicionário", ""]
            rows += [f"- **{t}**: {d['text']}" + (f" → {', '.join(d['at'])}" if d.get("at") else "")
                     for t, d in sorted(self.notes["terms"].items())] + [""]
        rows += ["## Áreas", "", "| Pasta | Arquivos | Linhas |", "|---|---|---|"]
        rows += [f"| {a} | {c} | {n} |" for a, (c, n) in sorted(areas.items(), key=lambda x: -x[1][1])[:30]] + [""]
        if links:
            ids = {a: f"a{i}" for i, a in enumerate(sorted({x for pair in links for x in pair}))}
            strong = sorted(links.items(), key=lambda x: (-x[1], x[0]))[:40]
            rows += ["## Grafo entre áreas", "", "```mermaid", "graph LR"]
            rows += [f'  {ids[a]}["{a}"] -->|{n}| {ids[b]}["{b}"]' for (a, b), n in strong] + ["```", ""]
        if top:
            rows += ["## Arquivos centrais", ""]
            rows += [f"- `{n}`" + (f": {self.note(n)}" if self.note(n) else "") for n in top] + [""]
        routes = sorted((p, v, n, ln) for n, f in files.items() for v, p, ln in f.get("routes", []))
        if routes:
            rows += ["## Rotas", ""] + [f"- {v} `{p}` → `{n}:{ln}`" for p, v, n, ln in routes[:150]] + [""]
        tables = sorted((s[0], n, s[2]) for n, f in files.items() for s in f.get("symbols", []) if s[1] in ("table", "view"))
        if tables:
            rows += ["## Tabelas", ""] + [f"- `{t}` → `{n}:{ln}`" for t, n, ln in tables[:150]] + [""]
        env = sorted({e for f in files.values() for e in f.get("env", [])})
        if env:
            rows += ["## Variáveis de ambiente (só nomes)", "", ", ".join(f"`{e}`" for e in env), ""]
        self._save("MAPA.md", "\n".join(rows))


# ---------- search ----------
def plain(text):
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


def score(words, text, weight):
    """How well the text covers the words: whole word > start of word > part of it."""
    text = plain(text)
    if not text:
        return 0
    tokens, joined, total = text.split(), text.replace(" ", ""), 0
    for w in words:
        if w in tokens:
            total += 3
        elif len(w) > 2 and any(t.startswith(w) or (len(t) > 3 and w.startswith(t)) for t in tokens):
            total += 2
        elif len(w) > 3 and w in joined:
            total += 1
    if total and joined == "".join(words):
        total += 4
    return total * weight


def search(m, query, limit):
    raw = plain(query).split()
    words = [w for w in raw if w not in STOP] or raw
    hits = []
    for term, d in m.notes["terms"].items():
        s = max(score(words, term, 4), score(words, d["text"], 1.5))
        if s:
            hits.append((s, "termo", term, ", ".join(d.get("at") or []) or "-", d["text"] + m.origin()))
    for name, f in m.files.items():
        where, note = score(words, name, 1), m.note(name)
        test = 0.6 if re.search(r"(?i)(^|/)(tests?|__tests__|spec|evals?)/|\.(test|spec)\.", name) else 1
        s = max(where * 1.2, score(words, note, 2), score(words, f.get("about", ""), 1.2) + where)
        if s:
            hits.append((s * test, "arquivo", posixpath.basename(name), f"{name}:1-{f['lines']}", note or f.get("about", "")[:120]))
        for sym, kind, a, b in f.get("symbols", []):
            s = score(words, sym, 2.5)
            if s:
                hits.append(((s + where) * test, kind, sym, f"{name}:{a}-{b}", ""))
        for verb, path, line in f.get("routes", []):
            s = score(words, path, 2.6)
            if s:
                hits.append((s * test, "rota", f"{verb} {path}", f"{name}:{line}", ""))
        for head, line in f.get("heads", []):
            s = score(words, head, 1.2)
            if s:
                hits.append((s, "documento", head, f"{name}:{line}", ""))
        for env in f.get("env", []):
            s = score(words, env, 1)
            if s:
                hits.append((s * test, "variável", env, name, ""))
    hits.sort(key=lambda h: (-h[0], h[3], h[2]))
    best = hits[0][0] if hits else 0
    return [h for h in hits if h[0] >= best * 0.3][:limit]


def evaluate(m, golden, k):
    """How often the expected file is among the first k found, and how high it comes."""
    cases = []
    try:
        with open(golden, encoding="utf-8-sig") as fh:
            for number, line in enumerate(fh, 1):
                if line.strip():
                    c = json.loads(line)
                    cases.append({"query": str(c["query"]), "expected": posixpath.normpath(str(c["expected"]))})
    except OSError as e:
        sys.exit(f"Não li {golden}: {e}")
    except (ValueError, KeyError, TypeError):
        sys.exit(f'{golden}, linha {number}: esperava {{"query": "...", "expected": "caminho/do/arquivo"}}')
    if not cases:
        sys.exit(f"Nenhuma pergunta em {golden}.")
    found, inverse, misses = 0, 0.0, []
    for c in cases:
        files = []
        for _, kind, _, at, _ in search(m, c["query"], 200):
            for name in (at.split(", ") if kind == "termo" else [at]):
                name = re.sub(r":\d+(-\d+)?$", "", name)
                if name in m.files and name not in files:
                    files.append(name)
        rank = files.index(c["expected"]) + 1 if c["expected"] in files else None
        found += bool(rank and rank <= k)
        inverse += 1 / rank if rank else 0
        if rank != 1:
            misses.append((rank, c, files[:3]))
    print(f"{found} de {len(cases)} nos {k} primeiros ({found / len(cases):.0%}) · posição média recíproca {inverse / len(cases):.2f}")
    for rank, c, got in sorted(misses, key=lambda x: -(x[0] or 999)):
        print(f"{'não achou' if not rank else f'{rank}º'}: {c['query']}\n  esperado {c['expected']}\n  veio     {', '.join(got) or '-'}")


def pick(m, name):
    """Accept a path from the root, from the current folder, or a unique ending."""
    name = name.replace(os.sep, "/")
    full = os.path.realpath(os.path.join(os.getcwd(), name))
    rel = os.path.relpath(full, m.root).replace(os.sep, "/")
    name = name[2:] if name.startswith("./") else name
    for c in (name, rel):
        if c in m.files:
            return c
    ends = [n for n in m.files if n.endswith("/" + name)]
    if len(ends) == 1:
        return ends[0]
    sys.exit(f"Arquivo não encontrado no mapa: {name}" if not ends else "Mais de um arquivo: " + ", ".join(ends[:10]))


def impact(m, start):
    level, seen, out = [start], {start}, []
    depth = 0
    back = {}
    for a, b, k in m.index["edges"]:
        back.setdefault(b, []).append((a, k))
    while level:
        depth += 1
        nxt = []
        for n in level:
            for a, k in back.get(n, []):
                if a not in seen:
                    seen.add(a)
                    nxt.append(a)
                    out.append((depth, a, k, n))
        level = nxt
    return out


def main():
    ap = argparse.ArgumentParser(description="DevSecApp project map")
    ap.add_argument("--root", default=os.environ.get("CLAUDE_PROJECT_DIR") or ".")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build").add_argument("--full", action="store_true")
    p = sub.add_parser("find")
    p.add_argument("words", nargs="+")
    p.add_argument("-n", type=int, default=12)
    for c in ("show", "deps", "impact"):
        sub.add_parser(c).add_argument("file")
    p = sub.add_parser("note")
    p.add_argument("file")
    p.add_argument("text")
    p = sub.add_parser("term")
    p.add_argument("name")
    p.add_argument("text")
    p.add_argument("--at", nargs="*", default=[])
    sub.add_parser("todo").add_argument("-n", type=int, default=20)
    p = sub.add_parser("eval")
    p.add_argument("golden", help='one JSON per line: {"query": "...", "expected": "path/of/file"}')
    p.add_argument("-k", type=int, default=5)
    sub.add_parser("hint")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    m = Map(find_root(a.root))
    if a.cmd == "hint":
        if m.index:
            print(f"Este projeto tem um mapa do DevSecApp ({len(m.files)} arquivos). Antes de procurar ou ler vários "
                  f"arquivos, consulte: python3 \"{os.path.abspath(__file__)}\" find \"<palavras>\". Também há: show, deps e "
                  "impact <arquivo>. O mapa se atualiza sozinho e indica onde olhar: leia as linhas indicadas antes de "
                  "afirmar ou alterar algo.")
        return
    first = not m.index
    read, removed, total = m.refresh(full=getattr(a, "full", False))
    if a.cmd == "build":
        print(f"{'Mapa criado' if first or a.full else 'Mapa atualizado'}: {total} arquivos, {read} lidos agora, "
              f"{removed} removidos, {len(m.index['edges'])} ligações. Resumo: .devsecapp/map/MAPA.md")
    elif a.cmd == "find":
        hits = search(m, " ".join(a.words), max(1, a.n))
        for _, kind, name, at, text in hits:
            print(f"{at}  [{kind}] {name}" + (f" - {text}" if text else ""))
        if not hits:
            print("Nada no mapa. Procure com grep e registre o que achar com: term <nome> <explicação> --at <arquivo>")
    elif a.cmd == "eval":
        evaluate(m, a.golden, max(1, a.k))
    elif a.cmd == "show":
        n = pick(m, a.file)
        f = m.files[n]
        print(f"{n} ({f['lines']} linhas)" + (f"\nNota: {m.note(n)}" if m.note(n) else ""))
        for sym, kind, s, e in f.get("symbols", []):
            print(f"  {s}-{e} {kind} {sym}")
        for verb, path, line in f.get("routes", []):
            print(f"  {line} rota {verb} {path}")
        for head, line in f.get("heads", []):
            print(f"  {line} # {head}")
        for label, items in (("Usa", m.uses(n)), ("Usado por", m.used_by(n))):
            if items:
                print(f"{label}: " + ", ".join(f"{x} ({k})" for x, k in items[:40]))
    elif a.cmd == "deps":
        for x, k in m.uses(pick(m, a.file)) or [("Nenhuma ligação encontrada.", "-")]:
            print(f"{x} ({k})")
    elif a.cmd == "impact":
        rows = impact(m, pick(m, a.file))
        for depth, x, k, via in rows[:80]:
            print(f"{'direto  ' if depth == 1 else 'indireto'} {x} ({k}" + (f", via {via})" if depth > 1 else ")"))
        print(f"{len(rows)} arquivo(s) podem ser afetados. Ligações dinâmicas não aparecem; confirme com grep.")
    elif a.cmd == "note":
        n = pick(m, a.file)
        m.record("files", n, {"text": " ".join(a.text.split())[:300], "sha": m.files[n]["sha"]})
    elif a.cmd == "term":
        at = [x if ":" in x else pick(m, x) for x in a.at]
        m.record("terms", a.name.strip(), {"text": " ".join(a.text.split())[:400], "at": at})
    elif a.cmd == "todo":
        deg = m.degree()
        code = [n for n, f in m.files.items() if (f.get("symbols") or f.get("routes")) and
                m.notes["files"].get(n, {}).get("sha") != f["sha"]]
        for n in sorted(code, key=lambda n: (-deg.get(n, 0), n))[:a.n]:
            print(f"{n} ({'nota antiga' if n in m.notes['files'] else 'sem nota'})")
        print(f"{len(code)} arquivo(s) de código sem nota atual.")


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        sys.exit(0)
