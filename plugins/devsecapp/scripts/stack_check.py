#!/usr/bin/env python3
"""DevSecApp stack check: what the project uses, what is outdated, what is vulnerable, and the smallest safe version.

Reads lockfiles, manifests and runtime files, then asks official public sources, live, on every run:
  OSV.dev (vulnerabilities, all ecosystems; npm registry advisories as fallback), CISA KEV (exploited in the
  wild), FIRST EPSS (probability of exploitation), deps.dev (versions and dates; npm registry as fallback)
  and endoflife.date (end of support).
Only public package names and versions are sent. Packages from private registries, git or local folders are skipped and
counted when the project says so (lockfile address, .npmrc, .yarnrc.yml, --index-url, GOPRIVATE). For anything else, use
--exclude "@empresa/*" or "private_packages" in .devsecapp/config.json.
Nothing is installed, updated or executed. Stdlib only.

  stack_check.py [--root .] [--recent 30] [--top 20] [--exclude <glob>...] [--offline] [--json]
Writes .devsecapp/stack/stack.json and STACK.md, a folder that ignores itself in git.
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import fnmatch
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_files  # noqa: E402

SKIP = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", ".next", "target", "__pycache__", ".devsecapp"}
OSV_NAME = {"npm": "npm", "pypi": "PyPI", "go": "Go", "cargo": "crates.io", "packagist": "Packagist",
            "rubygems": "RubyGems", "pub": "Pub", "maven": "Maven", "nuget": "NuGet", "hex": "Hex"}
DEPS_DEV = {"npm", "pypi", "go", "cargo", "rubygems", "maven", "nuget"}
PUBLIC_NPM = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
IMAGES = {"node": "nodejs", "python": "python", "postgres": "postgresql", "redis": "redis", "nginx": "nginx", "mysql": "mysql",
          "mariadb": "mariadb", "mongo": "mongodb", "ruby": "ruby", "php": "php", "golang": "go", "alpine": "alpine-linux",
          "debian": "debian", "ubuntu": "ubuntu"}
EOL_PACKAGES = {("npm", "next"): "nextjs", ("npm", "react"): "react", ("npm", "vue"): "vue", ("npm", "nuxt"): "nuxt",
                ("npm", "@angular/core"): "angular", ("pypi", "django"): "django", ("rubygems", "rails"): "rails",
                ("packagist", "laravel/framework"): "laravel", ("packagist", "symfony/framework-bundle"): "symfony"}
SEVERITY = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1}
LABEL = {4: "crítica", 3: "alta", 2: "média", 1: "baixa", 0: "sem nota"}
ERRORS = {}


# ---------- network ----------
def fetch(url, body=None, timeout=25):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "Accept": "application/json",
                                                          "User-Agent": "devsecapp-stack-check"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def ask(source, url, body=None):
    """fetch() that records a failure by source instead of stopping. 404 means "not known there"."""
    try:
        return fetch(url, body)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            ERRORS[source] = f"HTTP {e.code}"
    except (OSError, ValueError, http.client.HTTPException) as e:
        ERRORS[source] = str(getattr(e, "reason", e))[:80]
    return None


# ---------- versions ----------
def vkey(v):
    v = re.sub(r"^[vV=]+", "", str(v)).split("+")[0]
    m = re.match(r"(\d+(?:\.\d+)*)(.*)", v)
    if not m:
        return ((0,), 0, ())
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    pre = m.group(2).strip(".-")
    if not pre or re.match(r"(?i)(post\w*|final|release|ga|sp\d*|jre\d*|android)([.-]|\d|$)", pre):
        return (tuple(nums), 2 if re.match(r"(?i)post|sp\d", pre) else 1, ())
    return (tuple(nums), 0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.findall(r"\d+|[A-Za-z]+", pre)))


def is_pre(v):
    return vkey(v)[1] == 0


def major(v):
    nums = vkey(v)[0]
    return nums[0] if nums[0] or len(nums) < 2 else (0, nums[1])  # 0.x: a minor bump may break


def in_range(v, spec):
    """npm advisory ranges, such as '>=1.0.0 <1.2.3 || =2.0.0'."""
    ops = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, ">=": lambda a, b: a >= b,
           "=": lambda a, b: a == b, "": lambda a, b: a == b}
    for part in spec.split("||"):
        if part.strip() in ("*", ""):
            return True
        checks = re.findall(r"(<=|>=|<|>|=|)\s*(\d[^\s,]*)", part)
        if checks and all(ops[o](vkey(v), vkey(x)) for o, x in checks):
            return True
    return False


# ---------- inventory ----------
ROOT = [os.sep]  # project being read; set by Inventory


def read(path):
    return safe_files.read_text(path, ROOT[0])


def python_direct(conf):
    """Direct dependencies named in a pyproject.toml, without a TOML parser."""
    out = set()
    for head, body in re.findall(r"(?ms)^\[+([^\]\n]+)\]+[ \t]*\n(.*?)(?=^\[|\Z)", conf):
        if re.search(r"poetry.*dependencies$", head):
            out |= set(re.findall(r'(?m)^"?([A-Za-z0-9._-]+)"?\s*=', body))
            continue
        lists = re.findall(r"(?ms)^[\w-]+\s*=\s*\[(.*?)^?\]\s*$", body) if re.search(r"optional-dependencies$|dependency-groups$", head) else \
            re.findall(r"(?ms)^dependencies\s*=\s*\[(.*?)\]\s*$", body) if head == "project" else []
        for block in lists:
            out |= set(re.findall(r"""["']\s*([A-Za-z0-9][A-Za-z0-9._-]*)""", block))
    return {norm(x) for x in out}


def cargo_direct(conf):
    out = set(re.findall(r"(?m)^\[(?:.*\.)?(?:dev-|build-)?dependencies\.([\w-]+)\]", conf))
    for body in re.findall(r"(?ms)^\[(?:[^\]\n]*\.)?(?:dev-|build-)?dependencies\][ \t]*\n(.*?)(?=^\[|\Z)", conf):
        out |= set(re.findall(r"(?m)^([\w-]+)\s*[=.]", body))
    return {norm(x) for x in out}


# manifests that need one of these files beside them (or above) for the exact versions to be known
NEED_LOCK = {"Pipfile": ("Pipfile.lock",), "pyproject.toml": ("poetry.lock", "uv.lock", "requirements.txt"), "Gemfile": ("Gemfile.lock",),
             "Cargo.toml": ("Cargo.lock",), "composer.json": ("composer.lock",), "pubspec.yaml": ("pubspec.lock",),
             "mix.exs": ("mix.lock",), "setup.py": (), "build.gradle": (), "build.gradle.kts": (), "Package.swift": (), "Podfile": ()}


def walk(root):
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for f in sorted(files):
            yield os.path.relpath(os.path.join(folder, f), root).replace(os.sep, "/")


class Inventory:
    def __init__(self, root, exclude=()):
        ROOT[0] = root
        self.root, self.pkgs, self.runtimes = root, {}, []
        self.exclude, self.registries, self.hidden = [x for x in exclude if x], [], set()
        self.exclude += [p.strip() + "*" for p in os.environ.get("GOPRIVATE", "").split(",") if p.strip()]
        try:
            self.exclude += list(json.loads(read(os.path.join(root, ".devsecapp", "config.json"))).get("private_packages") or [])
        except (OSError, ValueError, AttributeError, TypeError):
            pass
        self.private, self.unlocked, self.unread = 0, [], []

    def add(self, eco, name, version, where, direct=False, dev=False, via=None):
        if not version or not re.match(r"[vV]?\d", str(version)):
            return
        near = os.path.dirname(where) + "/"
        if any(fnmatch.fnmatch(name, x) for x in self.exclude) or (eco == "npm" and any(
                (not folder or near.startswith(folder + "/")) and (mirror or name.split("/")[0] in scopes) for folder, scopes, mirror in self.registries)):
            self.private += 1
            self.hidden.add(name)
            return
        if eco == "rubygems":  # 1.13.0-x86_64-linux is release 1.13.0 built for one platform
            version = re.sub(r"-(?:x86|x64|x32|arm|aarch|java|jruby|universal|mswin|mingw|musl).*$", "", str(version))
        p = self.pkgs.setdefault((eco, name, str(version)), {"eco": eco, "name": name, "version": str(version), "where": [],
                                                             "direct": False, "dev": True, "via": []})
        if where not in p["where"]:
            p["where"].append(where)
        p["direct"] |= direct
        p["dev"] &= dev
        p["via"] = sorted(set(p["via"]) | set(via or []))[:5]

    def npm_lock(self, name, data):
        packages = data.get("packages")
        if not isinstance(packages, dict):  # lockfileVersion 1
            here = os.path.dirname(os.path.join(self.root, name))
            wanted = self.manifest(os.path.join(here, "package.json"))

            def old(deps, top):
                for n, d in (deps or {}).items():
                    self.npm_one(name, n, d, top and n in wanted, [])
                    old(d.get("dependencies"), False)
            return old(data.get("dependencies"), True)
        top = packages.get("", {})
        wanted = {n for k in ("dependencies", "devDependencies", "optionalDependencies") for n in top.get(k) or {}}
        for path, d in packages.items():
            if path and "node_modules/" not in path:
                wanted |= {n for k in ("dependencies", "devDependencies") for n in d.get(k) or {}}
        graph = {}
        for path, d in packages.items():
            if "node_modules/" in path:
                graph.setdefault(path.split("node_modules/")[-1], set()).update({**(d.get("dependencies") or {}),
                                                                                 **(d.get("optionalDependencies") or {})})
        brought = {}
        for start in sorted(wanted):
            stack, seen = [start], {start}
            while stack:
                for child in graph.get(stack.pop(), ()):
                    if child not in seen:
                        seen.add(child)
                        brought.setdefault(child, []).append(start)
                        stack.append(child)
        for path, d in packages.items():
            if "node_modules/" in path and not d.get("link"):
                n = path.split("node_modules/")[-1]
                direct = n in wanted and path.count("node_modules/") == 1
                self.npm_one(name, n, d, direct, brought.get(n, []))

    def npm_one(self, where, name, d, direct, via):
        url = d.get("resolved") or ""
        if (url.startswith("http") and not url.startswith(PUBLIC_NPM)) or url.startswith(("git", "file")):
            self.private += 1
            return
        self.add("npm", d.get("name") or name, d.get("version"), where, direct, bool(d.get("dev")), [] if direct else via)

    @staticmethod
    def manifest(path, ranges=False):
        try:
            d = json.loads(read(path))
            return {n: v if ranges else k for k in ("devDependencies", "optionalDependencies", "dependencies") for n, v in (d.get(k) or {}).items()}
        except (OSError, ValueError, AttributeError):
            return {}

    def toml_lock(self, where, text, eco, wanted):
        for block in re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]:
            block = re.split(r"(?m)^\[\[(?!package\.)", block)[0]
            get = lambda k: (re.search(rf'(?m)^{k}\s*=\s*"([^"]+)"', block) or [None, None])[1]
            src = re.search(r'(?m)^source\s*=\s*(.+)$', block)
            src = src[1] if src else " ".join(re.findall(r'(?m)^url\s*=\s*"([^"]+)"', block.split("[package.source]")[-1])) \
                if "[package.source]" in block else ""
            if src and not re.search(r"pypi\.org|github\.com/rust-lang/crates\.io-index|index\.crates\.io", src):
                self.private += "registry" in src or "http" in src
                continue
            if eco == "cargo" and not src:  # the project's own crate
                continue
            n = get("name")
            if n:
                self.add(eco, n, get("version"), where, norm(n) in wanted)

    def scan(self):
        names = list(walk(self.root))
        have = set(names)
        for name in names:  # private registries must be known before any package is read
            if os.path.basename(name) in (".npmrc", ".yarnrc.yml", ".yarnrc"):
                try:
                    text = read(os.path.join(self.root, name))
                except OSError as e:
                    self.unread.append(f"{name}: {e}")
                    continue
                scopes = set()
                for scope, url in re.findall(r"(?m)^\s*\"?(@[\w.-]+):registry\"?\s*[=\s]\s*\"?([^\s\"]+)", text):
                    scopes |= set() if url.rstrip("/") + "/" in PUBLIC_NPM else {scope}
                block = re.search(r"(?ms)^npmScopes:\s*\n((?:[ \t]+[^\n]*\n?)+)", text)
                for scope, body in re.findall(r"(?m)^  \"?@?([\w.-]+)\"?:[ \t]*\n((?:    [^\n]*\n?)+)", block[1] if block else ""):
                    url = re.search(r"npmRegistryServer:\s*\"?([^\s\"]+)", body)
                    if url and url[1].rstrip("/") + "/" not in PUBLIC_NPM:
                        scopes.add("@" + scope)
                url = re.search(r"(?m)^(?:registry\s*[=\s]|npmRegistryServer:)\s*\"?([^\s\"]+)", text)
                self.registries.append((os.path.dirname(name), scopes, bool(url) and url[1].rstrip("/") + "/" not in PUBLIC_NPM))
        for name in names:
            base, folder = os.path.basename(name), os.path.dirname(name)
            path, join = os.path.join(self.root, name), lambda f: f"{folder}/{f}" if folder else f
            try:
                self.one(name, base, path, join, have)
            except (OSError, ValueError, AttributeError, TypeError, KeyError) as e:
                self.unread.append(f"{name}: {str(e)[:60]}")
        return self

    def covered(self, name, have):
        """Is there a lockfile that really includes this package.json?"""
        folder = here = os.path.dirname(name)
        while True:
            at = lambda f: f"{folder}/{f}" if folder else f
            rel = here[len(folder):].strip("/")
            locks = [f for f in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml") if at(f) in have]
            if locks and not rel:
                return True
            for f in locks:
                text = read(os.path.join(self.root, at(f)))
                if f.endswith(".json") and rel in (json.loads(text).get("packages") or {}):
                    return True
                if f == "pnpm-lock.yaml" and re.search(rf"(?m)^  '?{re.escape(rel)}'?:\s*$", text.split("\npackages:")[0]):
                    return True
                if f == "yarn.lock":
                    ws = json.loads(read(os.path.join(self.root, at("package.json")))).get("workspaces") or [] if at("package.json") in have else []
                    ws = ws.get("packages") or [] if isinstance(ws, dict) else ws
                    if any(fnmatch.fnmatch(rel, w.strip("./")) for w in ws):
                        return True
            if not folder:
                return False
            folder = os.path.dirname(folder)

    def one(self, name, base, path, join, have):
        need = NEED_LOCK.get(base)
        if need is not None and not any(join(f) in have for f in need) and \
                (base != "Cargo.toml" or "Cargo.lock" not in have) and (base != "pyproject.toml" or python_direct(read(path))):
            self.unlocked.append(name)
        if base.endswith((".csproj", ".fsproj")) and join("packages.lock.json") not in have and "<PackageReference" in read(path):
            self.unlocked.append(name)
        if base in ("package-lock.json", "npm-shrinkwrap.json"):
            self.npm_lock(name, json.loads(read(path)))
        elif base == "yarn.lock":
            wanted = self.manifest(os.path.join(os.path.dirname(path), "package.json"))
            ranges = self.manifest(os.path.join(os.path.dirname(path), "package.json"), True)
            for m in re.finditer(r'(?m)^"?((?:@[^@/\s"]+/)?[^@\s",]+)@[^\n]*:\n((?:[ \t]+[^\n]*\n?)+)', read(path)):
                v = re.search(r'(?m)^\s+version:?\s+"?([^"\s]+)', m[2])
                url = re.search(r'(?m)^\s+resolved\s+"([^"]+)', m[2])
                if url and not url[1].startswith(PUBLIC_NPM):
                    self.private += 1
                elif v and "workspace:" not in m[0].split("\n")[0]:
                    head = m[0].split("\n")[0].rstrip(":")
                    asked = {re.sub(r"^npm:", "", x.strip(' "').split("@", 2 if x.strip(' "').startswith("@") else 1)[-1]) for x in head.split(",")}
                    direct = m[1] in wanted and re.sub(r"^npm:", "", ranges[m[1]]) in asked
                    alias = re.search(r"@npm:((?:@[^@/\s\"]+/)?[A-Za-z][^@\s\",]*)@", head)
                    real = re.search(r'(?m)^\s+resolution:\s+"((?:@[^@/"]+/)?[^@"]+)@', m[2])
                    self.add("npm", (alias or real or m)[1], v[1], name, direct, wanted.get(m[1]) == "devDependencies")
        elif base == "pnpm-lock.yaml":
            wanted = self.manifest(os.path.join(os.path.dirname(path), "package.json"))
            first, *rest = re.split(r"(?m)^packages:\s*$", read(path))
            body = rest[-1] if rest else ""
            top = set(re.findall(r"(?m)^\s+'?([^'\s:]+)'?:[ \t]*\n\s+specifier:[^\n]*\n\s+version:\s*'?(\d[^\s('_]*)", first))
            body = re.split(r"(?m)^snapshots:\s*$", body)[0]
            for m in re.finditer(r"(?m)^  '?/?((?:@[^@/\s']+/)?[^@/\s'(]+)[@/](\d[^:'(\s_]*)[^\n]*\n((?:    [^\n]*\n?)*)", body):
                url = re.search(r"tarball:\s*'?([^\s,'}]+)", m[3])
                if url and not url[1].startswith(PUBLIC_NPM):
                    self.private += 1
                    continue
                direct = (m[1], m[2]) in top if top else m[1] in wanted
                self.add("npm", m[1], m[2], name, direct, direct and wanted.get(m[1]) == "devDependencies")
        elif base == "package.json":
            data = json.loads(read(path))
            node = (data.get("engines") or {}).get("node")
            if node and re.search(r"\d", node):
                self.runtime("nodejs", re.search(r"\d+(?:\.\d+)*", node)[0], name, "faixa " + node)
            if not self.covered(name, have) and (data.get("dependencies") or data.get("devDependencies")):
                self.unlocked.append(name)
        elif re.match(r"requirements.*\.txt$", base):
            loose = False
            index = re.findall(r"(?m)^\s*(?:-i|--index-url|--extra-index-url)[ =]\s*(\S+)", read(path))
            if any("pypi.org" not in u for u in index):  # no way to tell which package is private
                self.private += len(re.findall(r"(?m)^\s*[A-Za-z0-9]", read(path)))
                return
            for line in read(path).splitlines():
                m = re.match(r"\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(===|==)?\s*([^\s;#,]+)?", line)
                if not m or line.lstrip().startswith(("#", "-")):
                    continue
                if m[2] and m[3] and "*" not in m[3]:
                    self.add("pypi", norm(m[1]), m[3], name, True, "dev" in base or "test" in base)
                else:
                    loose = True
            if loose:
                self.unlocked.append(name)
        elif base in ("poetry.lock", "uv.lock"):
            try:
                conf = read(os.path.join(os.path.dirname(path), "pyproject.toml"))
            except OSError:
                conf = ""
            self.toml_lock(name, read(path), "pypi", python_direct(conf))
        elif base == "Pipfile.lock":
            data = json.loads(read(path))
            public = {s.get("name") for s in (data.get("_meta") or {}).get("sources") or [] if "pypi.org" in s.get("url", "")}
            only = len((data.get("_meta") or {}).get("sources") or []) <= len(public)
            for key in ("default", "develop"):
                for n, d in (data.get(key) or {}).items():
                    if d.get("index") in public or (only and not d.get("index")):
                        self.add("pypi", norm(n), (d.get("version") or "").lstrip("="), name, bool(d.get("index")), key == "develop")
                    else:
                        self.private += 1
        elif base == "Cargo.lock":
            try:
                conf = read(os.path.join(os.path.dirname(path), "Cargo.toml"))
            except OSError:
                conf = ""
            self.toml_lock(name, read(path), "cargo", cargo_direct(conf))
        elif base == "go.mod":
            text = read(path)
            for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w.-]+/\S+|[\w-]+\.\w+/\S+)\s+(v\d\S*)([^\n]*)$", text):
                new = re.search(rf"(?m)^\s*(?:replace\s+)?{re.escape(m[1])}(?:\s+{re.escape(m[2])})?\s+=>\s+(\S+)(?:\s+(v\S+))?", text)
                if new and not new[2]:  # replaced by a local folder
                    self.private += 1
                    continue
                self.add("go", new[1] if new else m[1], new[2] if new else m[2], name, "indirect" not in m[3])
            go = re.search(r"(?m)^go\s+(\d+\.\d+(?:\.\d+)?)", text)
            if go:
                self.runtime("go", go[1], name)
        elif base == "composer.lock":
            data = json.loads(read(path))
            try:
                conf = json.loads(read(os.path.join(os.path.dirname(path), "composer.json")))
            except (OSError, ValueError):
                conf = {}
            wanted = {**(conf.get("require") or {}), **(conf.get("require-dev") or {})}
            for key, dev in (("packages", False), ("packages-dev", True)):
                for d in data.get(key) or []:
                    if "packagist.org" not in d.get("notification-url", "") and (d.get("dist") or d.get("source") or d.get("notification-url")):
                        self.private += 1
                        continue
                    self.add("packagist", d["name"], str(d["version"]).lstrip("v"), name, d["name"] in wanted, dev)
        elif base == "Gemfile.lock":
            text = read(path)
            wanted = set(re.findall(r"(?m)^  ([\w.-]+)", text.split("DEPENDENCIES")[-1])) if "DEPENDENCIES" in text else set()
            for gem in re.findall(r"(?ms)^GEM\n(.*?)(?=\n\n|\Z)", text):
                public = all("rubygems.org" in u for u in re.findall(r"(?m)^  remote: (\S+)", gem))
                for m in re.finditer(r"(?m)^    ([\w.-]+) \((\d[^)]*)\)", gem):
                    if public:
                        self.add("rubygems", m[1], m[2], name, m[1] in wanted)
                    else:
                        self.private += 1
        elif base == "pubspec.lock":
            for m in re.finditer(r'(?ms)^  ([\w]+):\n    dependency: "?([^"\n]+)"?.*?^    source: (\w+)\n    version: "([^"]+)"', read(path)):
                url = re.search(r'(?m)^      url: "?([^"\s]+)', m[0])
                if url and not re.match(r"https://(?:pub\.dev|pub\.dartlang\.org)", url[1]):
                    self.private += 1
                elif m[3] == "hosted":
                    self.add("pub", m[1], m[4], name, m[2].startswith("direct"), m[2] == "direct dev")
        elif base == "packages.lock.json":
            for deps in (json.loads(read(path)).get("dependencies") or {}).values():
                for n, d in deps.items():
                    if d.get("type") != "Project":
                        self.add("nuget", n, d.get("resolved"), name, d.get("type") == "Direct")
        elif base == "mix.lock":
            for m in re.finditer(r'"[^"]+":\s*\{:hex,\s*:(\w+),\s*"([^"]+)"', read(path)):
                self.add("hex", m[1], m[2], name)
        elif base == "pom.xml":
            text = re.sub(r"<!--.*?-->", "", read(path), flags=re.S)
            props = dict(re.findall(r"<([\w.-]+)>([^<\s]+)</\1>", text))
            text = re.sub(r"<exclusions>.*?</exclusions>|<plugins>.*?</plugins>", "", text, flags=re.S)
            blank = False
            for m in re.finditer(r"<(?:dependency|parent)>(.*?)</(?:dependency|parent)>", text, re.S):
                g = dict(re.findall(r"<(groupId|artifactId|version|scope)>\s*([^<]+?)\s*</", m[1]))
                v = re.sub(r"\$\{([^}]+)\}", lambda x: props.get(x[1], ""), g.get("version", ""))
                blank |= not v
                if v and "artifactId" in g:
                    self.add("maven", f"{g.get('groupId')}:{g['artifactId']}", v, name, True, g.get("scope") == "test")
            if blank or "<dependency>" in text:  # versions from a parent or BOM, and everything indirect, are not in this file
                self.unlocked.append(name)
        elif base in (".nvmrc", ".node-version", ".python-version", ".ruby-version"):
            v = re.search(r"\d+(?:\.\d+)*", read(path))
            if v:
                self.runtime({"p": "python", "r": "ruby"}.get(base[1], "nodejs"), v[0], name)
        elif re.match(r"(?:.*\.)?Dockerfile(?:\..*)?$|(?:docker-)?compose.*\.ya?ml$", base):
            for m in re.finditer(r"(?mi)^\s*(?:FROM|(?:-\s*)?image:)\s+(?:--platform=\S+\s+)?[\"']?(?:docker\.io/)?(?:library/)?([\w-]+):(\d+(?:\.\d+)*)",
                                 read(path)):
                if m[1] in IMAGES:
                    self.runtime(IMAGES[m[1]], m[2], name, "imagem de container")

    def runtime(self, product, version, where, note=""):
        item = {"product": product, "version": version, "where": where, "note": note}
        if item not in self.runtimes:
            self.runtimes.append(item)


def norm(n):
    return re.sub(r"[-_.]+", "-", n).lower()


# ---------- vulnerabilities ----------
def osv_query(items):
    """[(eco, name, version)] -> [set of ids], or None when the source is unreachable."""
    out = [set() for _ in items]
    pending = [(i, None) for i in range(len(items))]
    while pending:
        now, pending = pending[:500], pending[500:]
        queries = []
        for i, token in now:
            eco, name, version = items[i]
            q = {"package": {"ecosystem": OSV_NAME[eco], "name": name}, "version": version.lstrip("v") if eco == "go" else version}
            queries.append({**q, "page_token": token} if token else q)
        res = ask("OSV.dev", "https://api.osv.dev/v1/querybatch", {"queries": queries})
        if res is None:
            return None
        for (i, _), r in zip(now, res.get("results") or []):
            out[i] |= {v["id"] for v in (r or {}).get("vulns") or []}
            if (r or {}).get("next_page_token"):
                pending.append((i, r["next_page_token"]))
    return out


def osv_details(ids):
    with cf.ThreadPoolExecutor(8) as pool:
        got = pool.map(lambda i: (i, ask("OSV.dev", "https://api.osv.dev/v1/vulns/" + urllib.parse.quote(i))), sorted(ids))
        return {i: d for i, d in got if d and not d.get("withdrawn")}


def osv_fixed(d, eco, name, version):
    """(versions that fix it for the installed version, closest first; last affected version when no fix is named)."""
    exact, later, last = [], [], None
    for a in d.get("affected") or []:
        p = a.get("package") or {}
        if p.get("ecosystem", "").split(":")[0] != OSV_NAME[eco] or norm(p.get("name", "")) != norm(name):
            continue
        for r in a.get("ranges") or []:
            if r.get("type") == "GIT":
                continue
            start = "0"
            for e in r.get("events") or []:
                if "introduced" in e:
                    start = e["introduced"]
                elif "fixed" in e and vkey(version) < vkey(e["fixed"]):
                    (exact if vkey(start) <= vkey(version) else later).append(e["fixed"])
                elif "last_affected" in e and vkey(start) <= vkey(version) <= vkey(e["last_affected"]):
                    last = e["last_affected"]
    return sorted(exact, key=vkey) or ([] if last else sorted(later, key=vkey)), last


def cvss3(vector):
    """CVSS 3.x base score from its vector."""
    m = dict(x.split(":") for x in vector.split("/") if ":" in x)
    try:
        ch = m["S"] == "C"
        w = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
             "PR": {"N": .85, "L": .68 if ch else .62, "H": .5 if ch else .27}, "X": {"H": .56, "L": .22, "N": 0}}
        iss = 1 - (1 - w["X"][m["C"]]) * (1 - w["X"][m["I"]]) * (1 - w["X"][m["A"]])
        imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if ch else 6.42 * iss
        if imp <= 0:
            return 0.0
        total = min((1.08 if ch else 1) * (imp + 8.22 * w["AV"][m["AV"]] * w["AC"][m["AC"]] * w["PR"][m["PR"]] * w["UI"][m["UI"]]), 10)
        return -(-round(total * 100000) // 10000) / 10
    except KeyError:
        return None


def osv_vuln(i, d, eco, name, version):
    text = " ".join([d.get("summary") or "", d.get("details") or ""])
    cves = [a for a in [i, *(d.get("aliases") or [])] if a.startswith("CVE-")]
    other = sorted({*re.findall(r"CVE-\d{4}-\d{4,}", text), *(r for r in d.get("related") or [] if r.startswith("CVE-"))} - set(cves))
    score = next((s for s in (cvss3(x["score"]) for x in d.get("severity") or [] if x.get("type") == "CVSS_V3") if s is not None), None)
    level = SEVERITY.get(str((d.get("database_specific") or {}).get("severity", "")).lower(), 0)
    if not level and score:
        level = 4 if score >= 9 else 3 if score >= 7 else 2 if score >= 4 else 1
    fixed, last = osv_fixed(d, eco, name, version)
    ghsa = next((a for a in [i, *(d.get("aliases") or [])] if a.startswith("GHSA-")), None)
    return {"id": i, "cves": cves, "related_cves": other, "title": (d.get("summary") or text.strip().split("\n")[0])[:160],
            "severity": level, "cvss": score, "published": (d.get("published") or "")[:10],
            "cwe": (d.get("database_specific") or {}).get("cwe_ids") or [],
            "url": f"https://github.com/advisories/{ghsa}" if ghsa else f"https://osv.dev/vulnerability/{i}",
            "fixed": fixed, "last_affected": last, "source": "OSV.dev"}


def npm_advisories(items):
    """Fallback for npm: {(name, version): [vulnerability]}, or None."""
    body = {}
    for _, name, version in items:
        body.setdefault(name, []).append(version)
    res = ask("npm", "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk", body) if body else {}
    if res is None:
        return None
    out = {}
    for _, name, version in items:
        for a in res.get(name) or []:
            spec = a.get("vulnerable_versions") or "*"
            if not in_range(version, spec):
                continue
            part = next((p for p in spec.split("||") if in_range(version, p)), "")
            fixed = re.findall(r"<\s*(\d[^\s,]*)", re.sub(r"<=\s*\S+", "", part))
            last = re.search(r"<=\s*(\d[^\s,]*)", part)
            out.setdefault((name, version), []).append({
                "id": a["url"].rsplit("/", 1)[-1], "cves": [], "related_cves": [], "title": a.get("title", "")[:160],
                "severity": SEVERITY.get(a.get("severity"), 0), "cvss": (a.get("cvss") or {}).get("score") or None,
                "published": "", "cwe": a.get("cwe") or [], "url": a["url"], "fixed": fixed, "last_affected": last[1] if last else None, "source": "npm"})
    return out


def lookup(items):
    """{(eco, name, version): [vulnerability]} and the set of items nobody could check."""
    found, unchecked = {}, set()
    items = sorted(set(items))
    ids = osv_query(items) if items else []
    if ids is not None:
        details = osv_details(set().union(*ids)) if ids else {}
        for item, wanted in zip(items, ids):
            unchecked |= {item} if wanted and not any(i in details for i in wanted) and "OSV.dev" in ERRORS else set()
            seen, vulns = set(), []
            for i in sorted(wanted, key=lambda x: (not x.startswith("GHSA"), x)):  # the same flaw may have several ids
                if i in details:
                    same = {i, *(details[i].get("aliases") or [])}
                    if not same & seen:
                        vulns.append(osv_vuln(i, details[i], *item))
                    seen |= same
            if vulns:
                found[item] = vulns
        return found, unchecked
    npm = [i for i in items if i[0] == "npm"]
    res = npm_advisories(npm)
    if res is None:
        return {}, set(items)
    return {("npm", n, v): x for (n, v), x in res.items()}, {i for i in items if i[0] != "npm"}


# ---------- versions available ----------
def releases(eco, name):
    """[(version, date, deprecated)] sorted, or None."""
    out, quoted = None, urllib.parse.quote(name, safe="")
    if eco in DEPS_DEV:
        d = ask("deps.dev", f"https://api.deps.dev/v3/systems/{eco}/packages/{quoted}")
        if d:
            out = [(v["versionKey"]["version"], (v.get("publishedAt") or "")[:10], bool(v.get("isDeprecated"))) for v in d.get("versions") or []]
    if not out and eco == "npm":
        d = ask("npm", f"https://registry.npmjs.org/{quoted}")
        if d:
            out = [(v, (d.get("time") or {}).get(v, "")[:10], bool(x.get("deprecated"))) for v, x in (d.get("versions") or {}).items()]
    return sorted(out, key=lambda r: vkey(r[0])) if out else None


def age(date, today):
    try:
        days = (today - dt.date.fromisoformat(date)).days
    except (TypeError, ValueError):
        return ""
    return f"há {days} dias" if days < 60 else f"há {round(days / 30.4)} meses" if days < 730 else f"há {days // 365} anos"


def end_of_life(product, version, cache):
    if product not in cache:
        cache[product] = ask("endoflife.date", f"https://endoflife.date/api/{product}.json") or []
    best = None
    for c in cache[product]:
        cycle = str(c.get("cycle"))
        if (version + ".").startswith(cycle + ".") and (not best or len(cycle) > len(str(best["cycle"]))):
            best = c
    if not best and cache[product] and "." not in version:
        best = next((c for c in cache[product] if str(c.get("cycle")).split(".")[0] == version), None)
    return best


def eol_text(c, today):
    if not c:
        return "não consultado"
    eol = c.get("eol")
    if eol is True:
        return "FIM DO SUPORTE"
    if not eol:
        return "com suporte"
    try:
        days = (dt.date.fromisoformat(eol) - today).days
    except ValueError:
        return str(eol)
    return f"FIM DO SUPORTE em {eol}" if days < 0 else f"suporte até {eol}" + (" (acaba em breve)" if days < 180 else "")


# ---------- the check ----------
def check(root, recent, offline, today, exclude=()):
    inv = Inventory(root, exclude).scan()
    pkgs = list(inv.pkgs.values())
    result = {"date": today.isoformat(), "packages": len(pkgs), "direct": sum(p["direct"] for p in pkgs), "private_skipped": inv.private, "hidden": sorted(inv.hidden),
              "unlocked": inv.unlocked, "unread": inv.unread, "vulnerable": [], "outdated": [], "runtimes": [], "unchecked": 0,
              "sources_failed": {}, "offline": offline, "ecosystems": sorted({p["eco"] for p in pkgs})}
    if offline:
        result["runtimes"], result["unchecked"] = [dict(r, support="não consultado") for r in inv.runtimes], len(pkgs)
        return result
    found, unchecked = lookup(inv.pkgs)
    result["unchecked"] = len(unchecked)

    cves = sorted({c for vs in found.values() for v in vs for c in v["cves"] + v["related_cves"]})
    kev, epss = {}, {}
    if found:
        data = ask("CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        kev = {k["cveID"]: k.get("dateAdded", "") for k in (data or {}).get("vulnerabilities") or []}
    for i in range(0, len(cves), 50):
        data = ask("EPSS", "https://api.first.org/data/v1/epss?cve=" + ",".join(cves[i:i + 50]))
        epss.update({e["cve"]: float(e["epss"]) for e in (data or {}).get("data") or []})

    wanted = {(p["eco"], p["name"]) for p in pkgs if p["direct"]} | {(e, n) for e, n, _ in found}
    with cf.ThreadPoolExecutor(8) as pool:
        rel = dict(zip(sorted(wanted), pool.map(lambda k: releases(*k), sorted(wanted))))

    # smallest version above the installed one with no known flaw, checked again until it comes back clean
    def stable(k):
        return [x[0] for x in rel.get((k[0], k[1])) or [] if not is_pre(x[0]) and not x[2] and vkey(x[0]) > vkey(k[2])]

    def aim(k, vs):
        """Highest of the versions each advisory asks for; None when one of them offers no way out."""
        asks = []
        for v in vs:
            if v["fixed"]:  # the first published, stable release that includes the fix
                asks.append(next((x for x in stable(k) if vkey(x) >= vkey(v["fixed"][0])), v["fixed"][0]))
            elif v["last_affected"]:
                nxt = next((x for x in stable(k) if vkey(x) > vkey(v["last_affected"])), None)
                asks += [nxt] if nxt else []
        return max(asks, key=vkey, default=None)

    target = {k: aim(k, vs) for k, vs in found.items()}
    clean = set()
    for _ in range(5):
        todo = {(k[0], k[1], t): k for k, t in target.items() if t and k not in clean}
        if not todo:
            break
        again, missed = lookup(todo)
        for item in todo:
            for k in [k for k, t in target.items() if t and (k[0], k[1], t) == item and k not in clean]:
                worse = again.get(item)
                if item in missed:
                    continue
                if not worse:
                    clean.add(k)
                    continue
                target[k] = aim(k, worse)
    # advisories that name no fix: try the newest release of the same line, then the newest of all
    for same_line in (True, False):
        tries = {}
        for k in found:
            options = [x for x in stable(k) if not same_line or major(x) == major(k[2])]
            if k not in clean and options:
                tries[k] = options[-1]
        if tries:
            again, missed = lookup({(k[0], k[1], t) for k, t in tries.items()})
            for k, t in tries.items():
                item = (k[0], k[1], t)
                if item not in again and item not in missed:
                    target[k] = t
                    clean.add(k)

    eol = {}
    for k, vs in found.items():
        p, t = inv.pkgs[k], target[k]
        for v in vs:
            ids = v["cves"] + v["related_cves"]
            v["kev"] = next((kev[c] for c in ids if c in kev), None)
            v["epss"] = max((epss[c] for c in ids if c in epss), default=None)
            try:
                v["recent"] = (today - dt.date.fromisoformat(v["published"])).days <= recent
            except ValueError:
                v["recent"] = None
        vs.sort(key=lambda v: (not v["kev"], -v["severity"], -(v["epss"] or 0)))
        top = max(v["severity"] for v in vs)
        level = 0 if any(v["kev"] for v in vs) or (top == 4 and not p["dev"]) else 1 if top >= 3 and not p["dev"] else 2 if top >= 2 else 3
        date = next((d for v, d, _ in rel.get(k[:2]) or [] if v == t), "")
        result["vulnerable"].append({**p, "priority": f"P{level}", "vulns": vs, "fix": t, "fix_date": date, "fix_age": age(date, today),
                                     "fix_verified": k in clean, "breaking": bool(t) and major(t) != major(p["version"])})
    result["vulnerable"].sort(key=lambda p: (p["priority"], not p["direct"], -max(v["severity"] for v in p["vulns"]), p["name"]))

    for p in pkgs:
        r = [x for x in rel.get((p["eco"], p["name"])) or [] if not is_pre(x[0]) and not x[2]] if p["direct"] else []
        product = EOL_PACKAGES.get((p["eco"], p["name"])) if p["direct"] else None
        support = eol_text(end_of_life(product, p["version"], eol), today) if product else ""
        if not r and not support:
            continue
        latest = r[-1] if r else (p["version"], "", False)
        same = [x for x in r if major(x[0]) == major(p["version"])]
        newer = [x for x in r if vkey(x[0]) > vkey(p["version"])]
        if not newer and "FIM" not in support and "breve" not in support:
            continue
        kind = "major" if major(latest[0]) != major(p["version"]) else "menor"
        result["outdated"].append({"eco": p["eco"], "name": p["name"], "version": p["version"], "dev": p["dev"], "where": p["where"],
                                   "latest": latest[0], "latest_date": latest[1], "latest_age": age(latest[1], today), "kind": kind,
                                   "same_major": same[-1][0] if same and vkey(same[-1][0]) > vkey(p["version"]) else None,
                                   "behind": len(newer), "support": support})
    result["outdated"].sort(key=lambda o: ("FIM" not in o["support"], o["dev"], o["kind"] != "major", o["name"]))
    for r in inv.runtimes:
        c = end_of_life(r["product"], r["version"], eol)
        result["runtimes"].append(dict(r, support=eol_text(c, today), latest=(c or {}).get("latest")))
    result["sources_failed"] = dict(ERRORS)
    return result


def markdown(r, recent, top=None):
    vulns = [v for p in r["vulnerable"] for v in p["vulns"]]
    if r["offline"] or r["unchecked"] == r["packages"]:
        exploited = fresh = "falhas não verificadas"
    else:
        exploited = "exploração ativa NÃO verificada" if "CISA KEV" in r["sources_failed"] else \
            f"{sum(bool(v['kev']) for v in vulns)} explorada(s) ativamente"
        fresh = "falhas recentes NÃO verificadas" if "OSV.dev" in r["sources_failed"] else \
            f"{sum(bool(v['recent']) for v in vulns)} publicada(s) nos últimos {recent} dias"
    out = [f"# Stack do projeto - {r['date']}", "",
           f"{r['packages']} pacotes ({r['direct']} diretos) em {', '.join(r['ecosystems']) or 'nenhum ecossistema reconhecido'}. "
           f"{len(r['vulnerable'])} com falha conhecida, {len(vulns)} falhas, {exploited}, {fresh}.", ""]
    warn = []
    if r["offline"]:
        warn.append("Modo offline: nenhuma fonte foi consultada.")
    elif r["unchecked"]:
        warn.append(f"{r['unchecked']} pacote(s) NÃO foram verificados. Ausência na lista não quer dizer que estão seguros.")
    warn += [f"Fonte sem resposta: {s} ({e})." for s, e in r["sources_failed"].items()]
    if any(v["source"] == "npm" for v in vulns):
        warn.append("Falhas vindas do registro do npm, sem número de CVE nem data: abra o aviso de cada uma.")
    warn += [f"Versões exatas incompletas (sem lockfile ou formato não lido), NÃO verificado por inteiro: {f}." for f in r["unlocked"]]
    warn += [f"Não foi possível ler {f}." for f in r["unread"]]
    if r["private_skipped"]:
        warn.append(f"{r['private_skipped']} pacote(s) de registro privado, git ou pasta local ficaram de fora e não foram enviados nem verificados.")
    if r["hidden"]:
        names = ", ".join(f"`{n}`" for n in r["hidden"][:15]) + (" e outros" if len(r["hidden"]) > 15 else "")
        warn.append(f"Ocultos por configuração (.npmrc, .yarnrc, private_packages ou --exclude): {names}. Confirme que são mesmo privados.")
    out += ["## Avisos", ""] + [f"- {w}" for w in warn] + [""] if warn else []
    if r["vulnerable"]:
        out += ["## Falhas conhecidas", "", "| Prioridade | Pacote | Em uso | Corrige em | Falhas | Mais grave |", "|---|---|---|---|---|---|"]
        for p in r["vulnerable"][:top]:
            v = p["vulns"][0]
            how = "direto" if p["direct"] else "vem de " + (", ".join(p["via"][:2]) or "outro pacote")
            fix = "nenhuma versão limpa encontrada" if not p["fix"] else p["fix"] + (" (muda a versão principal)" if p["breaking"] else "") + \
                (f", {p['fix_age']}" if p["fix_age"] else "") + ("" if p["fix_verified"] else ", a conferir")
            tags = [LABEL[v["severity"]]] + (["EXPLORADA ATIVAMENTE"] if v["kev"] else []) + (["recente"] if v["recent"] else []) + \
                ([f"EPSS {v['epss']:.0%}"] if v["epss"] is not None else [])
            name = (v["cves"] or [v["id"]])[0]
            title = v["title"].replace("|", "/").replace("\n", " ")
            out.append(f"| {p['priority']} | `{p['name']}` ({how}{', dev' if p['dev'] else ''}) | {p['version']} | {fix} | {len(p['vulns'])} | "
                       f"[{name}]({v['url']}): {title} ({', '.join(tags)}) |")
        if top and len(r["vulnerable"]) > top:
            out.append(f"\nMais {len(r['vulnerable']) - top} pacote(s) em `.devsecapp/stack/STACK.md`.")
        out.append("")
    if r["runtimes"]:
        out += ["## Linguagens, bancos e imagens", "", "| Produto | Versão | Situação | Mais nova da linha | Onde |", "|---|---|---|---|---|"]
        out += [f"| {x['product']} | {x['version']} | {x['support']} | {x.get('latest') or '-'} | `{x['where']}`{' (' + x['note'] + ')' if x['note'] else ''} |"
                for x in r["runtimes"]] + [""]
    if r["outdated"]:
        out += ["## Atualizações disponíveis (pacotes diretos)", "", "| Pacote | Em uso | Nova | Saiu | Tipo | Mesma linha | Suporte |", "|---|---|---|---|---|---|---|"]
        out += [f"| `{o['name']}`{' (dev)' if o['dev'] else ''} | {o['version']} | {o['latest']} | {o['latest_age'] or '-'} | {o['kind']} | "
                f"{o['same_major'] or '-'} | {o['support'] or '-'} |" for o in r["outdated"][:top]] + [""]
        if top and len(r["outdated"]) > top:
            out += [f"Mais {len(r['outdated']) - top} em `.devsecapp/stack/STACK.md`.", ""]
    out.append("Lista todas as falhas conhecidas da versão instalada. Falta conferir se o projeto usa a parte afetada. Detalhes em `stack.json`.")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="DevSecApp stack check")
    ap.add_argument("--root", default=os.environ.get("CLAUDE_PROJECT_DIR") or ".")
    ap.add_argument("--recent", type=int, default=30, help="days that count as a recent vulnerability")
    ap.add_argument("--exclude", action="append", default=[], help="private package name or glob, never sent (repeatable)")
    ap.add_argument("--offline", action="store_true", help="inventory only")
    ap.add_argument("--top", type=int, default=20, help="rows shown per table; the file always has all of them")
    ap.add_argument("--json", action="store_true", help="print the full result")
    a = ap.parse_args()
    root = os.path.realpath(a.root)
    result = check(root, a.recent, a.offline, dt.date.today(), a.exclude)
    folder = os.path.join(root, ".devsecapp", "stack")
    text = markdown(result, a.recent)
    for name, body in ((".gitignore", "*\n"), ("stack.json", json.dumps(result, ensure_ascii=False, indent=1) + "\n"), ("STACK.md", text)):
        try:
            safe_files.write_text(os.path.join(folder, name), root, body)
        except OSError as e:
            sys.exit(f"Não gravei o resultado: {e}")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False) if a.json else markdown(result, a.recent, max(1, a.top)))


if __name__ == "__main__":
    main()
