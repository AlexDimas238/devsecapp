"""Tests for the stack check, with the public sources replaced by fixed answers."""
import datetime as dt
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("stack_check", os.path.join(ROOT, "plugins", "devsecapp", "scripts", "stack_check.py"))
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)
TODAY = dt.date(2026, 12, 24)
NPM = "https://registry.npmjs.org/"

ADVISORIES = {
    "GHSA-aaaa": {"aliases": ["CVE-2026-0001"], "summary": "Execução remota", "published": "2026-12-20T10:00:00Z",
                  "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-502"]},
                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                  "affected": [{"package": {"ecosystem": "npm", "name": "web"}, "ranges": [
                      {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}]},
                      {"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.3"}]}]}]},
    "CVE-2026-0001": {"aliases": ["GHSA-aaaa"], "summary": "a mesma falha", "published": "2026-12-20T10:00:00Z", "affected": []},
    "GHSA-bbbb": {"summary": "Só apareceu depois", "details": "ver CVE-2026-0002", "published": "2025-01-01T00:00:00Z",
                  "database_specific": {"severity": "MODERATE"},
                  "affected": [{"package": {"ecosystem": "npm", "name": "web"}, "ranges": [
                      {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]}]},
    "GHSA-cccc": {"summary": "Sem versão corrigida no aviso", "published": "2025-01-01T00:00:00Z",
                  "database_specific": {"severity": "HIGH"},
                  "affected": [{"package": {"ecosystem": "npm", "name": "filho"}, "ranges": [
                      {"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "0.5.0"}]}]}]},
    "GHSA-dddd": {"withdrawn": "2026-01-01T00:00:00Z", "summary": "retirada"},
}
VULNERABLE = {("web", "1.2.0"): ["GHSA-aaaa", "CVE-2026-0001", "GHSA-dddd"], ("web", "1.2.5"): ["GHSA-bbbb"],
              ("filho", "0.5.0"): ["GHSA-cccc"]}
VERSIONS = {"web": ["1.2.0", "1.2.5", "1.3.0", "1.4.0", "2.0.0", "3.0.0-beta.1"], "filho": ["0.5.0", "0.5.1", "0.6.0"]}


def fake(url, body=None, timeout=0):
    if url.endswith("/querybatch"):
        return {"results": [{"vulns": [{"id": i} for i in VULNERABLE.get((q["package"]["name"], q["version"]), [])]} for q in body["queries"]]}
    if "/v1/vulns/" in url:
        return ADVISORIES[url.rsplit("/", 1)[1]]
    if "cisa.gov" in url:
        return {"vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-12-22"}]}
    if "epss" in url:
        return {"data": [{"cve": "CVE-2026-0001", "epss": "0.91"}]}
    if "deps.dev" in url:
        name = url.rsplit("/", 1)[1]
        if name not in VERSIONS:
            raise urllib.error.HTTPError(url, 404, "", {}, None)
        return {"versions": [{"versionKey": {"version": v}, "publishedAt": "2026-12-01T00:00:00Z"} for v in VERSIONS[name]]}
    if "endoflife" in url:
        return [{"cycle": "24", "eol": "2028-04-30", "latest": "24.24.0"}, {"cycle": "18", "eol": "2025-04-30", "latest": "18.20.8"}]
    if url.startswith(NPM):
        raise urllib.error.HTTPError(url, 404, "", {}, None)
    raise AssertionError(url)


LOCK = {"lockfileVersion": 3, "packages": {
    "": {"dependencies": {"web": "^1.0.0", "interno": "1.0.0"}, "devDependencies": {"teste": "1.0.0"}},
    "node_modules/web": {"version": "1.2.0", "resolved": NPM + "web/-/web-1.2.0.tgz", "dependencies": {"filho": "0.5.0"}},
    "node_modules/filho": {"version": "0.5.0", "resolved": NPM + "filho"},
    "node_modules/teste": {"version": "1.0.0", "resolved": NPM + "teste", "dev": True},
    "node_modules/interno": {"version": "1.0.0", "resolved": "https://npm.empresa.local/interno.tgz"}}}


class StackCheck(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.real, sc.fetch = sc.fetch, fake
        sc.ERRORS.clear()

    def tearDown(self):
        sc.fetch = self.real
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content if isinstance(content, str) else json.dumps(content))

    def inventory(self):
        return {(e, n, v): p for (e, n, v), p in sc.Inventory(self.dir).scan().pkgs.items()}

    def run_check(self, **kw):
        return sc.check(self.dir, 30, kw.get("offline", False), TODAY)

    def test_full_flow(self):
        self.write("package-lock.json", LOCK)
        self.write("Dockerfile", "FROM node:18-alpine AS base\n")
        r = self.run_check()
        web, filho = r["vulnerable"]
        self.assertEqual((web["name"], web["priority"], len(web["vulns"])), ("web", "P0", 1))
        v = web["vulns"][0]
        self.assertEqual((v["cves"], v["kev"], v["epss"], v["recent"], v["cvss"]), (["CVE-2026-0001"], "2026-12-22", 0.91, True, 10.0))
        self.assertEqual((web["fix"], web["fix_verified"], web["breaking"]), ("1.3.0", True, False))  # 1.2.5 has another flaw
        self.assertEqual((filho["fix"], filho["via"], filho["direct"]), ("0.5.1", ["web"], False))
        self.assertEqual(r["outdated"][0]["latest"], "2.0.0")  # pre-release ignored
        self.assertEqual(r["outdated"][0]["same_major"], "1.4.0")
        self.assertIn("FIM DO SUPORTE", r["runtimes"][0]["support"])
        self.assertEqual(r["private_skipped"], 1)
        text = sc.markdown(r, 30)
        self.assertIn("EXPLORADA ATIVAMENTE", text)
        self.assertNotIn("interno", text)

    def test_unreachable_sources_are_never_reported_as_safe(self):
        def down(*_, **__):
            raise urllib.error.URLError("sem rede")
        sc.fetch = down
        self.write("package-lock.json", LOCK)
        r = self.run_check()
        self.assertEqual((r["vulnerable"], r["unchecked"]), ([], 3))
        self.assertIn("NÃO foram verificados", sc.markdown(r, 30))

    def test_npm_fallback(self):
        def no_osv(url, body=None, timeout=0):
            if "osv.dev" in url:
                raise urllib.error.URLError("bloqueado")
            if "advisories/bulk" in url:
                return {"web": [{"url": "https://github.com/advisories/GHSA-aaaa", "title": "x", "severity": "high",
                                 "vulnerable_versions": ">=1.0.0 <1.2.5 || >=2.0.0 <2.0.3"}]}
            return fake(url, body)
        sc.fetch = no_osv
        self.write("package-lock.json", LOCK)
        r = self.run_check()
        self.assertEqual([(p["name"], p["fix"], p["fix_verified"]) for p in r["vulnerable"]], [("web", "1.2.5", True)])

    def test_offline_asks_nothing(self):
        sc.fetch = None
        self.write("package-lock.json", LOCK)
        self.assertIn("Modo offline", sc.markdown(self.run_check(offline=True), 30))

    def test_lockfiles_of_other_ecosystems(self):
        self.write("a/requirements.txt", "Django==4.2.1\nrequests>=2\n# nada==1\n")
        self.write("b/pyproject.toml", '[project]\ndependencies = ["fastapi>=0.1"]\n')
        self.write("b/uv.lock", '[[package]]\nname = "fastapi"\nversion = "0.110.0"\nsource = { registry = "https://pypi.org/simple" }\n\n'
                                '[[package]]\nname = "segredo"\nversion = "1.0"\nsource = { registry = "https://pypi.empresa.local" }\n')
        self.write("c/Cargo.toml", '[dependencies]\nserde = "1"\n')
        self.write("c/Cargo.lock", '[[package]]\nname = "meu"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\n'
                                   'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
        self.write("d/go.mod", "module x\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/net v0.10.0 // indirect\n)\n")
        self.write("e/composer.json", {"require": {"laravel/framework": "^10"}})
        self.write("e/composer.lock", {"packages": [{"name": "laravel/framework", "version": "v10.1.0"}]})
        self.write("f/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.1)\n      rack (>= 2)\n    rack (2.2.3)\n\nDEPENDENCIES\n  rails (~> 7)\n")
        self.write("g/package.json", {"dependencies": {"next": "14"}, "devDependencies": {"@t/x": "1"}})
        self.write("g/pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n\n  '@t/x@1.0.0':\n    resolution: {}\n\n  next@14.2.5(react@18.0.0):\n    resolution: {}\n\nsnapshots:\n\n  next@14.2.5: {}\n")
        self.write("h/package.json", {"dependencies": {"web": "1"}})
        self.write("h/yarn.lock", '# yarn lockfile v1\n\n"@a/b@^1.0.0", "@a/b@^1.1.0":\n  version "1.1.0"\n  resolved "https://registry.yarnpkg.com/@a/b"\n\nweb@1:\n  version "1.2.0"\n')
        self.write("i/pom.xml", "<project><properties><v>3.1.0</v></properties><dependency><groupId>org.a</groupId><artifactId>b</artifactId><version>${v}</version></dependency></project>")
        p = self.inventory()
        for key, direct in ((("pypi", "django", "4.2.1"), True), (("pypi", "fastapi", "0.110.0"), True), (("cargo", "serde", "1.0.200"), True),
                            (("go", "github.com/gin-gonic/gin", "v1.9.0"), True), (("go", "golang.org/x/net", "v0.10.0"), False),
                            (("packagist", "laravel/framework", "10.1.0"), True), (("rubygems", "rails", "7.0.1"), True),
                            (("rubygems", "rack", "2.2.3"), False), (("npm", "next", "14.2.5"), True), (("npm", "@t/x", "1.0.0"), True),
                            (("npm", "@a/b", "1.1.0"), False), (("npm", "web", "1.2.0"), True), (("maven", "org.a:b", "3.1.0"), True)):
            self.assertIn(key, p)
            self.assertEqual(p[key]["direct"], direct, key)
        self.assertEqual(len(p), 13)
        self.assertEqual(sc.Inventory(self.dir).scan().unlocked, ["a/requirements.txt", "i/pom.xml"])

    def test_private_packages_are_not_collected(self):
        self.write("a/package.json", {"dependencies": {"@corp/x": "1", "ok": "1"}})
        self.write("a/pnpm-lock.yaml", "packages:\n\n  '@corp/x@1.0.0':\n    resolution: {tarball: https://npm.corp.local/x.tgz}\n\n  ok@1.0.0:\n    resolution: {integrity: z}\n")
        self.write("b/.npmrc", "@fechado:registry=https://npm.corp.local/\n")
        self.write("b/package-lock.json", {"packages": {"": {}, "node_modules/@fechado/y": {"version": "1.0.0"}}})
        self.write("c/.yarnrc.yml", 'npmScopes:\n  outro:\n    npmRegistryServer: "https://npm.corp.local"\n')
        self.write("c/yarn.lock", '"@outro/z@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "@outro/z@npm:1.0.0"\n')
        self.write("d/requirements.txt", "--index-url https://pypi.corp.local/simple\nsegredo==1.0\n")
        self.write("e/Gemfile.lock", "GEM\n  remote: https://gems.corp.local/\n  specs:\n    interna (1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.0)\n")
        self.write("f/composer.lock", {"packages": [{"name": "corp/x", "version": "1.0", "dist": {"url": "https://git.corp.local/x"}},
                                                    {"name": "pub/y", "version": "1.0", "dist": {"url": "x"}, "notification-url": "https://packagist.org/downloads/"}]})
        self.write("g/pubspec.lock", 'packages:\n  interno:\n    dependency: "direct main"\n    description:\n      name: interno\n      url: "https://pub.corp.local"\n    source: hosted\n    version: "1.0.0"\n')
        self.write("h/go.mod", "module x\n\nrequire (\n\tgithub.com/corp/fechado v1.0.0\n\tgithub.com/a/b v1.0.0\n)\n\nreplace github.com/a/b => github.com/a/b v1.2.3\n")
        inv = sc.Inventory(self.dir, ["github.com/corp/*"]).scan()
        self.assertEqual({(n, v) for _, n, v in inv.pkgs}, {("ok", "1.0.0"), ("rack", "2.0.0"), ("pub/y", "1.0"), ("github.com/a/b", "v1.2.3")})
        self.assertEqual(inv.private, 8)

    def test_nothing_unread_looks_clean(self):
        self.write("a/build.gradle", "x")
        self.write("b/pyproject.toml", '[project]\ndependencies = [\n  "django==1.0",\n]\n')
        self.write("c/Gemfile", "x")
        self.write("d/package-lock.json", {"packages": {"": {}, "apps/web": {}}})
        self.write("d/apps/web/package.json", {"dependencies": {"x": "1"}})
        self.write("d/functions/package.json", {"dependencies": {"lodash": "4.17.0"}})
        self.assertEqual(sorted(sc.Inventory(self.dir).scan().unlocked), ["a/build.gradle", "b/pyproject.toml", "c/Gemfile", "d/functions/package.json"])

    def test_parser_traps(self):
        self.write("a/pom.xml", "<dependency><groupId>log</groupId><artifactId>core</artifactId><version>2.14.1</version>"
                                "<exclusions><exclusion><groupId>junit</groupId><artifactId>junit</artifactId></exclusion></exclusions></dependency>")
        self.write("b/requirements.txt", "\ufeffdjango==1.0\nflask===0.5\nfoo==1.*\n")
        self.write("c/pyproject.toml", '[tool.poetry]\ndescription = "idna helper"\n\n[tool.poetry.dependencies]\nrequests = "^2"\n')
        self.write("c/poetry.lock", '[[package]]\nname = "idna"\nversion = "3.0"\n\n[[package]]\nname = "requests"\nversion = "2.0"\n')
        self.write("d/Cargo.toml", '[dependencies.tokio]\nversion = "1"\n')
        self.write("d/Cargo.lock", '[[package]]\nname = "tokio"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')
        self.write("e/package.json", {"dependencies": {"foo": "npm:bar@^1", "lodash": "^4"}})
        self.write("e/yarn.lock", 'foo@npm:bar@^1:\n  version "1.0.0"\n\nlodash@^3:\n  version "3.0.0"\n\nlodash@^4:\n  version "4.0.0"\n')
        self.write("f/Pipfile.lock", {"_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]}, "default": {"django": {"version": "==1.0", "index": "pypi"}}})
        self.write("g/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.13.0-x86_64-darwin)\n")
        p = self.inventory()
        for key, direct in ((("maven", "log:core", "2.14.1"), True), (("pypi", "django", "1.0"), True), (("pypi", "flask", "0.5"), True),
                            (("pypi", "idna", "3.0"), False), (("pypi", "requests", "2.0"), True), (("cargo", "tokio", "1.0.0"), True),
                            (("npm", "bar", "1.0.0"), None), (("npm", "lodash", "3.0.0"), False), (("npm", "lodash", "4.0.0"), True),
                            (("rubygems", "nokogiri", "1.13.0"), False)):
            self.assertIn(key, p)
            if direct is not None:
                self.assertEqual(p[key]["direct"], direct, key)
        self.assertEqual(len(p), 10)

    def test_suggests_only_published_stable_versions(self):
        VERSIONS["web"], old = ["1.2.0", "2.0.0-rc.1", "2.0.0", "2.0.1"], VERSIONS["web"]
        ranges = ADVISORIES["GHSA-aaaa"]["affected"][0]["ranges"]
        ADVISORIES["GHSA-aaaa"]["affected"][0]["ranges"] = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0-rc.1"}]}]
        try:
            self.write("package-lock.json", LOCK)
            self.assertEqual(self.run_check()["vulnerable"][0]["fix"], "2.0.0")
        finally:
            VERSIONS["web"], ADVISORIES["GHSA-aaaa"]["affected"][0]["ranges"] = old, ranges

    def test_failed_sources_do_not_read_as_zero(self):
        def no_kev(url, body=None, timeout=0):
            if "cisa" in url:
                raise sc.http.client.IncompleteRead(b"x")
            return fake(url, body)
        sc.fetch = no_kev
        self.write("package-lock.json", LOCK)
        text = sc.markdown(self.run_check(), 30)
        self.assertIn("exploração ativa NÃO verificada", text)
        self.assertNotIn("0 explorada(s)", text)

    def test_release_suffixes(self):
        for v in ("4.1.100.Final", "5.3.18.RELEASE", "32.0.0-jre", "1.0.post1"):
            self.assertFalse(sc.is_pre(v), v)
        for v in ("1.0.0-rc.1", "2.0b1", "1.0.dev3", "3.0.0-beta"):
            self.assertTrue(sc.is_pre(v), v)
        self.assertLess(sc.vkey("1.2.0-beta.2"), sc.vkey("1.2.0-beta.10"))
        self.assertLess(sc.vkey("1.2.0-rc.1"), sc.vkey("1.2"))
        self.assertEqual(sc.vkey("1.2.0"), sc.vkey("v1.2"))
        self.assertNotEqual(sc.major("0.3.1"), sc.major("0.4.0"))
        self.assertTrue(sc.in_range("2.0.1", ">=1.0.0 <1.2.5 || >=2.0.0 <2.0.3"))
        self.assertFalse(sc.in_range("1.3.0", ">=1.0.0 <1.2.5 || >=2.0.0 <2.0.3"))
        self.assertEqual(sc.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(sc.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)

    def test_broken_lockfile_is_reported(self):
        self.write("package-lock.json", "{quebrado")
        self.assertIn("Não foi possível ler package-lock.json", sc.markdown(self.run_check(), 30))


if __name__ == "__main__":
    unittest.main()
