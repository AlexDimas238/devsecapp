"""Tests for plugins/devsecapp/scripts/devsec_report.py (stdlib only)."""
import datetime as dt
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(ROOT, "plugins", "devsecapp")
SCRIPT = os.path.join(PLUGIN, "scripts", "devsec_report.py")

spec = importlib.util.spec_from_file_location("devsec_report", SCRIPT)
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


def finding(**kw):
    base = {"id": "SEC-001", "agent": "security-auditor", "category": "security", "severity": "high",
            "title": "SQL injection in search", "file": "app/api/search/route.ts", "line": 5, "rule": "CWE-89",
            "refs": ["CWE-89"], "evidence": "confirmed", "failure_scenario": "x", "fix": "y", "verify": "z"}
    base.update(kw)
    return base


def jload(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def jdump(obj, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def run(*args, cwd=None):
    return subprocess.run([sys.executable, SCRIPT, *args], cwd=cwd, capture_output=True, text=True, check=True)


class Fingerprint(unittest.TestCase):
    def test_stable_across_line_and_number_changes(self):
        a = R.normalize(finding(line=5, title="SQL injection in search (3 places)"))
        b = R.normalize(finding(line=42, title="SQL injection in search (7 places)", file="./app/api/search/route.ts"))
        self.assertEqual(a["fingerprint"], b["fingerprint"])

    def test_changes_with_file_or_rule(self):
        a = R.normalize(finding())
        self.assertNotEqual(a["fingerprint"], R.normalize(finding(file="other.ts"))["fingerprint"])
        self.assertNotEqual(a["fingerprint"], R.normalize(finding(rule="CWE-79"))["fingerprint"])

    def test_bad_severity_and_line_are_normalized(self):
        f = R.normalize(finding(severity="URGENT", line="abc"))
        self.assertEqual(f["severity"], "info")
        self.assertEqual(f["line"], 1)


class Merge(unittest.TestCase):
    def test_dedupes_same_issue_from_two_agents(self):
        raw = [finding(), finding(id="CR-001", agent="code-reviewer", category="security", severity="medium",
                                  title="Query built with string concat", line=6, evidence="suspected")]
        out = R.merge_findings(raw)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "high")
        self.assertEqual(out[0]["agents"], ["code-reviewer", "security-auditor"])

    def test_validation_applies_confidence_verdict_and_severity(self):
        raw = [finding(), finding(id="SEC-002", file="b.ts", rule="CWE-79", title="XSS")]
        val = [{"id": "SEC-001", "confidence": 92, "severity": "critical", "reason": "traced"},
               {"id": "SEC-002", "confidence": 15, "reason": "escaped"}]
        out = {f["id"]: f for f in R.merge_findings(raw, val)}
        self.assertEqual(out["SEC-001"]["verdict"], "confirmed")
        self.assertEqual(out["SEC-001"]["severity"], "critical")
        self.assertEqual(out["SEC-001"]["original_severity"], "high")
        self.assertEqual(out["SEC-002"]["verdict"], "refuted")


class Score(unittest.TestCase):
    def test_critical_caps_overall_at_D(self):
        s = R.compute_score([R.normalize(finding(severity="critical", confidence=95, verdict="confirmed"))])
        self.assertLessEqual(s["overall"]["points"], 59)
        self.assertEqual(s["overall"]["grade"], "D")

    def test_high_caps_overall_at_C(self):
        s = R.compute_score([R.normalize(finding(confidence=90, verdict="confirmed"))])
        self.assertEqual(s["overall"]["grade"], "C")

    def test_low_confidence_and_refuted_do_not_count(self):
        fs = [R.normalize(finding(severity="critical", confidence=60, verdict="plausible")),
              R.normalize(finding(id="X", file="z.ts", severity="critical", confidence=10, verdict="refuted"))]
        self.assertEqual(R.compute_score(fs)["overall"]["grade"], "A")

    def test_dimensions_not_run_are_marked(self):
        s = R.compute_score([], agents_run=["security-auditor"])
        self.assertTrue(s["dimensions"]["security"]["ran"])
        self.assertFalse(s["dimensions"]["a11y"]["ran"])
        self.assertEqual(s["dimensions"]["a11y"]["grade"], "—")


class Sarif(unittest.TestCase):
    def test_structure_and_threshold(self):
        fs = [R.normalize(finding(confidence=95, verdict="confirmed")),
              R.normalize(finding(id="B", file="b.ts", confidence=40, verdict="refuted"))]
        doc = R.to_sarif(fs)
        self.assertEqual(doc["version"], "2.1.0")
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        r = results[0]
        self.assertEqual(r["level"], "error")
        self.assertIn("devsecapp/v1", r["partialFingerprints"])
        self.assertEqual(r["locations"][0]["physicalLocation"]["region"]["startLine"], 5)
        rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertIn("security-severity", rule["properties"])


class Pipeline(unittest.TestCase):
    def test_extract_merge_baseline_score_report(self):
        with tempfile.TemporaryDirectory() as d:
            agents = os.path.join(d, "agents"); os.makedirs(agents)
            with open(os.path.join(agents, "sec.md"), "w") as fh:
                fh.write("report\n```devsecapp-findings\n" + json.dumps([finding()]) + "\n```\n")
            with open(os.path.join(agents, "validator-1.md"), "w") as fh:
                fh.write("```devsecapp-validation\n" + json.dumps([{"id": "SEC-001", "confidence": 90}]) + "\n```\n")
            run("extract", os.path.join(agents, "*.md"), "--out", "raw.json", "--validation-out", "val.json", cwd=d)
            run("merge", "--findings", "raw.json", "--validation", "val.json", "--out", "f.json", cwd=d)
            run("baseline", "--findings", "f.json", "--dir", ".devsecapp", "--update", "--summary-out", "b.json", cwd=d)
            self.assertEqual(jload(os.path.join(d, "b.json"))["new"], 1)
            run("score", "--findings", "f.json", "--dir", ".devsecapp", "--out", "s.json", cwd=d)
            run("report", "--findings", "f.json", "--score", "s.json", "--baseline-summary", "b.json", "--out", "r.md", cwd=d)
            with open(os.path.join(d, "r.md"), encoding="utf-8") as fh:
                report = fh.read()
            self.assertIn("Nota geral", report)
            self.assertIn("SQL injection in search", report)
            # second run without the finding → it shows as fixed
            jdump([], os.path.join(d, "empty.json"))
            run("baseline", "--findings", "empty.json", "--dir", ".devsecapp", "--update", "--summary-out", "b2.json", cwd=d)
            self.assertEqual(len(jload(os.path.join(d, "b2.json"))["fixed"]), 1)

    def test_accepted_fingerprints_are_hidden(self):
        with tempfile.TemporaryDirectory() as d:
            f = R.normalize(finding())
            os.makedirs(os.path.join(d, ".devsecapp"))
            jdump([{"fingerprint": f["fingerprint"], "reason": "accepted"}], os.path.join(d, ".devsecapp", "accepted.json"))
            jdump([f], os.path.join(d, "f.json"))
            run("baseline", "--findings", "f.json", "--dir", ".devsecapp", "--summary-out", "b.json", cwd=d)
            self.assertEqual(jload(os.path.join(d, "f.json")), [])
            self.assertEqual(jload(os.path.join(d, "b.json"))["suppressed_accepted"], 1)


class Eval(unittest.TestCase):
    def test_metrics_on_seeded_truth(self):
        truth = os.path.join(PLUGIN, "evals", "seeded", "expected.json")
        with tempfile.TemporaryDirectory() as d:
            fs = [finding(file="app/api/search/route.ts", line=5, rule="CWE-89", refs=["CWE-89"], confidence=95, verdict="confirmed"),
                  finding(id="FP", file="app/api/products/route.ts", line=8, rule="CWE-20", refs=["CWE-20"], title="noise", confidence=85)]
            jdump(fs, os.path.join(d, "f.json"))
            out = json.loads(run("eval", "--findings", "f.json", "--truth", truth, cwd=d).stdout)
            self.assertEqual(out["true_positives"], 1)
            self.assertEqual(out["false_positives_on_clean_files"], 1)
            self.assertAlmostEqual(out["precision"], 0.5)
            self.assertEqual(out["expected"], len(jload(truth)["expected"]))


class Freshness(unittest.TestCase):
    today = dt.date(2026, 11, 28)

    def test_age_text(self):
        self.assertEqual(R._age_pt(26), "há 26 dias")
        self.assertEqual(R._age_pt(61), "há 2 meses")
        self.assertEqual(R._age_pt(400), "há 1 ano e 1 mês")

    def test_outdated_item(self):
        item = {"id": "owasp-asvs", "name": "OWASP ASVS", "in_use": "5.0.0", "latest": "5.1.0",
                "releases": [{"version": "5.1.0", "date": "2026-09-15"}, {"version": "5.0.0", "date": "2025-05-30"},
                             {"version": "4.0.3", "date": "2021-10-28"}]}
        r = R.assess(item, self.today)
        self.assertTrue(r["outdated"])
        self.assertEqual(r["latest_age"], "há 2 meses")
        self.assertEqual(r["versions_behind"], 1)
        self.assertEqual(r["releases_last_12_months"], 1)

    def test_without_runtime_latest_item_is_current(self):
        item = {"id": "wcag", "name": "WCAG", "in_use": "2.2", "releases": [{"version": "2.2", "date": "2023-10-05"}]}
        self.assertFalse(R.assess(item, self.today)["outdated"])

    def test_draft_is_reported_but_not_latest(self):
        item = {"id": "nist-ssdf", "name": "SSDF", "in_use": "1.1",
                "releases": [{"version": "1.2", "date": "2025-12-17", "draft": True}, {"version": "1.1", "date": "2022-02-03"}]}
        r = R.assess(item, self.today)
        self.assertFalse(r["outdated"])
        self.assertEqual(r["draft_available"], "1.2")

    def test_cadence_labels(self):
        monthly = [self.today - dt.timedelta(days=30 * i) for i in range(8)]
        self.assertTrue(R.cadence(monthly, self.today)["cadence"].startswith("frequente"))
        stalled = [dt.date(2019, 1, 1), dt.date(2019, 3, 1), dt.date(2019, 5, 1)]
        self.assertTrue(R.cadence(stalled, self.today)["maintenance"].startswith("parado"))

    def test_knowledge_file_is_valid_and_current(self):
        kj = jload(os.path.join(PLUGIN, "references", "knowledge.json"))
        ids = [i["id"] for i in kj["items"]]
        self.assertEqual(len(ids), len(set(ids)))
        for it in kj["items"]:
            for key in ("id", "name", "kind", "in_use", "source", "releases"):
                self.assertIn(key, it, it.get("id"))
            self.assertFalse(R.assess(it, self.today)["outdated"], it["id"])

    def test_decision_suppresses_question_for_same_version_only(self):
        with tempfile.TemporaryDirectory() as d:
            items = [{"id": "npm:next", "name": "next", "in_use": "15.0.0", "latest": "16.3.2",
                      "releases": [{"version": "16.3.2", "date": "2026-11-02"}, {"version": "15.0.0", "date": "2024-10-21"}]}]
            jdump(items, os.path.join(d, "i.json"))
            jdump({"npm:next": {"version": "16.3.2", "decision": "continue-current"}}, os.path.join(d, "o.json"))
            out = json.loads(run("freshness", "--items", "i.json", "--overrides", "o.json", "--today", "2026-11-28", cwd=d).stdout)
            self.assertFalse(out[0]["needs_approval"])
            jdump({"npm:next": {"version": "16.2.0", "decision": "continue-current"}}, os.path.join(d, "o.json"))
            out = json.loads(run("freshness", "--items", "i.json", "--overrides", "o.json", "--today", "2026-11-28", cwd=d).stdout)
            self.assertTrue(out[0]["needs_approval"])

    def test_npm_releases_ignores_prereleases(self):
        with tempfile.TemporaryDirectory() as d:
            jdump({"created": "2016-01-01T00:00:00Z", "15.0.0": "2024-10-21T00:00:00Z", "16.3.2": "2026-11-02T00:00:00Z",
                   "16.4.0-canary.1": "2026-11-25T00:00:00Z"}, os.path.join(d, "t.json"))
            item = json.loads(run("npm-releases", "--time-json", "t.json", "--package", "next", "--in-use", "15.0.0", cwd=d).stdout)
            self.assertEqual(item["latest"], "16.3.2")


class Gaps(unittest.TestCase):
    def test_merge_keeps_worst_status_and_fills_missing(self):
        out = {g["item"]: g for g in R.merge_gaps([{"item": "rate-limit", "status": "ok"},
                                                   {"item": "rate-limit", "status": "fail", "evidence": "app/api/login/route.ts:3"},
                                                   {"item": "rls-missing", "status": "✅"}])}
        self.assertEqual(out["rate-limit"]["status"], "fail")
        self.assertEqual(out["rls-missing"]["status"], "ok")
        self.assertEqual(out["slopsquatting"]["status"], "partial")
        self.assertEqual(len(out), len(R.GAP_ITEMS))

    def test_extract_and_report_render_block(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "sec.md"), "w") as fh:
                fh.write("```devsecapp-gaps\n" + json.dumps([{"item": "storage-public", "status": "fail",
                         "evidence": "supabase/migrations/1.sql:9", "fix": "public = false"}]) + "\n```\n")
            run("extract", os.path.join(d, "sec.md"), "--out", "raw.json", "--gaps-out", "gaps.json", cwd=d)
            jdump([], os.path.join(d, "f.json"))
            run("report", "--findings", "f.json", "--gaps", "gaps.json", "--out", "r.md", cwd=d)
            with open(os.path.join(d, "r.md"), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("## BaaS / Abuse / AI", text)
            self.assertIn("❌ ausente", text)
            self.assertIn("supabase/migrations/1.sql:9", text)

    def test_report_without_gaps_still_has_block(self):
        with tempfile.TemporaryDirectory() as d:
            jdump([], os.path.join(d, "f.json"))
            out = run("report", "--findings", "f.json", cwd=d).stdout
            self.assertIn("BaaS / Abuse / AI", out)
            self.assertIn("não verificado", out)

    def test_gaps_dimension_counts_toward_security_cap(self):
        s = R.compute_score([R.normalize(finding(category="gaps", severity="critical", confidence=95))])
        self.assertEqual(s["overall"]["grade"], "D")
        self.assertTrue(R.compute_score([], agents_run=["security-auditor"])["dimensions"]["gaps"]["ran"])


class Releases(unittest.TestCase):
    def item(self, eco, data, pkg="pkg", in_use=None):
        with tempfile.TemporaryDirectory() as d:
            jdump(data, os.path.join(d, "r.json"))
            args = ["releases", "--ecosystem", eco, "--json", "r.json", "--package", pkg]
            if in_use:
                args += ["--in-use", in_use]
            return json.loads(run(*args, cwd=d).stdout)

    def test_pypi(self):
        it = self.item("pypi", {"releases": {"2.31.0": [{"upload_time_iso_8601": "2023-05-22T15:00:00Z"}],
                                             "2.32.3": [{"upload_time_iso_8601": "2024-05-29T15:00:00Z"}],
                                             "3.0.0rc1": [{"upload_time_iso_8601": "2026-10-01T00:00:00Z"}]}}, "requests", "2.31.0")
        self.assertEqual(it["latest"], "2.32.3")
        self.assertEqual(it["id"], "pypi:requests")

    def test_rubygems_cargo_pub_hex_packagist_nuget(self):
        self.assertEqual(self.item("rubygems", [{"number": "7.2.1", "created_at": "2024-08-22"}, {"number": "8.0.0.beta1", "created_at": "2024-09-26", "prerelease": True}])["latest"], "7.2.1")
        self.assertEqual(self.item("cargo", {"versions": [{"num": "1.40.0", "created_at": "2024-09-01"}, {"num": "1.41.0", "created_at": "2024-10-01", "yanked": True}]})["latest"], "1.40.0")
        self.assertEqual(self.item("pub", {"versions": [{"version": "1.2.0", "published": "2024-01-01"}, {"version": "1.10.0", "published": "2024-06-01"}]})["latest"], "1.10.0")
        self.assertEqual(self.item("hex", {"releases": [{"version": "1.7.14", "inserted_at": "2024-06-18"}]})["latest"], "1.7.14")
        self.assertEqual(self.item("packagist", {"packages": {"laravel/framework": [{"version": "v11.9.0", "time": "2024-05-21"}]}}, "laravel/framework")["latest"], "11.9.0")
        self.assertEqual(self.item("nuget", {"items": [{"items": [{"catalogEntry": {"version": "13.0.3", "published": "2023-03-08"}}]}]})["latest"], "13.0.3")

    def test_depsdev_format(self):
        it = self.item("go", {"versions": [{"versionKey": {"version": "v1.9.0"}, "publishedAt": "2024-01-01T00:00:00Z"},
                                           {"versionKey": {"version": "v1.10.0"}, "publishedAt": "2024-06-01T00:00:00Z"}]}, "github.com/x/y")
        self.assertEqual(it["latest"], "v1.10.0")


if __name__ == "__main__":
    unittest.main()
