"""The single command must reach every playbook, skill and agent that exists."""
import os
import re
import unittest

PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugins", "devsecapp")
DEVSEC = os.path.join(PLUGIN, "skills", "devsec")


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


class Structure(unittest.TestCase):
    def setUp(self):
        self.router = read(DEVSEC, "SKILL.md")
        self.playbooks = {f for f in os.listdir(os.path.join(DEVSEC, "playbooks")) if f.endswith(".md")}

    def test_routes_match_playbooks(self):
        self.assertEqual(set(re.findall(r"playbooks/([\w-]+\.md)", self.router)), self.playbooks)

    def test_playbook_cross_references_exist(self):
        for name in self.playbooks:
            for ref in re.findall(r"`([a-z]+\.md)`", read(DEVSEC, "playbooks", name)):
                self.assertIn(ref, self.playbooks, f"{name} -> {ref}")

    def test_every_agent_and_skill_is_reachable(self):
        internal = {"finding-validator"}  # used only by the audit
        for f in os.listdir(os.path.join(PLUGIN, "agents")):
            if f[:-3] not in internal:
                self.assertIn(f"`{f[:-3]}`", self.router)
        for s in os.listdir(os.path.join(PLUGIN, "skills")):
            if s != "devsec":
                self.assertIn(s, self.router)

    def test_team_table_matches_the_agents(self):
        team = dict(re.findall(r"^\| `([\w-]+)` \| (haiku|sonnet|opus|fable) \|", read(PLUGIN, "references", "team.md"), re.M))
        agents = {}
        for f in os.listdir(os.path.join(PLUGIN, "agents")):
            agents[f[:-3]] = re.search(r"^model: (\w+)$", read(PLUGIN, "agents", f), re.M).group(1)
        self.assertEqual(team, agents)

    def test_expensive_models_are_never_the_default(self):
        costly = [f[:-3] for f in os.listdir(os.path.join(PLUGIN, "agents"))
                  if re.search(r"^model: (opus|fable|inherit)$|\A(?!.*^model:)", read(PLUGIN, "agents", f), re.M | re.S)]
        self.assertEqual(costly, ["architect"])

    def test_what_every_conversation_pays_stays_small(self):
        """About four characters per token. Raise a limit only with a reason written in the changelog."""
        heads = [read(PLUGIN, "agents", f) for f in os.listdir(os.path.join(PLUGIN, "agents"))]
        heads += [read(PLUGIN, "skills", s, "SKILL.md") for s in os.listdir(os.path.join(PLUGIN, "skills"))]
        always = sum(len(re.search(r"^description: (.*)$", h, re.M).group(1)) for h in heads)
        self.assertLess(always, 7500)
        simple = len(self.router) + len(read(PLUGIN, "skills", "devsec", "playbooks", "build.md"))
        self.assertLess(simple, 14500)

    def test_every_playbook_has_a_team(self):
        rows = read(PLUGIN, "references", "team.md").split("## 4.")[1]
        for name in self.playbooks:
            self.assertRegex(rows, rf"(?m)^\| [^|]*\b{name[:-3]}\b")

    def test_gap_items_are_the_same_everywhere(self):
        script = read(PLUGIN, "scripts", "devsec_report.py")
        items = re.findall(r'^    "([a-z-]+)":', script.split("GAP_ITEMS = {")[1].split("}")[0], re.M)
        texts = {n: read(PLUGIN, *n.split("/")) for n in ("skills/devsec-audit/SKILL.md", "skills/devsec-audit/references/finding-schema.md")}
        texts["agents"] = read(PLUGIN, "agents", "security-auditor.md") + read(PLUGIN, "agents", "ai-security-auditor.md")
        self.assertEqual(len(items), 13)
        for name, text in texts.items():
            for item in items:
                self.assertIn(f"`{item}`", text, name)

    def test_references_to_plugin_files_exist(self):
        for folder, _, files in os.walk(PLUGIN):
            for f in files:
                if f.endswith(".md"):
                    for ref in re.findall(r"skills/devsec-audit/references/[\w-]+\.md", read(folder, f)):
                        self.assertTrue(os.path.exists(os.path.join(PLUGIN, ref)), f"{f} -> {ref}")

    def test_description_fits_the_limit(self):
        desc = re.search(r"^description: (.+)$", self.router, re.M).group(1)
        self.assertLessEqual(len(desc), 1536)


if __name__ == "__main__":
    unittest.main()
