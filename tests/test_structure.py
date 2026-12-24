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

    def test_description_fits_the_limit(self):
        desc = re.search(r"^description: (.+)$", self.router, re.M).group(1)
        self.assertLessEqual(len(desc), 1536)


if __name__ == "__main__":
    unittest.main()
