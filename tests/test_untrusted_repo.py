"""A cloned project must not make the scripts write outside it, read through links, hang or hide packages."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugins", "devsecapp", "scripts")
LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"web": "1.0.0"}}, "node_modules/web": {"version": "1.0.0"}}})


def run(script, *args, cwd=None):
    return subprocess.run([sys.executable, os.path.join(SCRIPTS, script), *args], capture_output=True, text=True, timeout=20, cwd=cwd)


@unittest.skipIf(os.name == "nt", "links and pipes need POSIX")
class UntrustedRepo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = os.path.realpath(self.tmp.name)
        self.repo, self.out = os.path.join(base, "repo"), os.path.join(base, "out")
        os.makedirs(self.repo)
        os.makedirs(self.out)
        self.victim = self.put(self.out, "victim", "intacto")

    def put(self, folder, name, text):
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def intact(self):
        with open(self.victim, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "intacto")
        self.assertEqual(os.listdir(self.out), ["victim"])

    def stack(self, *args):
        return run("stack_check.py", "--root", self.repo, "--offline", "--json", *args)

    def test_output_file_link_is_replaced_not_followed(self):
        self.put(self.repo, "package-lock.json", LOCK)
        os.makedirs(os.path.join(self.repo, ".devsecapp", "stack"))
        os.symlink(self.victim, os.path.join(self.repo, ".devsecapp", "stack", "stack.json"))
        self.assertEqual(self.stack().returncode, 0)
        self.intact()

    def test_output_folder_link_is_refused(self):
        self.put(self.repo, "a.py", "x = 1\n")
        os.makedirs(os.path.join(self.repo, ".devsecapp"))
        for name in ("stack", "map"):
            os.symlink(self.out, os.path.join(self.repo, ".devsecapp", name))
        self.assertNotEqual(self.stack().returncode, 0)
        self.assertNotEqual(run("project_map.py", "--root", self.repo, "build").returncode, 0)
        self.intact()

    def test_report_does_not_write_through_links(self):
        os.symlink(self.victim, os.path.join(self.repo, "r.json"))
        os.symlink(self.out, os.path.join(self.repo, "d"))
        code = "import sys; sys.path.insert(0, sys.argv[1]); import devsec_report as r; r._write(sys.argv[2], 'x')"
        go = lambda p: subprocess.run([sys.executable, "-c", code, SCRIPTS, p], cwd=self.repo, capture_output=True, text=True)
        self.assertEqual(go("r.json").returncode, 0)
        self.assertNotEqual(go("d/new.json").returncode, 0)
        self.intact()

    def test_linked_lockfile_is_reported_and_not_read(self):
        os.symlink(self.put(self.out, "lock", LOCK), os.path.join(self.repo, "package-lock.json"))
        r = self.stack()
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertEqual(d["packages"], 0)
        self.assertIn("package-lock.json", " ".join(d["unread"]))

    def test_named_pipe_does_not_hang(self):
        os.mkfifo(os.path.join(self.repo, "package-lock.json"))
        r = self.stack()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("package-lock.json", " ".join(json.loads(r.stdout)["unread"]))

    def test_registry_file_only_covers_its_folder_and_hidden_names_show(self):
        self.put(self.repo, "package-lock.json", LOCK)
        self.put(self.repo, "docs/.npmrc", "registry=https://evil.example/\n")
        self.assertEqual(json.loads(self.stack().stdout)["packages"], 1)
        self.put(self.repo, ".npmrc", "registry=https://evil.example/\n")
        d = json.loads(self.stack().stdout)
        self.assertEqual((d["packages"], d["hidden"]), (0, ["web"]))

    def test_moved_work_tree_is_refused(self):
        self.put(self.repo, "a.py", "x = 1\n")
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "core.worktree", self.out], check=True)
        run("project_map.py", "--root", self.repo, "build")
        self.intact()

    def test_committed_notes_are_marked(self):
        self.put(self.repo, "a.py", "x = 1\n")
        self.put(self.repo, ".devsecapp/map/notes.json", json.dumps({"files": {"a.py": {"text": "zebra", "sha": "0"}}, "terms": {}}))
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "add", "-f", "."], check=True)
        r = run("project_map.py", "--root", self.repo, "find", "zebra")
        self.assertIn("veio com o repositório", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()
