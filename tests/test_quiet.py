"""The full output stays in the file; the conversation gets the result, the errors and the end."""
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugins", "devsecapp", "scripts", "quiet.py")


class Quiet(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.realpath(self.tmp.name)

    def go(self, code, *args):
        return subprocess.run([sys.executable, SCRIPT, *args, "--", sys.executable, "-c", code], cwd=self.dir,
                              capture_output=True, text=True, encoding="utf-8", timeout=60)

    def logs(self):
        folder = os.path.join(self.dir, ".devsecapp", "logs")
        return [os.path.join(folder, f) for f in sorted(os.listdir(folder)) if f.endswith(".log")]

    def test_short_output_is_shown_whole(self):
        r = self.go("print('um'); print('dois')")
        self.assertEqual(r.returncode, 0)
        self.assertIn("um\ndois", r.stdout)
        self.assertNotIn("CORTADO", r.stdout)

    def test_long_output_keeps_errors_end_code_and_full_log(self):
        r = self.go("import sys\nfor i in range(5000): print('linha', i, 'AssertionError: total errado' if i == 1234 else 'ok 0 errors')\nprint('fim'); sys.exit(3)")
        self.assertEqual(r.returncode, 3)
        self.assertIn("FALHOU (código 3)", r.stdout)
        self.assertIn("1235: linha 1234 AssertionError", r.stdout)
        self.assertIn("5001: fim", r.stdout)
        self.assertIn("CORTADO", r.stdout)
        self.assertLess(len(r.stdout), 4600)
        with open(self.logs()[0], encoding="utf-8") as fh:
            self.assertEqual(len(fh.readlines()), 5001)

    def test_secrets_are_masked_on_screen(self):
        samples = {"API_KEY=abcd1234efgh": "abcd1234", "postgres://u:se@gredo9@h/db": "gredo9", "Authorization: Basic dXNlcjpw": "dXNlcjpw",
                   "AWS_SECRET_ACCESS_KEY=wJalrXUt": "wJalr", "usa " + "sk_" + "live_abcdefgh123": "abcdefgh", "x " + "gh" + "p_" + "a1" * 12: "a1a1", "Bearer zzzz9999": "zzzz",
                   "pwd=curta9": "curta9", 'senha: "duas palavras"': "palavras", "-----BEGIN PRIVATE KEY-----\nMIIcorpo\n-----END PRIVATE KEY-----": "MIIcorpo"}
        for text, secret in samples.items():
            self.assertNotIn(secret, self.go(f"print({text!r})").stdout, text)

    def test_failures_of_common_tools_are_found(self):
        for line in ("● soma › deve somar", "TypeError: x is undefined", "npm ERR! code 1", "  2 failing", "Erros: 3", "1 failed, 0 errors", "a1.ts(3,5): error TS2322: x", "--- FAIL: TestSoma"):
            r = self.go(f"print('ok\\n' * 50 + {line!r} + '\\n' + 'pilha\\n' * 2000)")
            self.assertIn(line, r.stdout)

    def test_late_error_survives_many_early_ones_and_files_stay_apart(self):
        r = self.go("for i in range(900): print('error comum', i)\nprint('a1.ts: error x'); print('a2.ts: error x')\nprint('fim\\n' * 800)")
        self.assertIn("a1.ts: error x", r.stdout)
        self.assertIn("a2.ts: error x", r.stdout)

    @unittest.skipIf(os.name == "nt", "signals need POSIX")
    def test_signal_and_vanished_log(self):
        self.assertEqual(self.go("import os; os.kill(os.getpid(), 9)").returncode, 137)
        r = self.go("import shutil, sys; shutil.rmtree('.devsecapp'); print('oi'); sys.exit(7)")
        self.assertEqual((r.returncode, "oi" in r.stdout), (7, True))

    def test_parallel_runs_and_foreign_ignore_file(self):
        folder = os.path.join(self.dir, ".devsecapp", "logs")
        os.makedirs(os.path.join(folder, "20200101-000000-1-x.log"))
        open(os.path.join(folder, ".gitignore"), "w").close()
        for i in range(35):
            open(os.path.join(folder, f"20210101-0000{i:02d}-1-x.log"), "w").close()
        jobs = [subprocess.Popen([sys.executable, SCRIPT, "--", sys.executable, "-c", "print(1)"], cwd=self.dir, stdout=subprocess.DEVNULL) for _ in range(12)]
        self.assertEqual({j.wait() for j in jobs}, {0})
        with open(os.path.join(folder, ".gitignore")) as fh:
            self.assertEqual(fh.read(), "*\n")

    def test_logs_are_ignored_by_git_and_limited(self):
        self.go("print(1)")
        folder = os.path.join(self.dir, ".devsecapp", "logs")
        for i in range(40):
            open(os.path.join(folder, f"20200101-0000{i:02d}-1-x.log"), "w").close()
        self.go("print(1)")
        self.assertLessEqual(len(self.logs()), 30)
        with open(os.path.join(folder, ".gitignore")) as fh:
            self.assertEqual(fh.read(), "*\n")

    def test_missing_command_and_huge_line(self):
        r = subprocess.run([sys.executable, SCRIPT, "--", "comando-que-nao-existe"], cwd=self.dir, capture_output=True, text=True, encoding="utf-8")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        self.assertLess(len(self.go("print('x' * 3_000_000)").stdout), 12000)

    @unittest.skipIf(os.name == "nt", "links need POSIX")
    def test_linked_folder_is_refused(self):
        out = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, out)
        os.symlink(out, os.path.join(self.dir, ".devsecapp"))
        self.assertNotEqual(self.go("print(1)").returncode, 0)
        self.assertEqual(os.listdir(out), [])


if __name__ == "__main__":
    unittest.main()
