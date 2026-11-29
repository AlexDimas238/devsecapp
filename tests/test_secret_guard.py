"""Tests for the secret-guard PostToolUse hook."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "plugins", "devsecapp", "hooks", "scripts", "secret-guard.sh")

# Built at run time so this test file never contains a literal secret.
FAKE_ANTHROPIC = "sk-" + "ant-api03-" + "A" * 40
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLQ"


@unittest.skipUnless(shutil.which("bash"), "bash not available")
class SecretGuard(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", self.dir], check=False)
        self.env = dict(os.environ, CLAUDE_PROJECT_DIR=self.dir, PATH=os.environ.get("PATH", ""))
        # make the test independent of a locally installed gitleaks
        self.env["PATH"] = ":".join(p for p in self.env["PATH"].split(":") if not shutil.which("gitleaks", path=p))

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def hook(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "w") as fh:
            fh.write(content)
        payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": path}})
        return subprocess.run(["bash", HOOK], input=payload, capture_output=True, text=True, env=self.env)

    def test_blocks_and_masks_api_keys(self):
        r = self.hook("leak.ts", f'const k = "{FAKE_ANTHROPIC}";\nconst a = "{FAKE_AWS}";\n')
        self.assertEqual(r.returncode, 2)
        self.assertIn("Anthropic", r.stderr)
        self.assertIn("AWS", r.stderr)
        self.assertNotIn(FAKE_ANTHROPIC, r.stderr)
        self.assertNotIn(FAKE_AWS, r.stderr)

    def test_one_report_per_line(self):
        r = self.hook("leak.ts", f'const k = "{FAKE_ANTHROPIC}";\n')
        self.assertEqual(r.stderr.count("linha 1"), 1)

    def test_flags_server_secret_in_next_public(self):
        r = self.hook("cfg.ts", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abcdefghijklmnop1234\n")
        self.assertEqual(r.returncode, 2)

    def test_env_reference_and_placeholders_pass(self):
        r = self.hook("ok.ts", 'const k = process.env.ANTHROPIC_API_KEY;\nconst pw = "your-password-here";\n')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_allow_comment(self):
        r = self.hook("fixture.ts", f'const k = "{FAKE_ANTHROPIC}"; // devsecapp:allow-secret\n')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_env_file_must_be_gitignored(self):
        self.assertEqual(self.hook(".env", "SECRET=abc\n").returncode, 2)
        with open(os.path.join(self.dir, ".gitignore"), "w") as fh:
            fh.write(".env\n")
        self.assertEqual(self.hook(".env", "SECRET=abc\n").returncode, 0)

    def test_env_reads_in_other_languages_pass(self):
        src = ('api_key = os.environ["OPENAI_API_KEY"]\npassword = os.getenv("DB_PASSWORD", "")\n'
               'String secret = System.getenv("APP_SECRET");\napi_key = ENV["STRIPE_KEY"]\n'
               'var password = Environment.GetEnvironmentVariable("DB_PASSWORD");\n')
        r = self.hook("ok.py", src)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_hardcoded_python_secret_blocks(self):
        r = self.hook("bad.py", 'password = "SuperSecretValue123"\n')
        self.assertEqual(r.returncode, 2)

    def test_service_role_in_public_prefixes_blocks(self):
        for line in ("const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n",
                     "const k = process.env.EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n",
                     "REACT_APP_SERVICE_ROLE_KEY=abcdefghijklmnop1234\n",
                     "flutter run --dart-define=SUPABASE_SERVICE_ROLE_KEY=$KEY\n"):
            r = self.hook("pub.ts", line)
            self.assertEqual(r.returncode, 2, line)
            self.assertTrue("service_role" in r.stderr or "prefixo público" in r.stderr, r.stderr)

    def test_server_side_service_role_passes(self):
        r = self.hook("server.ts", "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_disabled_by_env(self):
        self.env["DEVSECAPP_SECRET_GUARD"] = "off"
        self.assertEqual(self.hook("leak.ts", f'"{FAKE_ANTHROPIC}"').returncode, 0)

    def test_bad_input_fails_open(self):
        r = subprocess.run(["bash", HOOK], input="not json", capture_output=True, text=True, env=self.env)
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
