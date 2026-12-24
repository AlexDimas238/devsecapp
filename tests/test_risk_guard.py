"""Tests for the risk guard (edit hook and pre-commit mode)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(ROOT, "plugins", "devsecapp")
GUARD = os.path.join(PLUGIN, "hooks", "scripts", "risk-guard.py")

RISKY = [
    ("a.ts", "db.query(`select * from users where id = ${id}`)", "sql-concat"),
    ("a.ts", 'db.query("select * from users where id = " + id)', "sql-concat"),
    ("a.py", 'cur.execute(f"select * from t where id = {i}")', "sql-concat"),
    ("a.py", 'cur.execute("select * from t where id = %s" % i)', "sql-concat"),
    ("a.js", "const x = eval(input)", "code-eval"),
    ("a.ts", "exec(`convert ${file}`)", "shell-injection"),
    ("a.py", "subprocess.run(cmd, shell=True)", "shell-injection"),
    ("a.js", "el.innerHTML = nome", "html-injection"),
    ("a.js", "el.innerHTML = '<p>' + nome + '</p>'", "html-injection"),
    ("a.js", "el.innerHTML = `<p>${nome}</p>`", "html-injection"),
    ("a.ts", "child_process.exec(`rm ${f}`)", "shell-injection"),
    ("a.tsx", "<p dangerouslySetInnerHTML={{ __html: v }} />", "html-injection"),
    ("a.py", "yaml.load(f)", "unsafe-load"),
    ("a.ts", "new Agent({ rejectUnauthorized: false })", "tls-off"),
    ("a.sh", "curl -s -k https://x", "tls-off"),
    ("a.ts", "createHash('md5')", "weak-crypto"),
    ("a.ts", "const token = Math.random().toString(36)", "weak-random"),
    ("a.ts", "verify(t, k, { algorithms: ['none'] })", "jwt-unverified"),
    ("a.sql", "create policy p on t using (true);", "rls-open"),
    ("a.sql", "DROP TABLE pessoas;", "destructive-sql"),
    ("a.sql", "delete from pessoas;", "destructive-sql"),
    ("a.yml", 'run: echo "${{ github.event.issue.title }}"', "ci-injection"),
    ("a.yml", "  pull_request_target:", "ci-privileged"),
    ("a.yml", "on: [push, pull_request_target]", "ci-privileged"),
    ("a.yml", 'run: echo "V=${{ steps.x.outputs.v }}" >> $GITHUB_ENV', "ci-env-file"),
    ("a.yml", "- uses: tj-actions/changed-files@v45", "ci-unpinned"),
    ("a.yml", "- uses: dono/repo/sub@main", "ci-unpinned"),
    ("a.yml", '"on": pull_request_target', "ci-privileged"),
    ("a.yml", "  [push, pull_request_target]", "ci-privileged"),
    ("a.yml", "  - pull_request_target", "ci-privileged"),
    ("a.yml", 'run: echo "${{ inputs.v }}" | tee -a $GITHUB_ENV', "ci-env-file"),
    ("a.yml", "- uses: dono/repo@" + "a" * 40 + "-x", "ci-unpinned"),
]
SAFE = [
    ("a.ts", 'db.query("select * from users where id = $1", [id])'),
    ("a.py", 'cur.execute("select * from t where id = %s", (i,))'),
    ("a.ts", "const m = regex.exec(texto)"),
    ("a.ts", "const m = /P\\d/.exec(`${a} ${b}`)"),
    ("a.js", "el.innerHTML = '<p>Vazio</p>';"),
    ("a.ts", "execFile('convert', [file])"),
    ("a.js", "el.innerHTML = ''"),
    ("a.js", "if (el.innerHTML === nome) ok()"),
    ("a.js", "el.textContent = nome"),
    ("a.py", "yaml.load(f, Loader=yaml.SafeLoader)"),
    ("a.py", "yaml.safe_load(f)"),
    ("a.py", "model.eval()"),
    ("a.ts", "const x = Math.random() * 10"),
    ("a.ts", "// nunca use eval(input)"),
    ("a.sql", "create policy p on t using (auth.uid() = user_id);"),
    ("a.sql", "delete from pessoas where id = 1;"),
    ("a.md", "eval(input)"),
    ("a.yml", "- uses: actions/checkout@v4"),
    ("a.yml", "- uses: ./.github/actions/x"),
    ("a.yml", "- uses: Actions/checkout@v4"),
    ("a.yml", "on: push # not pull_request_target"),
    ("a.yml", "  pull_request_target-x:"),
    ("a.yml", "run: echo 'see uses: foo/bar@v1'"),
    ("a.yml", "- uses: dono/repo@" + "a" * 40 + " # v1"),
    ("a.yml", 'run: echo "NODE_ENV=test" >> $GITHUB_ENV'),
    ("a.js", "eval(x) // devsecapp:allow-risk"),
]


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.env = dict(os.environ, CLAUDE_PROJECT_DIR=self.dir, TMPDIR=self.dir,
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.env.pop("DEVSECAPP_RISK_GUARD", None)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path


class Hook(Base):
    def run_raw(self, raw, **env):
        return subprocess.run([sys.executable, GUARD], input=raw, capture_output=True, text=True,
                              env=dict(self.env, **env), cwd=self.dir)

    def hook(self, name, text, session=None, **env):
        path = self.write(name, text)
        return self.run_raw(json.dumps({"session_id": session, "tool_input": {"file_path": path, "content": text}}), **env)

    def test_flags_risky_code(self):
        for name, code, rule in RISKY:
            with self.subTest(code=code):
                r = self.hook(name, code + "\n")
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(f"[{rule}]", r.stderr)

    def test_accepts_safe_code(self):
        for name, code in SAFE:
            with self.subTest(code=code):
                r = self.hook(name, code + "\n")
                self.assertEqual((r.returncode, r.stderr), (0, ""))

    def test_edit_checks_only_new_text_with_real_line(self):
        path = self.write("a.js", "eval(antigo)\nconst a = 1\nel.innerHTML = nome\n")
        r = self.run_raw(json.dumps({"tool_input": {"file_path": path, "new_string": "el.innerHTML = nome"}}))
        self.assertEqual(r.returncode, 2)
        self.assertIn("linha 3", r.stderr)
        self.assertNotIn("code-eval", r.stderr)

    def test_warns_once_per_session(self):
        self.assertEqual(self.hook("a.js", "eval(x)\n", session="s1").returncode, 2)
        self.assertEqual(self.hook("a.js", "eval(x)\n", session="s1").returncode, 0)
        self.assertEqual(self.hook("a.js", "eval(x)\n", session="s2").returncode, 2)

    def test_opt_outs(self):
        self.assertEqual(self.hook("a.js", "eval(x)\n", DEVSECAPP_RISK_GUARD="off").returncode, 0)
        self.write(".devsecapp/risk-guard-ignore", "legado/*\n")
        self.assertEqual(self.hook("legado/a.js", "eval(x)\n").returncode, 0)
        self.assertEqual(self.hook("node_modules/x/a.js", "eval(x)\n").returncode, 0)

    def test_never_breaks_on_bad_input(self):
        for raw in ("", "nao e json", "[]", '{"tool_input": null}'):
            self.assertEqual(self.run_raw(raw).returncode, 0)


@unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "git and bash needed")
class PreCommit(Base):
    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "T")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.dir, env=self.env, capture_output=True, text=True, check=True)

    def staged(self, *args):
        return subprocess.run([sys.executable, GUARD, "--staged", *args], cwd=self.dir, env=self.env,
                              capture_output=True, text=True)

    def test_only_added_lines_and_strict(self):
        self.write("a.js", "eval(antigo)\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.write("a.js", "eval(antigo)\nconst a = 1\nel.innerHTML = nome\n")
        self.write("pasta com espaço/ação.py", "os.system(cmd)\n")
        self.git("add", ".")
        r = self.staged()
        self.assertEqual(r.returncode, 0)
        self.assertIn("a.js:3 [html-injection]", r.stderr)
        self.assertIn("ação.py:1 [shell-injection]", r.stderr)
        self.assertNotIn("code-eval", r.stderr)
        self.assertEqual(self.staged("--strict").returncode, 1)

    def test_installed_pre_commit(self):
        for src, dst in (("hooks/scripts/risk-guard.py", "risk-guard.py"),
                         ("hooks/scripts/secret-guard.sh", "secret-guard.sh"),
                         ("templates/pre-commit-secrets.sh", "pre-commit-secrets.sh")):
            os.makedirs(os.path.join(self.dir, ".devsecapp"), exist_ok=True)
            shutil.copy(os.path.join(PLUGIN, src), os.path.join(self.dir, ".devsecapp", dst))
        hook = self.write(".git/hooks/pre-commit", "#!/bin/sh\nbash .devsecapp/pre-commit-secrets.sh\n")
        os.chmod(hook, 0o755)
        self.write("a.js", "eval(x)\n")
        self.git("add", "a.js")
        blocked = subprocess.run(["git", "commit", "-qm", "x"], cwd=self.dir, capture_output=True, text=True,
                                 env=dict(self.env, DEVSECAPP_RISK_STRICT="1"))
        self.assertNotEqual(blocked.returncode, 0)
        warned = subprocess.run(["git", "commit", "-qm", "x"], cwd=self.dir, capture_output=True, text=True, env=self.env)
        self.assertEqual(warned.returncode, 0, warned.stderr)
        self.assertIn("code-eval", warned.stderr)
        self.write("b.ts", 'const k = "' + "AKIA" + "IOSFODNN7EXAMPLQ" + '"\n')
        self.git("add", "b.ts")
        leak = subprocess.run(["git", "commit", "-qm", "y"], cwd=self.dir, capture_output=True, text=True, env=self.env)
        self.assertNotEqual(leak.returncode, 0)

    def test_secret_is_found_in_the_index_and_in_renames(self):
        key = "AKIA" + "IOSFODNN7EXAMPLQ"
        for src, dst in (("hooks/scripts/secret-guard.sh", "secret-guard.sh"), ("templates/pre-commit-secrets.sh", "pre-commit-secrets.sh")):
            os.makedirs(os.path.join(self.dir, ".devsecapp"), exist_ok=True)
            shutil.copy(os.path.join(PLUGIN, src), os.path.join(self.dir, ".devsecapp", dst))
        run = lambda: subprocess.run(["bash", ".devsecapp/pre-commit-secrets.sh"], cwd=self.dir, env=self.env, capture_output=True, text=True)
        self.write("old.ts", "const a = 1\n" * 60)
        self.git("add", "old.ts")
        self.assertEqual(run().returncode, 0)
        self.git("commit", "-qm", "base")
        self.git("mv", "old.ts", "novo nome.ts")
        self.write("novo nome.ts", "const a = 1\n" * 60 + f'const k = "{key}"\n')
        self.git("add", "-A", "novo nome.ts")
        self.write("novo nome.ts", "limpo\n")
        r = run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("novo nome.ts", r.stderr)
        self.assertNotIn(key, r.stderr)
        self.git("reset", "-q", "--hard")
        self.write('a"b.ts', f'const k = "{key}"\n')
        self.git("add", 'a"b.ts')
        self.assertEqual(run().returncode, 1)
        self.git("reset", "-q", "--hard")
        self.write(".env", "A=1\n")
        self.git("add", "-f", ".env")
        self.assertEqual(run().returncode, 1)

    def test_project_inside_a_folder_called_build(self):
        root = os.path.join(self.dir, "build", "projeto")
        path = self.write("build/projeto/a.js", "eval(x)\n")
        r = subprocess.run([sys.executable, GUARD], input=json.dumps({"tool_input": {"file_path": path, "content": "eval(x)\n"}}),
                           capture_output=True, text=True, env=dict(self.env, CLAUDE_PROJECT_DIR=root))
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
