"""Tests for the project map."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "plugins", "devsecapp", "scripts", "project_map.py")
FILES = {
    "tsconfig.json": '{\n  // atalhos\n  "compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"],}}\n}\n',
    "src/lib/db.ts": "export const pool = novo()\nexport async function buscarPessoa(id: string) {\n"
                     "  return pool.query('select * from pessoas where id = $1', [id])\n}\n",
    "src/services/reserva.ts": "import { buscarPessoa } from '@/lib/db'\n\nexport class ReservaService {\n"
                               "  async cancelarReserva(id: string) {\n    if (id) {\n      return buscarPessoa(id)\n    }\n  }\n}\n",
    "src/app/api/reservas/[id]/route.ts": "import { ReservaService } from '../../../../services/reserva'\n"
                                          "export async function DELETE() { return new ReservaService() }\n",
    "src/app/(site)/painel/page.tsx": "export default function Painel() {\n  fetch(`/api/reservas/${id}`)\n"
                                      "  return process.env.NEXT_PUBLIC_SITE\n}\n",
    "db/001.sql": "CREATE TABLE IF NOT EXISTS public.pessoas (\n  id uuid primary key\n);\n",
    "api/main.py": "from .regras import calcular\nimport os\n\n@app.get('/saude')\ndef saude():\n    return os.getenv('CHAVE_API')\n",
    "api/regras.py": "def calcular():\n    return 1\n",
    "web/index.html": '<script src="js/tela.js"></script>\n',
    "web/js/tela.js": "function abrirTela() {}\n",
    "docs/guia.md": "# Guia\n\n## Como instalar\n",
    ".env": "CHAVE_API=valor-super-secreto\n",
    "node_modules/x/index.js": "function naoEntra() {}\n",
}


class ProjectMap(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
        for name, text in FILES.items():
            self.write(name, text)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def run_map(self, *args, ok=True):
        r = subprocess.run([sys.executable, SCRIPT, *args], cwd=self.dir, env=self.env, capture_output=True,
                           text=True, encoding="utf-8")
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def read(self, name):
        with open(os.path.join(self.dir, ".devsecapp", "map", name), encoding="utf-8") as fh:
            return fh.read()

    def edges(self):
        return {(a, b, k) for a, b, k in json.loads(self.read("index.json"))["edges"]}

    def test_links_imports_http_and_sql(self):
        self.run_map("build")
        route = "src/app/api/reservas/[id]/route.ts"
        for edge in (("src/services/reserva.ts", "src/lib/db.ts", "import"),
                     (route, "src/services/reserva.ts", "import"),
                     ("src/app/(site)/painel/page.tsx", route, "http"),
                     ("src/lib/db.ts", "db/001.sql", "sql"),
                     ("api/main.py", "api/regras.py", "import"),
                     ("web/index.html", "web/js/tela.js", "import")):
            self.assertIn(edge, self.edges())

    def test_notes_saved_at_the_same_time_are_all_kept(self):
        for i in range(12):
            self.write(f"lote/f{i}.py", f"x = {i}\n")
        self.run_map("build")
        jobs = [subprocess.Popen([sys.executable, SCRIPT, "note", f"lote/f{i}.py", f"nota {i}"], cwd=self.dir, env=self.env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(12)]
        self.assertEqual([j.wait() for j in jobs], [0] * 12)
        self.assertEqual(len(json.loads(self.read("notes.json"))["files"]), 12)

    def test_opening_comment_is_searchable_without_secrets(self):
        self.write("job/a.sh", "#!/usr/bin/env bash\n# Envia o lembrete de aniversário\n# chave " + "Z9" * 20 + "\necho oi\n")
        for i, line in enumerate(("DB_PASSWORD=Sup3rS3cret!", "use AKIAIOSFODNN7EXAMPLE", "postgres://u:pwzz@db/x", "senha: segredinho")):
            self.write(f"job/s{i}.ts", f"// {line}\nexport const x = 1\n")
        self.write("job/b.ts", "// Copyright Fulano, aniversário\nexport const b = 1\n")
        found = self.run_map("find", "lembrete de aniversario")
        self.assertIn("job/a.sh", found.splitlines()[0])
        self.assertNotIn("job/b.ts", found)
        for secret in ("Z9Z9", "Sup3r", "AKIA", "pwzz", "segredinho"):
            self.assertNotIn(secret, self.read("index.json"))

    def test_hostile_opening_does_not_slow_down(self):
        for i in range(60):
            self.write(f"h/{i}.ts", " " * 2999 + "x1\n")
        start = time.monotonic()
        self.run_map("build")
        self.assertLess(time.monotonic() - start, 4)

    def test_eval_measures_the_search(self):
        self.write("q.jsonl", '{"query": "cancelar reserva", "expected": "src/services/reserva.ts"}\n{"query": "xyzxyz", "expected": "db/001.sql"}\n')
        out = self.run_map("eval", "q.jsonl")
        self.assertIn("1 de 2", out)
        self.assertIn("não achou: xyzxyz", out)
        for bad in ("{x", "[1]", '{"query": "a"}'):
            self.write("q.jsonl", bad)
            r = subprocess.run([sys.executable, SCRIPT, "eval", "q.jsonl"], cwd=self.dir, env=self.env, capture_output=True, text=True, encoding="utf-8")
            self.assertIn("linha 1", r.stderr)
            self.assertNotIn("Traceback", r.stderr)

    def test_find_points_to_lines(self):
        first = self.run_map("find", "cancelar", "reserva").splitlines()[0]
        self.assertTrue(first.startswith("src/services/reserva.ts:4-"), first)
        self.assertIn("DELETE /api/reservas/[id]", self.run_map("find", "api reservas"))
        self.assertIn("docs/guia.md:3", self.run_map("find", "instalar"))
        self.assertIn("api/main.py:5", self.run_map("find", "saude"))
        self.assertIn("Nada no mapa", self.run_map("find", "xyzinexistente"))

    def test_impact_is_transitive(self):
        out = self.run_map("impact", "db/001.sql")
        self.assertIn("direto   src/lib/db.ts", out)
        self.assertIn("indireto src/app/(site)/painel/page.tsx", out)

    def test_only_changed_files_are_read_again(self):
        self.run_map("build")
        self.assertIn(" 0 lidos agora", self.run_map("build"))
        self.write("api/regras.py", "def calcular_multa():\n    return 2\n")
        os.remove(os.path.join(self.dir, "web/js/tela.js"))
        out = self.run_map("build")
        self.assertIn(" 1 lidos agora, 1 removidos", out)
        self.assertIn("calcular_multa", self.run_map("find", "multa"))
        self.assertIn("Nada no mapa", self.run_map("find", "abrirTela"))

    def test_terms_and_notes(self):
        self.run_map("term", "estorno", "Devolução do valor pago", "--at", "src/services/reserva.ts")
        self.assertIn("src/services/reserva.ts  [termo] estorno", self.run_map("find", "estornos"))
        self.run_map("note", "api/regras.py", "Calcula a tarifa do embarque")
        self.assertIn("api/regras.py", self.run_map("find", "tarifa"))
        self.write("api/regras.py", "def outra():\n    pass\n")
        self.assertIn("nota antiga", self.run_map("show", "api/regras.py"))
        self.run_map("build", "--full")
        self.assertIn("estorno", self.read("MAPA.md"))

    def test_no_secrets_and_no_vendored_code(self):
        self.run_map("build")
        stored = self.read("index.json") + self.read("MAPA.md")
        self.assertIn("CHAVE_API", stored)
        self.assertNotIn("valor-super-secreto", stored)
        self.assertNotIn("naoEntra", stored)

    def test_corrupt_map_is_rebuilt(self):
        self.run_map("build")
        self.write(".devsecapp/map/index.json", "{quebrado")
        self.assertIn("Mapa criado", self.run_map("build"))

    def test_hard_files(self):
        self.write("a/bom.py", "\ufeffdef com_bom():\n    pass\n")
        self.write("a/quebrado.py", "def quebrado(:\n    pass\n")
        self.write("a/min.js", "!function(){a.b=(1)};" * 20000)
        self.write("a/muito.java", "    " + "public static " * 20000)
        self.write("a/cliente.ts", "export const lista = () => api.get('/pessoas')\n")
        self.run_map("build")
        self.assertIn("com_bom", self.run_map("find", "com_bom"))
        self.assertIn("quebrado.py:1", self.run_map("find", "quebrado"))
        self.assertNotIn("/pessoas", self.read("MAPA.md"))

    def test_hint_only_when_mapped(self):
        self.assertEqual(self.run_map("hint"), "")
        self.assertFalse(os.path.exists(os.path.join(self.dir, ".devsecapp")))
        self.run_map("build")
        self.assertIn("find", self.run_map("hint"))

    @unittest.skipUnless(shutil.which("git"), "git needed")
    def test_map_stays_out_of_git(self):
        subprocess.run(["git", "init", "-q", self.dir], check=True)
        self.write(".gitignore", "segredo/\n")
        self.write("segredo/a.js", "function ignorada() {}\n")
        self.run_map("build")
        out = subprocess.run(["git", "status", "--porcelain", "-uall"], cwd=self.dir, capture_output=True, text=True).stdout
        self.assertNotIn(".devsecapp", out)
        self.assertNotIn("ignorada", self.read("index.json"))


if __name__ == "__main__":
    unittest.main()
