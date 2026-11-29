# Seeded benchmark (DevSecApp)

Small Next.js-style project with Supabase migrations and a mini FastAPI app (`py/`), with **known, intentionally planted** weaknesses and **clean decoy files**.
Never deploy it. `expected.json` is the ground truth used by `/devsec-eval`:

- `expected` — every planted issue (file, line range, CWE / category). A finding counts as a true positive when it hits the same file, a line within ±3 of the range, and a matching CWE or category.
- `clean_files` — files that are deliberately safe. Any finding reported on them counts as a false positive.

Coverage: web (S1–S8), AI (A1–A2), privacy (P1), gap checks (G1 RLS off, G2 `USING (true)`, G3 public bucket, G4 login without rate limit, G5/G6 non-existent npm/PyPI packages) and Python (PY1–PY3). Clean decoys: `app/api/products/route.ts`, `components/SafeComment.tsx`, `supabase/migrations/002_secure.sql`, `py/safe.py`.

All vulnerable code is minimal and exists only to measure detection. The non-existent package names were checked against npm and PyPI when the benchmark was created; if someone registers them later, never install them.
