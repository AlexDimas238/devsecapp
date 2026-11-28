# Seeded benchmark (DevSecApp)

Small Next.js-style project with **known, intentionally planted** weaknesses and **clean decoy files**.
Never deploy it. `expected.json` is the ground truth used by `/devsec-eval`:

- `expected` — every planted issue (file, line range, CWE / category). A finding counts as a true positive when it hits the same file, a line within ±3 of the range, and a matching CWE or category.
- `clean_files` — files that are deliberately safe. Any finding reported on them counts as a false positive.

All vulnerable code is minimal and exists only to measure detection.
