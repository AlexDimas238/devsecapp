---
name: devsec-eval
disable-model-invocation: true
description: MANUAL ONLY, asks for confirmation (heavy token use). Measures DevSecApp's own accuracy — runs the audit against benchmarks with known answers (the bundled seeded Next.js project, OWASP Juice Shop, OWASP NodeGoat) and reports precision, recall and F1, false positives on clean files, and what was missed, then updates the scorecard in the plugin README. Runs only when the user types /devsec-eval.
---

# DevSecApp — Evals

Prove the plugin's quality with numbers instead of claims.

## Passo 0 — confirmação obrigatória (antes de qualquer leitura ou execução)
Esta skill é manual: só roda quando o usuário digita `/devsec-eval`. Nenhuma outra skill ou agente deve chamá-la.
1. Avise: "O benchmark é longo e consome muitos tokens da sua cota. Responda **sim, rodar benchmark** para executar, ou **pular** para sair sem rodar. Pular não afeta nenhuma outra skill ou agente."
2. Se a resposta for "sim, rodar benchmark": siga para os passos abaixo.
3. Se for "pular" ou qualquer outra coisa: encerre com uma linha confirmando que o benchmark foi pulado e nada foi executado. Não leia arquivos nem rode comandos.

This runs locally, inside the user's own Claude Code session. It needs no API key and no CI workflow; do not set it up in CI.

**Plugin root**: `${CLAUDE_PLUGIN_ROOT}` when set; otherwise two directories above this skill's base directory (`$PLUGIN`). Scorer: `$PLUGIN/scripts/devsec_report.py eval`.

## Benchmarks
| Benchmark | Where | Ground truth | Notes |
|---|---|---|---|
| **seeded** (default) | `$PLUGIN/evals/seeded/` (bundled, offline) | `expected.json` — planted issues with file, line range, CWE/category, plus clean decoy files | Fast; covers security, AI security and privacy agents |
| **juice-shop** | clone `https://github.com/juice-shop/juice-shop` | its challenge list (`data/static/challenges.yml`) mapped to code locations — build `evals/juice-shop/expected.json` the first time and keep it | Large; run with `--quick` first |
| **nodegoat** | clone `https://github.com/OWASP/NodeGoat` | the OWASP Top 10 tutorial in the repo | Classic Node/Express issues |

Cloning needs network access on the user's machine; if it is not available, run only `seeded` and say so. Never deploy or expose the benchmark apps.

## Steps
1. **Copy** the benchmark to a scratch folder outside the user's projects (e.g. `/tmp/devsecapp-eval-<name>`), so `.devsecapp/` state from evals never mixes with real projects. Remove any hint comments before running.
2. **Run** `/devsec-audit` on the copy with the default threshold. Do not show the agents `expected.json`.
3. **Score**:
```bash
python3 "$PLUGIN/scripts/devsec_report.py" eval --findings <copy>/.devsecapp/runs/<ts>/findings.json --truth <expected.json> --out <copy>/eval.json
```
   A true positive is a reported finding (confidence ≥ threshold, not refuted) in the expected file, within ±3 lines of the range, with a matching CWE or category. A false positive is any reported finding on a `clean_files` entry. Also report `other_unmatched_findings` — not counted as wrong, but review a sample: they are either real extra bugs (add them to the ground truth) or noise.
4. **Repeat** 3 times when comparing versions (LLM runs vary) and report mean ± spread.
5. **Compare** with the previous scorecard in `$PLUGIN/evals/results.json` and call out regressions per agent (which expected ids were missed that used to be found).
6. **Record**: append `{version, date, benchmark, runs, precision, recall, f1, fp_clean, missed}` to `evals/results.json` in the plugin source the user maintains, and update the README "Scorecard" table. If the plugin files here are a read-only installed copy, write the updated files to the user's plugin source folder or hand them back for repackaging.

## Also evaluate the validator
Run the seeded benchmark once with `--no-validate` and once with validation. Report how many false positives the validator removed and whether it wrongly refuted any expected issue — that is the validator's own precision/recall.

## Output
```
## DevSecApp eval — <version> — <date>
| Benchmark | Runs | Precision | Recall | F1 | FP on clean files | Missed |
Validator: removed N false positives, wrongly refuted M true issues
Regressions vs. <previous version>: ...
```
