# Contribuindo com o DevSecApp

## Estrutura
```
.claude-plugin/marketplace.json   catálogo (este repositório é um marketplace)
plugins/devsecapp/                o plugin
  agents/                         9 agentes
  skills/                         devsec-audit, devsec-fix, devsec-ci, devsec-freshness, devsec-eval
  hooks/                          secret-guard (PostToolUse em Write/Edit)
  scripts/devsec_report.py        extract, merge, baseline, score, sarif, report, eval, freshness
  references/knowledge.json       versões das normas e ferramentas
  evals/seeded/                   benchmark com gabarito
tests/                            testes automatizados (stdlib, sem dependências)
```

## Antes de abrir um PR
```bash
claude plugin validate plugins/devsecapp/.claude-plugin/plugin.json
python3 -m unittest discover -s tests -v
bash -n plugins/devsecapp/hooks/scripts/secret-guard.sh
```
O workflow **Validate** roda tudo isso automaticamente.

## Regras
- **Normas e versões**: altere `references/knowledge.json` com a fonte oficial e a data de verificação, nunca só o texto de um agente.
- **CVEs**: não escreva ids de CVE em agentes. Eles são consultados ao vivo; a `watchlist` só serve de teste de regressão.
- **Agentes de segurança**: mudanças não podem afrouxar as regras de escopo (alvo autorizado, sem exploits, sem editar arquivos sem pedido).
- **Benchmark**: ao adicionar uma falha plantada em `evals/seeded`, atualize `expected.json` e não deixe comentários que entreguem a resposta no código.
- **Versão**: atualize `plugin.json`, `marketplace.json` e o `CHANGELOG.md` juntos.

## Releases
1. Atualize versão e CHANGELOG.
2. Crie a tag `vX.Y.Z`. O workflow **Release** empacota `devsecapp.plugin` e anexa à release.
3. Rode o benchmark localmente com `/devsec-eval` no Claude Code (não há workflow nem chave de API) e publique os números no README.
