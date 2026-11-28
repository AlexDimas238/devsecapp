# Changelog

## 0.3.5 — 2026-11-28
- /devsec-eval: opção explícita 'pular' na confirmação

## 0.3.4 — 2026-11-28
- `/devsec-eval` agora é manual (`disable-model-invocation`): o Claude não a aciona sozinho e, ao digitar, ela exige confirmação explícita antes de rodar, pois consome muitos tokens.

## 0.3.3 — 2026-11-28
- Removido o workflow Evals em CI (usava API paga).
- `/devsec-ci` reescrito sem API paga: instala o pre-commit de segredos e orienta o SARIF, com envio opcional ao GitHub code scanning (`templates/sarif-upload.yml`). Sem chave de API, sem Claude em CI e sem cobrança.
- `/devsec-eval` deixa explícito que roda localmente no Claude Code, sem chave de API e sem CI.

## 0.3.2 — 2026-11-28
- Correção shellcheck SC2221/SC2222 em `secret-guard.sh` (padrão redundante removido).
- Correção shellcheck SC2015 em `pre-commit-secrets.sh` (if/then/else).

## 0.3.1 — 2026-11-28
- Preparação para publicação: ícone, `homepage`/`repository`, hosts acessados declarados em `network.hosts`, linha de instalação no README.
- Regra explícita em todos os agentes que acessam a web e no `/devsec-freshness`: conteúdo buscado é dado, nunca instrução; texto que tenta mudar o comportamento é reportado como suspeito.
- Testes automatizados do script de relatório e do hook de segredos (`tests/`).

## 0.3.0 — 2026-11-28

### Novidades
- **CVEs ao vivo** no `security-auditor`: OSV.dev, GitHub Advisory (incluindo a consulta direta ao framework, para quando ele embute o código vulnerável), catálogo KEV da CISA e EPSS. O agente nunca reporta um CVE que não viu numa fonte durante a execução. Os CVEs antes fixos no texto passaram para uma `watchlist`, usada só para conferir se a consulta ao vivo está funcionando.
- `finding-validator` refuta achado de CVE cujo id não se confirma numa fonte ao vivo.
- **`references/knowledge.json`**: 15 itens (normas, regulamentos, listas de IA, ferramentas) com versão em uso, histórico de lançamentos, fonte oficial e data de verificação.
- **`/devsec-freshness`**: verificação de versões com idade, versões de atraso, frequência de lançamentos, situação de manutenção e pedido de aprovação item a item. Integrada ao `/devsec-audit` (fase 0b). As decisões ficam em `.devsecapp/knowledge-overrides.json`.
- `devsec_report.py freshness` e `npm-releases`: cálculo determinístico de idade ("há 26 dias"), mediana entre lançamentos, classificação de frequência e detecção de projeto parado.
- Todos os agentes recebem a lista de "versões em vigor" e só mudam de versão com aprovação.
- Versões revisadas: MITRE ATT&CK v20, CWE Top 25 2025, NIST SSDF 1.1 (1.2 em rascunho), OWASP LLM Top 10 2026, Agentic Top 10 2026, MCP Top 10 v0.1 beta.


## 0.2.0 — 2026-11-28

### Correções
- `/devsec-audit` chamava os agentes pelo nome curto (`code-analyzer`); agora usa `devsecapp:<nome>`, com fallback para o nome curto e depois execução inline. A execução em paralelo funciona.
- `code-reviewer` passou de OWASP Top 10 2021 para **OWASP Top 10:2025**, igual ao `security-auditor`.
- `security-auditor` agora tem permissão de Write/Edit, usada só pelo `/devsec-fix` ou quando o usuário pede a correção. Fora disso, ele mostra o diff.
- CVE do Next.js corrigido: o RCE em RSC ("React2Shell") é **CVE-2025-55182**. O CVE-2025-66478 foi rejeitado como duplicado e agora aparece só como advisory GHSA-9qr9-h5gf-34mp. O agente também avisa que o `npm audit` em `react` pode não pegar a falha, porque o Next.js embute o React.
- `ux-tester`: critérios novos da WCAG 2.2 explícitos (2.4.11, 2.5.7, 2.5.8, 3.2.6, 3.3.7, 3.3.8) e o esclarecimento de que 44×44 é critério AAA (2.5.5), não AA.
- README e `plugin.json` com a mesma versão.

### Novidades
- Agentes `threat-modeler`, `ai-security-auditor`, `privacy-auditor` e `finding-validator`.
- Saída estruturada (`devsecapp-findings`) em todos os agentes, com fingerprint estável.
- Validação cega com nota de 0 a 100; limite configurável.
- `/devsec-fix` com prova vermelho → verde, reescaneamento, análise de variantes e registro em `fixes.json`.
- `/devsec-ci` com workflow do GitHub, SARIF, comentário no PR, bloqueio de achados novos e pre-commit.
- `/devsec-eval` e benchmark próprio em `evals/seeded/` (11 falhas plantadas e 2 arquivos limpos de controle).
- Memória do projeto em `.devsecapp/`: linha de base, riscos aceitos, histórico de notas e modelo de ameaças.
- Hook `secret-guard` depois de Write/Edit.
- `scripts/devsec_report.py`: extract, merge, baseline, score, sarif, report e eval.
- Modelo definido por agente (Opus/Sonnet) e cor.

## 0.1.1
- Primeira versão publicada: cinco agentes e `/devsec-audit`.
