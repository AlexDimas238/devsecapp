# DevSecApp 0.4

Pacote de **DevSecOps** para projetos web/full-stack. São nove agentes especialistas que você aciona separadamente ou todos de uma vez. A diferença para outros auditores é que o DevSecApp **prova o que diz**: cada achado passa por um validador cego e as correções vêm com um teste que falha antes e passa depois.

Funciona em **qualquer stack**: JS/TS, Python, Java/Kotlin, C#/.NET, Go, Rust, PHP, Ruby, C/C++, Swift, Dart/Flutter, Elixir, Shell, IaC (Terraform, Dockerfile, Kubernetes, CloudFormation) e mobile (Android/iOS), inclusive repositórios poliglotas e monorepos. A matriz [`stack-matrix.md`](skills/devsec-audit/references/stack-matrix.md) diz, por ecossistema, qual scanner, sink, framework de teste, rate limiter, validador, logger e registry usar.

## O que tem de novo na 0.4
- **Multi-linguagem de verdade**: detecção da stack por todos os manifestos, SCA nativo + osv-scanner, semgrep/CodeQL por linguagem, sinks por linguagem, IaC (tflint, kube-linter, cfn-lint, hadolint), shellcheck e mobile.
- **Gap checks obrigatórios** (fase 3b do `/devsec-audit`), cada um com evidência `arquivo:linha` ou query e correção concreta: RLS ausente, RLS permissiva / `service_role` exposta (Supabase e Firebase), storage público, rate limit e DoS (só revisão estática), prompt injection, saída de LLM sem validação / alucinação e **slopsquatting** (dependência que não existe no registry).
- Relatório com o bloco **"BaaS / Abuse / AI"**: ✅ ok · ⚠️ parcial · ❌ ausente · N/A.
- Consulta de versões em npm, PyPI, Maven, NuGet, Go, crates.io, Packagist, RubyGems, pub.dev, Hex e deps.dev.
- Hook de segredos reconhece leitura de env em várias linguagens e bloqueia `service_role` em qualquer prefixo público.

## O que tem de novo na 0.3
- **CVEs consultados ao vivo** em toda auditoria: OSV.dev, GitHub Advisory, catálogo KEV da CISA (falhas já exploradas) e EPSS (probabilidade de exploração). Nenhum CVE fica fixo no texto dos agentes.
- **Base de versões** (`references/knowledge.json`): todas as normas, listas e ferramentas que os agentes usam, com fonte oficial, histórico de lançamentos e data da última verificação.
- **Verificação de versões com aprovação** (`/devsec-freshness`, roda no início do `/devsec-audit`): quando surge uma versão nova de uma norma, ferramenta ou framework do projeto, mostra **há quanto tempo saiu**, **quantas versões você está atrás**, **com que frequência o projeto lança versões** e se ainda é mantido. Depois pergunta se você quer **adotar/atualizar** ou **continuar os testes sem a atualização**. Nada é atualizado sozinho, e a decisão fica salva para não perguntar de novo pela mesma versão.

## O que veio na 0.2
- **Modelagem de ameaças (STRIDE)** antes de tudo, direcionando os outros agentes.
- **Segurança de IA/LLM**: OWASP Top 10 para LLM 2026, Top 10 Agêntico 2026 e MCP Top 10.
- **Privacidade e LGPD**: mapa de dados pessoais, logs com CPF, consentimento, direitos do titular e retenção.
- **Validador cego** com nota de confiança de 0 a 100. Só entra no relatório o que passar do limite (padrão 80).
- **Correção comprovada** (`/devsec-fix`): teste de regressão vermelho → correção → verde, mais o reescaneamento.
- **Memória do projeto** (`.devsecapp/`): linha de base, riscos aceitos, histórico de notas, mostrando o que é novo e o que foi corrigido.
- **SARIF + pre-commit** (`/devsec-ci`): o relatório gera SARIF (enviável à aba Security do GitHub) e o pre-commit bloqueia segredos; sem chave de API e sem cobrança.
- **Hook de segredos**: verifica cada arquivo que o Claude escreve ou edita e avisa na hora se houver chave vazada.
- **Modelo certo por agente**: Opus para segurança e validação, Sonnet para o resto.
- **Benchmark próprio** (`/devsec-eval`, manual, pede confirmação): mede precisão e recall em código com falhas conhecidas.

## Agentes

| Agente | Função | Modelo | Frameworks de base |
|--------|--------|--------|--------------------|
| `threat-modeler` | Ativos, fluxos, fronteiras de confiança e ameaças ranqueadas | Opus | Threat Modeling Manifesto, STRIDE, LINDDUN, OWASP, ATT&CK/ATLAS |
| `security-auditor` | Auditoria **defensiva**: recon → scan (SAST/SCA/segredos/IaC/DAST autorizado) → análise de variantes → correção | Opus | OWASP Top 10:2025, ASVS 5.0, CWE Top 25 (2025), ATT&CK, NIST SSDF |
| `ai-security-auditor` | Prompt injection, vazamento via prompt, agência excessiva, MCP, consumo sem limite | Opus | OWASP LLM Top 10 2026, OWASP Agentic Top 10 2026, OWASP MCP Top 10, MITRE ATLAS, NIST AI RMF |
| `privacy-auditor` | Mapa de dados pessoais, base legal, logs, consentimento, direitos do titular, retenção | Sonnet | LGPD, resoluções da ANPD, Marco Civil art. 15, GDPR, LINDDUN |
| `code-reviewer` | Revisão de diff/PR: correção, performance, segurança, manutenção | Sonnet | Google Eng. Practices, OWASP Top 10:2025, 12-Factor, Core Web Vitals |
| `code-analyzer` | Saúde do código, complexidade, duplicação, tipagem | Sonnet | Clean Code, SOLID, complexidade cognitiva, ESLint, SonarQube |
| `system-tester` | Estratégia de testes, testes reais e **testes de regressão que provam correções** | Sonnet | Pirâmide/Troféu, Vitest/Jest, Testing Library, Supertest, Playwright |
| `ux-tester` | Usabilidade + acessibilidade | Sonnet | WCAG 2.2 AA, WAI-ARIA, Nielsen, Playwright + axe, eMAG |
| `finding-validator` | Tenta **refutar** cada achado sem ver o raciocínio original e dá nota de 0 a 100 | Opus | — |

## Skills

| Skill | O que faz |
|-------|-----------|
| `/devsec-audit` | Auditoria completa: modelo de ameaças → 7 especialistas em paralelo → validação cega → linha de base → nota → relatório + SARIF. Opções: `--diff`, `--quick`, `--threshold N`, `--no-validate`, `--no-freshness`, `--pr`, `--fix`. |
| `/devsec-fix` | Corrige achados com prova: teste vermelho → correção mínima → teste verde + suíte inteira + reescaneamento. Trabalha numa branch e não faz commit. |
| `/devsec-ci` | Instala o pre-commit de segredos e explica o SARIF e o envio opcional à aba Security do GitHub. Roda local, sem chave de API, sem Claude em CI e sem cobrança. |
| `/devsec-freshness` | Verifica versões novas de normas, ferramentas e frameworks do projeto, mostra idade e frequência de lançamentos e pede aprovação antes de adotar. Nunca atualiza sozinho. |
| `/devsec-eval` | Manual, pede confirmação (gasta muitos tokens). Mede a precisão e o recall do próprio plugin no benchmark incluído, no OWASP Juice Shop e no NodeGoat. |

## Como usar

**Um agente só** (em linguagem natural):
- "faz a modelagem de ameaças do projeto" → `threat-modeler`
- "faz uma análise de segurança desse app" → `security-auditor`
- "meu chat com IA está seguro?" → `ai-security-auditor`
- "meu cadastro está de acordo com a LGPD?" → `privacy-auditor`
- "revisa esse PR antes do merge" → `code-reviewer`
- "analisa a qualidade dessa pasta" → `code-analyzer`
- "escreve testes para esse serviço" → `system-tester`
- "esse formulário é acessível?" → `ux-tester`
- "esse achado é falso positivo?" → `finding-validator`

**Tudo de uma vez:** `/devsec-audit` ou "roda a auditoria completa".
**Rotina rápida em PR:** `/devsec-audit --diff --quick`.
**Corrigir com prova:** `/devsec-fix` (pega os críticos e altos confirmados da última execução).

## Nota e relatório
Cada dimensão começa em 100 e perde 25, 10, 4 ou 1 ponto por achado aberto crítico, alto, médio ou baixo (acima do limite de confiança). Faixas: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, E abaixo disso. A nota geral é limitada pela pior dimensão de segurança, fica no máximo em D com algum crítico aberto e no máximo em C com algum alto aberto.

O relatório separa os achados em **confirmados** (acima do limite), **precisa de revisão humana** (50–79) e **refutados** (abaixo de 50, listados recolhidos e nunca descartados em silêncio). Ele também mostra o que é novo, o que já era conhecido e o que foi corrigido desde a última execução.

## Memória do projeto (`.devsecapp/`)
| Arquivo | Versionar? | Para quê |
|---|---|---|
| `config.json` | sim | limite de confiança, agentes a pular, focos extras |
| `accepted.json` | sim | riscos aceitos (fingerprint, motivo, responsável, data) |
| `baseline.json` | sim | achados conhecidos na última execução |
| `history.json` | sim | notas por execução |
| `threat-model.md` | sim | modelo de ameaças atual |
| `fixes.json` | sim | correções provadas pelo `/devsec-fix` |
| `knowledge-overrides.json` | sim | suas decisões sobre versões novas (adotar ou continuar com a atual) |
| `secret-guard-ignore` | sim | caminhos que o hook de segredos ignora |
| `runs/` | não (.gitignore) | relatórios, SARIF e respostas brutas de cada execução |

## Versões novas: como aparece
Exemplo do que a verificação mostra antes da auditoria:

| Item | Em uso | Nova versão | Saiu | Versões atrás | Frequência | Lançamentos em 12 meses | Manutenção |
|---|---|---|---|---|---|---|---|
| next | 15.0.0 | 16.3.2 | há 26 dias | 9 | regular (trimestral) | 6 | ativo |
| OWASP ASVS | 5.0.0 | 5.1.0 | há 2 meses | 1 | rara | 1 | ativo |

Para cada linha, você escolhe:
- **Normas:** usar a nova versão nesta auditoria, ou continuar com a do plugin.
- **Ferramentas:** atualizar antes de escanear, ou continuar com a instalada.
- **Dependências do projeto:** atualizar numa branch separada antes dos testes (com build e testes), ou continuar os testes sem atualizar.

Rascunhos e versões beta (por exemplo, o SSDF 1.2 do NIST) aparecem marcados como **não oficiais**. No CI ou sem ninguém para responder, a auditoria segue com as versões atuais e lista as decisões pendentes no topo do relatório. Para desligar: `"freshness_check": "off"` no `.devsecapp/config.json` ou `--no-freshness`.

## Hook de segredos
Depois de cada escrita ou edição do Claude, o hook procura chaves de AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, Mercado Pago, chaves privadas, segredos e `service_role` em variáveis públicas (`NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `--dart-define`) e senhas fixas no código. Quando o `gitleaks` está instalado, usa ele também. Se achar algo, mostra o trecho mascarado para o Claude corrigir na hora. Também avisa quando um `.env` não está no `.gitignore`.
- Falso positivo: adicione `devsecapp:allow-secret` na linha.
- Desligar: `DEVSECAPP_SECRET_GUARD=off`.
- Requer `bash` (no Windows, use Git Bash ou WSL).

## Ferramentas opcionais
Os agentes usam o que estiver instalado e dizem o que faltou: `semgrep`, `gitleaks`, `trufflehog`, `osv-scanner`, `trivy`, `syft`, `hadolint`, `checkov`, `codeql`, `@axe-core/playwright`, `jscpd`, `pip-audit`, `govulncheck`, `cargo-audit`, `bundler-audit`, `dependency-check`, `shellcheck`, `tflint`, `kube-linter`, `cfn-lint`. O relatório usa `python3` (3.8+, só biblioteca padrão).

## Scorecard
Ainda sem execuções registradas. Rode `/devsec-eval` localmente no Claude Code (sem CI e sem API paga) e os números de precisão, recall e F1 aparecem aqui e em `evals/results.json`.

| Versão | Benchmark | Execuções | Precisão | Recall | F1 | Falsos positivos em arquivos limpos |
|---|---|---|---|---|---|---|
| — | — | — | — | — | — | — |

## Segurança
`security-auditor` e `ai-security-auditor` são **defensivos**: encontram e corrigem vulnerabilidades em aplicações do próprio usuário ou com autorização explícita. DAST só roda contra um host que o usuário declarar como dele. Eles não geram exploits, ferramentas de ataque nem bibliotecas de jailbreak. A prova de cada correção é um teste que verifica o comportamento seguro. O `privacy-auditor` faz revisão técnica e não substitui o encarregado (DPO) nem um advogado.

## Instalação
Claude Code:
```
/plugin install devsecapp --marketplace AlexDimas238/devsecapp
```
Claude.ai / app: aceite o arquivo `devsecapp.plugin` no chat (botão de instalar). Agentes, skills e o hook ficam disponíveis em qualquer projeto.

---
Versão 0.4.0 · Licença MIT · [CHANGELOG](CHANGELOG.md)
