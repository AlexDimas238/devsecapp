# DevSecApp

[![Validate](https://github.com/AlexDimas238/devsecapp/actions/workflows/validate.yml/badge.svg)](https://github.com/AlexDimas238/devsecapp/actions/workflows/validate.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/AlexDimas238/devsecapp/badge)](https://scorecard.dev/viewer/?uri=github.com/AlexDimas238/devsecapp)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Plugin de **DevSecOps** para o Claude (Claude Code, Claude.ai e app) com treze agentes, cada um no modelo ideal para a tarefa (Haiku, Sonnet, Opus ou Fable) e trabalhando em paralelo: modelagem de ameaças, segurança defensiva, segurança de IA/LLM, privacidade (LGPD), code review, saúde do código, testes e UX/acessibilidade. Funciona em qualquer stack (JS/TS, Python, Java/Kotlin, .NET, Go, Rust, PHP, Ruby, C/C++, Swift, Flutter, Elixir, Shell, IaC, Android/iOS) e faz checagens obrigatórias de RLS (Supabase/Firebase), storage público, rate limit, prompt injection, saída de LLM e slopsquatting.

O DevSecApp **prova o que diz**:
- cada achado passa por um **validador cego**, que dá nota de confiança de 0 a 100;
- cada correção vem com um **teste que falha antes e passa depois**;
- os CVEs são consultados **ao vivo** (OSV, GitHub Advisory, CISA KEV, EPSS);
- versões novas são mostradas com idade e frequência de lançamento, e **nada entra na branch principal sem a sua aprovação**;
- a precisão e o recall do próprio plugin são **medidos e publicados** abaixo.

## Instalação

**Claude Code**
```
/plugin marketplace add AlexDimas238/devsecapp
/plugin install devsecapp@devsecapp-marketplace
```
ou, no Claude Code 2.1.275 ou mais recente:
```
/plugin install devsecapp --marketplace AlexDimas238/devsecapp
```

**Claude.ai / app**: baixe `devsecapp.plugin` da [última release](https://github.com/AlexDimas238/devsecapp/releases/latest) e envie o arquivo numa conversa com o Claude; o cartão do plugin tem o botão de instalar.

## Uso rápido

O dia a dia usa um comando só. Diga o que você quer em linguagem comum:

| Você quer | Diga, por exemplo |
|---|---|
| Planejar e testar uma ideia | `/devsec me questiona sobre esse plano` |
| Desenhar sistema, API ou banco | `/devsec desenha o módulo de reservas` |
| Criar uma funcionalidade | `/devsec cria o filtro por data` |
| Digitar você mesmo, com guia | `/devsec me guia para fazer o cadastro` |
| Achar a causa de um erro | `/devsec esse erro não sai` |
| Revisar contra a especificação | `/devsec revisa essa mudança` |
| Melhorar estrutura ou dívida técnica | `/devsec o que vale refatorar?` |
| Simplificar código | `/devsec simplifica esse arquivo` |
| Protótipo ou tela | `/devsec faz um protótipo dessa tela` |
| Padronizar repositório ou fazer deploy | `/devsec vou fazer deploy` |
| Tratar um incidente | `/devsec caiu a produção` |
| Documentar | `/devsec escreve o README` |
| Resumir o andamento | `/devsec o que andou essa semana?` |
| Mapear o projeto ou achar algo | `/devsec onde fica o cancelamento?` |
| Continuar em outro chat | `/devsec prepara a passagem` |
| Aprender | `/devsec me ensina índices no PostgreSQL` |
| Ver versões, CVEs e atualizar com segurança | `/devsec tem atualização ou CVE nova?` |
| Auditar e corrigir segurança | `/devsec audita o projeto` |

Também dá para chamar direto:

| Comando | O que faz |
|---|---|
| `/devsec-audit` | Auditoria completa: versões em vigor → modelo de ameaças → especialistas em paralelo → validação cega → nota → relatório + SARIF |
| `/devsec-audit --diff --quick` | Rotina de PR: só os arquivos alterados, foco em segurança |
| `/devsec-fix` | Corrige os achados críticos e altos com prova vermelho → verde |
| `/devsec-ci` | Instala o pre-commit de segredos e explica o SARIF e o envio opcional à aba Security do GitHub (sem API paga, sem Claude em CI) |
| `/devsec-freshness` | Verifica versões novas de normas, ferramentas e frameworks e pede aprovação |
| `/devsec-eval` | Manual, pede confirmação (gasta muitos tokens). Mede a precisão e o recall do plugin |

Documentação completa do plugin: [plugins/devsecapp/README.md](plugins/devsecapp/README.md).

## Scorecard (medido, não estimado)

Resultados do `/devsec-eval`, executado localmente no Claude Code (não roda em CI nem usa API paga) e registrados em [`plugins/devsecapp/evals/results.json`](plugins/devsecapp/evals/results.json).

| Versão | Benchmark | Execuções | Precisão | Recall | F1 | Falsos positivos em arquivos limpos |
|---|---|---|---|---|---|---|
| 0.5.0 | seeded v2 (20 falhas, 4 arquivos limpos) | — | — | — | — | — |

_Ainda sem execução publicada. O benchmark e o gabarito estão em [`plugins/devsecapp/evals/seeded`](plugins/devsecapp/evals/seeded); qualquer pessoa pode reproduzir._

## Segurança e escopo
- O DevSecApp não trabalha na branch principal: cria uma branch e nela faz commit, push e PR sozinho. Merge sempre pede confirmação. Para perguntar sempre: `"git": "ask"` em `.devsecapp/config.json`.
- Os agentes de segurança são **defensivos**: só analisam código seu ou com autorização explícita, e não geram exploits nem ferramentas de ataque.
- DAST só roda contra um host que você declarar como seu.
- Os hooks de segredos e de código de risco rodam na sua máquina, só leem o que acabou de ser escrito e não enviam nada para fora.
- Os sites que o plugin pode acessar estão declarados em `plugin.json` (`network.hosts`).
- Conteúdo baixado da web é tratado como dado, nunca como instrução.

Para reportar uma vulnerabilidade no próprio plugin, veja [SECURITY.md](SECURITY.md).

## Contribuindo
Veja [CONTRIBUTING.md](CONTRIBUTING.md). Toda mudança passa pela validação do plugin, pelos testes automatizados e pelo benchmark.

## Licença
[MIT](LICENSE) © 2026 Alexandre Dimas. Créditos em [THIRD_PARTY_NOTICES.md](plugins/devsecapp/THIRD_PARTY_NOTICES.md).
