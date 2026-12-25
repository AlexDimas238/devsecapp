# DevSecApp 0.5

Pacote de **DevSecOps** para projetos web/full-stack. São treze agentes especialistas que você aciona separadamente ou todos de uma vez. A diferença para outros auditores é que o DevSecApp **prova o que diz**: cada achado passa por um validador cego e as correções vêm com um teste que falha antes e passa depois.

Funciona em **qualquer stack**: JS/TS, Python, Java/Kotlin, C#/.NET, Go, Rust, PHP, Ruby, C/C++, Swift, Dart/Flutter, Elixir, Shell, IaC (Terraform, Dockerfile, Kubernetes, CloudFormation) e mobile (Android/iOS), inclusive repositórios poliglotas e monorepos. A matriz [`stack-matrix.md`](skills/devsec-audit/references/stack-matrix.md) diz, por ecossistema, qual scanner, sink, framework de teste, rate limiter, validador, logger e registry usar.

## Um comando só: `/devsec`
Diga o que você quer em linguagem comum. O `/devsec` escolhe o roteiro, a skill ou o agente certo. Sem pedido, ele olha o projeto e sugere o próximo passo.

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

Os comandos antigos (`/devsec-audit`, `/devsec-fix`, `/devsec-ci`, `/devsec-freshness`, `/devsec-eval`) continuam funcionando.

**Mapa do projeto:** o projeto é lido por inteiro uma vez, por um script local que não gasta tokens. Ele guarda em `.devsecapp/map/`:
- funções, classes, tabelas, rotas e títulos de documentos, com arquivo e linhas;
- o grafo de quem usa quem (imports, chamadas HTTP e tabelas SQL);
- um dicionário com os termos do negócio e uma nota por arquivo, escritos conforme o trabalho avança.

Cada pedido seguinte consulta o mapa e lê só o trecho indicado. Quando algo muda, só os arquivos alterados são relidos. O mapa fica no seu computador, fora do Git, e não guarda valores de variáveis nem arquivos `.env`. Ele diz onde olhar: o trecho real ainda é lido antes de qualquer afirmação ou mudança.

**Stack, versões e CVEs:** ele identifica as tecnologias pelos lockfiles, Dockerfiles e arquivos de versão, e consulta ao vivo:

| Pergunta | Fonte oficial |
|---|---|
| Há falha conhecida nesta versão? | OSV.dev (npm como reserva) |
| Está sendo explorada agora? | catálogo KEV da CISA |
| Qual a chance de ser explorada? | EPSS, da FIRST |
| Há versão nova, e saiu quando? | deps.dev (npm como reserva) |
| Ainda tem suporte? | endoflife.date |

Depois confere no código se a parte afetada é usada, propõe a **menor versão sem falha conhecida** e o ajuste de código segundo a documentação oficial. A correção é feita e provada numa branch própria, e só entra no projeto quando você aprova o merge. Só nomes e versões de pacotes são enviados. Os de registros privados ficam de fora quando o projeto os identifica; para garantir, liste os seus em `"private_packages": ["@empresa/*"]` no `.devsecapp/config.json`. Se uma fonte não responder, ele diz o que ficou sem verificar.

**Quem digita o código:** em `.devsecapp/config.json`, `"coding_mode": "guide"` faz o DevSecApp explicar e entregar o código exato para você digitar, sem editar seus arquivos. Com `"write"`, ele edita. Se não estiver definido, ele pergunta uma vez.

**Git:** antes de mudar arquivos, ele confere se há repositório e em que branch está.

| Onde está | Commit, push e PR |
|---|---|
| `main` (ou outra branch protegida) | não faz ali: cria uma branch de trabalho e segue nela |
| Branch de trabalho | automático |
| Merge, force push, tag, release | sempre pergunta |

Para perguntar sempre, use `"git": "ask"` em `.devsecapp/config.json`. Detalhes em [`git-policy.md`](references/git-policy.md).

**Limites:** não faz deploy, migração nem ação em produção sem um sim explícito, e não acrescenta assinatura de ferramenta aos commits.

## O que tem de novo na 0.5
- **`/devsec`**: entrada única com 18 roteiros, carregados só quando usados.
- **Equipe de agentes**: quatro novos (`coordinator`, `scout`, `builder` e `architect`), modelo ideal por tarefa e trabalho em paralelo por padrão.
- **Mapa do projeto** (`project_map.py`): lê uma vez, depois vai direto ao arquivo e à linha.
- **Verificação da stack** (`stack_check.py`): versões, CVEs, exploração ativa, fim de suporte e a menor versão segura.
- **Revisão em dois eixos**: qualidade do código e atendimento à especificação, requisito por requisito.
- **Saída enxuta** (`quiet.py`): testes, builds e scanners gravam a saída completa em `.devsecapp/logs/` e mostram só os erros e o final.
- **Cloudflare de verdade** ([`live-cloudflare.md`](references/live-cloudflare.md)): com o servidor MCP oficial ligado em somente leitura, a auditoria confere SSL, DNS, firewall, limites e prévias no painel, não só no código.
- **Verificador de código de risco** (`risk-guard.py`): local, sem rede e sem modelo.
- **Pre-commit ampliado**: também confere o código digitado à mão.
- **Erros de TypeScript durante a edição**, se o servidor de linguagem estiver instalado.

## O que veio na 0.4
- **Multi-linguagem de verdade**: detecção da stack por todos os manifestos, SCA nativo + osv-scanner, semgrep/CodeQL por linguagem, sinks por linguagem, IaC (tflint, kube-linter, cfn-lint, hadolint), shellcheck e mobile.
- **Gap checks obrigatórios** (fase 3b do `/devsec-audit`), cada um com evidência `arquivo:linha` ou query e correção concreta: RLS ausente, RLS permissiva / `service_role` exposta (Supabase e Firebase), storage público, rate limit e DoS (só revisão estática), prompt injection, saída de LLM sem validação / alucinação, **slopsquatting** (dependência que não existe no registry), isolamento entre clientes, CSRF, webhook, sessão e cargo revogados, campos indevidos e código externo no CI.
- **Cobertura**: o relatório mostra os arquivos sensíveis que nenhum agente leu.
- **Código enxuto**: usa primeiro o que o projeto, a linguagem ou uma dependência já resolve, sem cortar validação, segurança ou acessibilidade. Atalhos conscientes ficam marcados com `shortcut:`.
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
- **Modelo certo por tarefa**: Haiku e Sonnet por padrão, Opus só com motivo (desde a 0.6).
- **Benchmark próprio** (`/devsec-eval`, manual, pede confirmação): mede precisão e recall em código com falhas conhecidas.

## Agentes

**Coordenação:** a conversa principal divide as tarefas, revisa cada entrega contra o seu pedido e o que o projeto definiu, e toma as decisões. Em trabalhos grandes, o `coordinator` assume esse papel. As decisões difíceis de desfazer são confrontadas por um agente mais forte, em no máximo duas rodadas, e o PR registra a escolha, a objeção e o motivo.

**Sem interrupções:** na branch de trabalho ele decide e segue, com base no pedido, nas definições do projeto e nas boas práticas de engenharia. Só ficam para você, reunidos no final: merge, produção, apagar dados, gastos, credenciais, publicar ou enviar mensagens, mudar o escopo e aceitar risco de segurança. Regras em [`decisions.md`](references/decisions.md). Para voltar a aprovar cada etapa: `"autonomy": "ask"`.

Trabalham em equipe por padrão, com a menor equipe que resolve. Tarefa pequena usa um ajudante; conversa, consulta rápida e ação de Git, nenhum. Regras em [`team.md`](references/team.md).

| Modelo | Usado para |
|---|---|
| Haiku | localizar, listar, rodar testes e scanners, ler logs, edições repetidas |
| Sonnet | criar, testar, revisar, documentar e auditar no dia a dia |
| Opus | mudar a regra de login, permissão, pagamento, criptografia ou migração; confrontar decisão difícil de desfazer; quando o Sonnet falhou; parte de segurança da auditoria completa |
| Fable | só se você pedir, ou em decisão excepcional que o Opus não resolveu; nunca em segurança |

**Nível de gasto**, em `.devsecapp/config.json`:

| `"budget"` | Opus por pedido |
|---|---|
| `"economy"` | nenhum, a não ser que você peça |
| `"balanced"` (padrão) | nenhum em tarefa pequena, 1 em média, 2 em grande ou auditoria completa |
| `"max"` | sempre que houver motivo |

A conversa principal usa o modelo que você escolheu no Claude Code, e o plugin não muda isso. Para o dia a dia, `/model sonnet` costuma ser a maior economia. Outros ajustes: `"max_agents": 4` e `"fable": "off"`.

**Para gastar menos tokens:** diga onde, o quê e como saber que ficou pronto ("no cadastro de cliente, adiciona o campo observação, opcional, até 500 letras"); junte pedidos da mesma tela; use `/clear` ao mudar de assunto; passe o caminho em vez de colar arquivos e logs.

| Agente | Função | Modelo | Frameworks de base |
|--------|--------|--------|--------------------|
| `coordinator` | Divide, revisa as entregas, decide e busca consenso | Sonnet | definições do projeto, ADR |
| `scout` | Localiza código, lista usos, lê logs e levanta fatos | Haiku | mapa do projeto |
| `builder` | Implementa uma parte aprovada, com testes | Sonnet | padrões do próprio projeto |
| `architect` | Decisões difíceis de desfazer e causas de erro que resistiram | Opus | ADR, comparação de alternativas |
| `threat-modeler` | Ativos, fluxos, fronteiras de confiança e ameaças ranqueadas | Sonnet | Threat Modeling Manifesto, STRIDE, LINDDUN, OWASP, ATT&CK/ATLAS |
| `security-auditor` | Auditoria **defensiva**: recon → scan (SAST/SCA/segredos/IaC/DAST autorizado) → análise de variantes → correção | Sonnet | OWASP Top 10:2025, ASVS 5.0, CWE Top 25 (2025), ATT&CK, NIST SSDF |
| `ai-security-auditor` | Prompt injection, vazamento via prompt, agência excessiva, MCP, consumo sem limite | Sonnet | OWASP LLM Top 10 2026, OWASP Agentic Top 10 2026, OWASP MCP Top 10, MITRE ATLAS, NIST AI RMF |
| `privacy-auditor` | Mapa de dados pessoais, base legal, logs, consentimento, direitos do titular, retenção | Sonnet | LGPD, resoluções da ANPD, Marco Civil art. 15, GDPR, LINDDUN |
| `code-reviewer` | Revisão de diff/PR: correção, performance, segurança, manutenção | Sonnet | Google Eng. Practices, OWASP Top 10:2025, 12-Factor, Core Web Vitals |
| `code-analyzer` | Saúde do código, complexidade, duplicação, tipagem | Sonnet | Clean Code, SOLID, complexidade cognitiva, ESLint, SonarQube |
| `system-tester` | Estratégia de testes, testes reais e **testes de regressão que provam correções** | Sonnet | Pirâmide/Troféu, Vitest/Jest, Testing Library, Supertest, Playwright |
| `ux-tester` | Usabilidade + acessibilidade | Sonnet | WCAG 2.2 AA, WAI-ARIA, Nielsen, Playwright + axe, eMAG |
| `finding-validator` | Tenta **refutar** cada achado sem ver o raciocínio original e dá nota de 0 a 100 | Sonnet | — |

## Skills

| Skill | O que faz |
|-------|-----------|
| `/devsec` | Entrada única: entende o pedido e aciona o roteiro, a skill ou o agente certo. |
| `/devsec-audit` | Auditoria completa: modelo de ameaças → 7 especialistas em paralelo → validação cega → linha de base → nota → relatório + SARIF. Opções: `--diff`, `--quick`, `--threshold N`, `--no-validate`, `--no-freshness`, `--pr`, `--fix`. |
| `/devsec-fix` | Corrige achados com prova: teste vermelho → correção mínima → teste verde + suíte inteira + reescaneamento. Trabalha numa branch e segue a política de Git. |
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

## Verificador de código de risco
Confere só o texto recém-escrito e avisa uma vez por arquivo e regra em cada sessão: SQL montado com texto, comando de shell com variável, HTML sem escape, `eval`, leitura insegura (`pickle`, `yaml.load`), verificação TLS desligada, criptografia fraca, `Math.random` em segredo, JWT sem assinatura, RLS aberta, SQL que apaga dados e injeção em workflow.
- É uma checagem por padrões: pode errar e não substitui o `/devsec-audit`.
- Exceção justificada: `devsecapp:allow-risk` na linha, ou caminhos em `.devsecapp/risk-guard-ignore`.
- Desligar: `DEVSECAPP_RISK_GUARD=off`. Requer `python3`.
- No pre-commit (`/devsec-ci`) ele só avisa. Para bloquear: `DEVSECAPP_RISK_STRICT=1`.

## TypeScript
Para ver erros de tipo durante a edição no Claude Code: `npm install -g typescript-language-server typescript`. Sem isso, o resto do plugin funciona normalmente. Se você já usa o plugin `typescript-lsp`, mantenha só um dos dois.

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
Versão 0.7.0 · Licença MIT · [CHANGELOG](CHANGELOG.md) · [Créditos](THIRD_PARTY_NOTICES.md)
