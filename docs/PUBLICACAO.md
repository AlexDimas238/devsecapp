# Publicação do DevSecApp — passo a passo

Ordem recomendada: **repositório → testes verdes → release → benchmark publicado → notas de terceiros → diretório da Anthropic.** Assim você chega à revisão com números públicos.

## 1. Preencher o seu usuário do GitHub (2 min)
Os arquivos usam `OWNER` no lugar do seu usuário. Na pasta do repositório:
```bash
grep -rl "OWNER" --include=*.md --include=*.json --include=*.yml . | xargs sed -i 's/OWNER/SEU_USUARIO/g'
```
(no macOS: `sed -i ''`)

## 2. Criar o repositório público (5 min)
```bash
git init && git add . && git commit -m "DevSecApp 0.3.2"
gh repo create SEU_USUARIO/devsecapp --public --source=. --push
```
Depois, no GitHub:
- **Settings → Code security → Private vulnerability reporting → Enable**, para o `SECURITY.md` funcionar.
- **Settings → Branches → Add rule** para `main`: exigir PR e o check **Validate**. Isso conta pontos no OpenSSF Scorecard.
- **Settings → Secrets and variables → Actions → New secret**: `ANTHROPIC_API_KEY`, usada só pelo workflow **Evals**.

O workflow **Validate** roda no primeiro push e precisa ficar verde.

## 3. Publicar a primeira release (2 min)
```bash
git tag v0.3.2 && git push origin v0.3.2
```
O workflow **Release** confere se a tag bate com a versão, empacota `devsecapp.plugin`, gera o SHA-256 e cria a release com as notas do CHANGELOG.

## 4. Rodar e publicar o benchmark (30–60 min, custa tokens de API)
- A release dispara o workflow **Evals**. Também dá para rodar manualmente em *Actions → Evals → Run workflow*.
- O resultado aparece no resumo da execução e como artefato `devsecapp-eval`.
- Copie os números (precisão, recall, F1, falsos positivos) para a tabela **Scorecard** do `README.md` e para `plugins/devsecapp/evals/results.json`, e faça o commit.
- Recomendado: rodar também no OWASP Juice Shop e no NodeGoat pelo `/devsec-eval` na sua máquina, e publicar as duas linhas.

Publique os números como saírem, mesmo que não sejam ótimos. É isso que dá credibilidade.

## 5. Notas independentes
- **OpenSSF Scorecard:** o workflow **Scorecard** publica a nota automaticamente, e o selo do README passa a mostrar o valor.
- **Tessl Registry:** cadastre o repositório em tessl.io para receber as notas de qualidade, impacto e segurança (Snyk) de cada skill. Ajuste o que ele apontar e publique a versão corrigida.
- **skills.sh:** a página do repositório recebe auditoria da Socket. Verifique os alertas e responda no README se algum for falso positivo (por exemplo, o hook usa `bash`, e isso é documentado).

## 6. Enviar para o diretório da Anthropic
1. Acesse **claude.ai/directory/manage** (portal de desenvolvedor, requer plano pago) → **Submit new** → **Plugin bundle**.
2. Aponte para a pasta `plugins/devsecapp` do repositório (envie um plugin por vez).
3. O portal roda a validação e a varredura de segurança. O mesmo teste local deste repositório já passa:
   `claude plugin validate --strict --profile directory plugins/devsecapp/.claude-plugin/plugin.json`
4. Na descrição do envio, cite: agentes defensivos com escopo restrito, hosts declarados, conteúdo da web tratado como dado, testes automatizados, benchmark público e `SECURITY.md`.
5. Acompanhe o status no portal. Depois da aprovação, você decide quando publicar.
6. O selo **Anthropic Verified** vem de uma revisão adicional de qualidade e segurança. Ter os números do benchmark e as notas de terceiros publicados ajuda.

## 7. Divulgação
- Abra PRs nas listas "awesome-claude-code" e "awesome-claude-skills" com uma linha e o link.
- Escreva um artigo com a comparação e os números do benchmark (LinkedIn, dev.to).
- Mantenha uma seção "Bugs encontrados com o DevSecApp" no README, somente com divulgação responsável e autorização do dono do código.

## Checklist antes de cada nova versão
- [ ] Versão igual em `plugin.json`, `marketplace.json`, `devsec_report.py` e no topo do `CHANGELOG.md` (o **Validate** confere).
- [ ] `knowledge.json` revisado, se alguma norma mudou (com fonte e data).
- [ ] Testes verdes e `claude plugin validate --strict --profile directory` sem achados.
- [ ] Benchmark rodado e números atualizados no README.
- [ ] Tag `vX.Y.Z` criada.
