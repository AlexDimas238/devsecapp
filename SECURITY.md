# Política de segurança

## Versões com suporte

| Versão | Suporte |
|---|---|
| 0.3.x | ✅ correções de segurança |
| < 0.3 | ❌ atualize para a última versão |

## Como reportar uma vulnerabilidade

**Não abra uma issue pública.** Use o reporte privado do GitHub: aba **Security → Report a vulnerability** deste repositório.

Inclua:
- versão do plugin e onde ele roda (Claude Code, Claude.ai, app, CI);
- o componente afetado (agente, skill, hook `secret-guard`, script `devsec_report.py`, workflow);
- passos para reproduzir e o impacto esperado.

Exemplos do que nos interessa:
- prompt injection que faça um agente ignorar as regras de escopo (atacar alvo não autorizado, editar arquivos sem pedido, vazar segredos);
- o hook de segredos exibindo um segredo sem máscara ou executando conteúdo do arquivo;
- o script de relatório executando ou interpretando conteúdo dos achados;
- falhas nos workflows de exemplo (ex.: segredo exposto a PR de fork).

## Prazos
- Confirmação de recebimento: até 5 dias úteis.
- Avaliação inicial: até 10 dias úteis.
- Correção: conforme a gravidade, com crédito ao pesquisador no CHANGELOG (se desejar).

## Escopo do próprio plugin
O DevSecApp é uma ferramenta **defensiva**. Pedidos para ele gerar exploits, atacar sistemas de terceiros ou contornar suas regras de autorização não são bugs. São usos fora do escopo, e o plugin deve recusá-los.
