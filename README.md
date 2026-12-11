<p align="center"><img src="docs/images/banner.svg" alt="registro-br-mcp" width="100%"></p>

<p align="center">
  <a href="https://github.com/RicardovSantos/registro-br-mcp/actions/workflows/ci.yml"><img src="https://github.com/RicardovSantos/registro-br-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab" alt="Python 3.12">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-green" alt="MIT">
</p>

Servidor [MCP](https://modelcontextprotocol.io) que deixa o Claude (ou qualquer cliente MCP) responder **"quando vencem meus domínios?"**: vencimento, situação, servidores de nomes e DNSSEC de domínios `.br` (Registro.br) e de qualquer outro registro.

É **somente leitura** sobre dados públicos (RDAP e WHOIS). Não entra na conta do Registro.br, não renova, não paga, não transfere e não altera nada.

<p align="center"><img src="docs/images/fluxo-consulta.svg" alt="Da pergunta ao vencimento do domínio" width="90%"></p>

## Por que eu fiz este MCP

| Problema | Solução |
|---|---|
| Os domínios meus e dos meus clientes vencem em datas diferentes, e esquecer uma renovação derruba o site. | Consulta ao RDAP e ao WHOIS públicos, sem entrar na conta, com a lista ordenada pelo vencimento mais próximo. |

## Ferramentas

| Ferramenta | O que faz |
|---|---|
| `vencimentos` | Domínios vigiados, do vencimento mais próximo ao mais distante, com dias restantes. `dias=30` mostra só os que vencem em até 30 dias ou já venceram |
| `ver_dominio` | Um domínio qualquer: datas, status, servidores de nomes, DNSSEC. Também diz se o nome está livre |
| `listar_dominios` | A lista vigiada |
| `adicionar_dominios` / `remover_dominio` | Mexem só na lista vigiada (`dominio.com.br \| nota`) |
| `resposta_bruta` | O que a fonte devolveu, para diagnosticar quando a data não aparece |
| `testar_conexao` | Confere se RDAP e WHOIS respondem a partir do servidor |
| `historico_acoes` | Trilha de auditoria da lista vigiada |

## Como funciona

- `.br`: RDAP em `rdap.registro.br`; se a data não vier, completa com o WHOIS de `whois.registro.br`.
- Outros domínios: RDAP via `rdap.org`, que redireciona para o registro certo.
- Cache de 6 horas por domínio (`atualizar=true` força nova consulta).
- O WHOIS é lido ignorando os dados do titular.
- Se nenhuma fonte trouxer a data, o MCP diz isso. Nunca inventa vencimento.

## Começando

```bash
git clone https://github.com/RicardovSantos/registro-br-mcp
cd registro-br-mcp
cp .env.example .env        # preencha MCP_SECRET (veja abaixo)
docker compose up --build   # ou: pip install -r requirements.txt && python -m app.server
```

Endpoint: `http://127.0.0.1:8000/<MCP_SECRET>/mcp`. Para expor na internet, coloque um proxy reverso com HTTPS na frente.

Conectar no Claude: *Configurações → Conectores → Adicionar conector personalizado* e informe a URL acima. Clientes que enviam cabeçalho também podem usar `Authorization: Bearer <MCP_SECRET>` na URL `/mcp`.

### Variáveis de ambiente

| Variável | Obrigatória | Onde obter / para quê |
|---|---|---|
| `MCP_SECRET` | **sim** | Segredo do endpoint, mínimo 24 caracteres. Gere com `python -c "import secrets;print(secrets.token_urlsafe(32))"` e guarde no painel de segredos do seu host. **Nunca** no repositório. Sem ele o servidor não sobe |
| `DOMINIOS_INICIAIS` | não | Domínios vigiados na primeira subida, separados por vírgula |
| `DADOS_DIR` | não | Padrão `/data`. Guarda `dominios.json` e `auditoria.jsonl`. Monte como volume para a lista sobreviver a reinícios |
| `CACHE_TTL_S` | não | Padrão `21600` (6 h) |
| `PORT` / `LOG_LEVEL` | não | Padrão `8000` / `INFO` |

## Testes

```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

Os testes não dependem de rede. O CI roda testes e varredura de segredos (gitleaks) a cada push.

## Segurança e limitações

Veja [SECURITY.md](SECURITY.md). Em resumo: segredo obrigatório e comparado em tempo constante, caminhos sem o segredo respondem 404, imagem Docker sem root, mascaramento de segredos nas respostas e na auditoria. Limitações assumidas: o segredo pode ir na URL (logs de proxy podem registrá-la), a proteção contra DNS rebinding do SDK está desligada, e não há TLS nem limite de requisições embutidos.

## Licença

[MIT](LICENSE) · Ricardo Santos
