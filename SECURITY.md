# Segurança

## Modelo de ameaça (resumo)

O servidor é **somente leitura** sobre dados públicos (RDAP/WHOIS). Não tem credencial de registro de domínio.

| Risco | Defesa |
|---|---|
| Acesso sem credencial | `MCP_SECRET` com no mínimo 24 caracteres; sem ele o servidor **recusa subir**. Comparação em tempo constante (`hmac.compare_digest`) |
| Descoberta do endpoint | Qualquer caminho sem o segredo responde 404; `/health` devolve só status |
| Dados do titular do domínio | O WHOIS é lido ignorando `owner`; a resposta bruta passa por mascaramento de valores sensíveis (chaves com nome de senha/token e padrões como Bearer, JWT e URLs com senha) |
| Texto de terceiros virar instrução | Respostas de RDAP/WHOIS são tratadas como dado; o servidor não executa nada a partir delas |
| Container com privilégio demais | A imagem roda como usuário sem privilégios (uid 10001) |
| Auditoria | Mudanças na lista vigiada vão para `auditoria.jsonl` |

## O que **não** está coberto

- O segredo vai na URL (`/<MCP_SECRET>/mcp`) por compatibilidade com clientes MCP que não enviam cabeçalho. Logs de proxy reverso podem registrar a URL: trate-a como senha e **não** a monitore em ferramentas externas. O cabeçalho `Authorization: Bearer` também é aceito e é preferível quando o cliente suporta.
- A proteção contra DNS rebinding do SDK está desligada (o servidor roda atrás de proxy com domínio próprio); o segredo é a defesa.
- Não há TLS embutido: use proxy reverso com HTTPS.
- Não há limite de requisições embutido: use o do proxy.
- O segredo é único e compartilhado, sem rotação automática. Para trocar, mude `MCP_SECRET` e reinicie.

## Reportar uma vulnerabilidade

Abra uma *security advisory* privada em **Security → Report a vulnerability** neste repositório. Não abra issue pública com detalhes de exploração.
