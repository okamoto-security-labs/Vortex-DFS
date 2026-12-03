# Okamoto Control Plane MCP

O adaptador `autonomous-runtime/control-plane/mcp.mjs` é destinado ao Worker MCP existente. A rota proposta é `https://vortex-intelligence-mcp.gugaokamoto1.workers.dev/control-plane/mcp`. O endpoint MCP já publicado em `/mcp` retornou HTTP 401 a uma inicialização anônima. Isso comprova alcance e exigência de autenticação do endpoint existente. A rota proposta ainda precisa ser montada e validada com uma identidade autorizada do ChatGPT.

O adaptador expõe sete ferramentas tipadas e filtra anúncios e invocações pelos escopos `services:read`, `missions:read`, `missions:dispatch`, `cloudflare:read`, `builds:read`, `staging:read` e `revenue:read`. A resposta é limitada a campos e categorias definidos no código. Autorização e auditoria Vortex precedem cada operação. Falta de decisão auditada, backend indisponível, autorização expirada e argumentos extras interrompem a operação. O despacho usa o tipo fixo de canário Codex. O outbox usa o D1 existente e uma aprovação de uso único vinculada à identidade, ao SHA e à expiração. Um replay idêntico antes da expiração devolve o mesmo ID. Um conflito de chave ou tentativa de reutilizar a aprovação com outro ID é recusado. O aceite no outbox indica fila remota, não execução local.

A integração exige o código-fonte e o fluxo de release do Worker existente, seu verificador OAuth e operações privadas com as autoridades corretas:

- Vincular a autenticação a emissor, audiência, expiração, identidade e escopo. A montagem deve conservar os metadados OAuth do Worker.
- Vincular cada decisão Vortex a ator, operação e argumentos, com auditoria durável. O escopo atual de leitura do autorizador existente não autoriza despacho.
- Aplicar a migração aditiva D1 em staging por gate existente. Consumir o outbox por conexão HTTPS iniciada no host, autenticar a entrega em canal separado e transmitir ao executor somente envelopes assinados e expirantes. Reutilizar o mesmo ID no SQLite. Até essa ligação existir, manter as ferramentas que dependem dela desabilitadas.
- Fornecer operações de leitura do estado persistente, evidências de staging, metadados de Workers e logs já classificados. Revenue só deve retornar agregados de uma coorte reconciliada e autorizada.

Os testes locais exercitam inicialização autenticada, enumeração por escopo, rejeição de campos extras, auditoria antes do despacho, redução da resposta e SQL de aprovação em SQLite. O D1 implantado, a autorização real pelo DFS e a conexão autenticada no ChatGPT permanecem por validar. Nenhuma porta local pública é necessária para o desenho e nenhum serviço novo foi contratado.
