# Okamoto Control Plane MCP

O adaptador `autonomous-runtime/control-plane/mcp.mjs` é destinado ao Worker MCP existente. A rota proposta é `https://vortex-intelligence-mcp.gugaokamoto1.workers.dev/control-plane/mcp`. O endpoint MCP já publicado em `/mcp` retornou HTTP 401 a uma inicialização anônima. Isso comprova alcance e exigência de autenticação do endpoint existente. A rota proposta ainda precisa ser montada e validada com uma identidade autorizada do ChatGPT.

O adaptador expõe sete ferramentas tipadas e filtra anúncios e invocações pelos escopos `services:read`, `missions:read`, `missions:dispatch`, `cloudflare:read`, `builds:read`, `staging:read` e `revenue:read`. A resposta é limitada a campos e categorias definidos no código. Autorização e auditoria Vortex precedem cada operação. Falta de decisão auditada, backend indisponível, autorização expirada e argumentos extras interrompem a operação. O despacho usa o tipo fixo de canário Codex. O outbox usa o D1 existente e uma aprovação de uso único vinculada à identidade, ao SHA e à expiração. Um replay idêntico antes da expiração devolve o mesmo ID. Um conflito de chave ou tentativa de reutilizar a aprovação com outro ID é recusado. O aceite no outbox indica fila remota, não execução local.

A integração exige o código-fonte e o fluxo de release do Worker existente, seu verificador OAuth e operações privadas com as autoridades corretas:

- Vincular a autenticação a emissor, audiência, expiração, identidade e escopo. A montagem deve conservar os metadados OAuth do Worker.
- Vincular cada decisão Vortex a ator, operação e argumentos, com auditoria durável. O escopo atual de leitura do autorizador existente não autoriza despacho.
- Aplicar a migração aditiva D1 em staging por gate existente. Consumir o outbox por conexão HTTPS iniciada no host, autenticar a entrega em canal separado e transmitir ao executor somente envelopes assinados e expirantes. Reutilizar o mesmo ID no SQLite. Até essa ligação existir, manter as ferramentas que dependem dela desabilitadas.
- Fornecer operações de leitura do estado persistente, evidências de staging, metadados de Workers e logs já classificados. Revenue só deve retornar agregados de uma coorte reconciliada e autorizada.

Os testes locais exercitam inicialização autenticada, enumeração por escopo, rejeição de campos extras, auditoria antes do despacho, redução da resposta e SQL de aprovação em SQLite. O D1 implantado, a autorização real pelo DFS e a conexão autenticada no ChatGPT permanecem por validar. Nenhuma porta local pública é necessária para o desenho e nenhum serviço novo foi contratado.

## Recuperação e preparação do Worker existente

O Wrangler 4.170.0 autenticou pela sessão existente. A implantação mais recente no histórico direcionava 100% do tráfego para `89543b6a-344f-4303-9eb9-3c5743b8a11d`. A implantação anterior, `aa28dad5`, também aparece no histórico. A listagem retornou primeiro o registro mais antigo.

O fonte original de edição não apareceu na busca local. O snapshot implantado foi recuperado com `wrangler init --from-dash vortex-intelligence-mcp --no-delegate-c3` em diretório privado. A tentativa com delegação ao C3 produziu um template e foi descartada como fonte de integração. O snapshot, a configuração recuperada e o candidato ficaram fora do Git. No candidato, somente o entrypoint mudou na configuração. O módulo legado e o binding D1 foram comparados com a cópia recuperada.

`mountControlPlane(legacy)` encaminha qualquer rota diferente de `/control-plane/mcp` ao handler existente. A nova rota usa o binding privado `CONTROL_PLANE_GATEWAY`, separado dos tokens de leitura e sincronização. O gateway precisa autenticar o bearer do ChatGPT, autorizar e auditar a operação no Vortex e aplicar a autorização novamente na fronteira que executa a chamada. A ausência desse binding retorna indisponibilidade. A implantação atual usa bearer próprio nas rotas legadas. A configuração da identidade do ChatGPT e a descoberta OAuth da rota nova dependem do gateway autorizado.

O dry-run do Wrangler empacotou o candidato. O bundle passou testes locais com identidade sintética para os contratos MCP, isolamento entre tokens e encaminhamento das rotas antigas. O teste usou fixtures e não acessou dados do D1 de produção. O staging hospedado e a conexão autenticada no ChatGPT dependem do gateway e de uma identidade autorizada. Nenhum upload, deploy, migração ou rollback foi executado. A versão ativa permanece o ponto de referência para reversão.
