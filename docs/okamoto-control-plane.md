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

## Gateway, entrega e gates de publicação

O módulo `gateway.mjs` implementa as fronteiras do gateway privado e da entrega do Runtime. A leitura de missão é restrita ao ator que iniciou o despacho. O despacho exige uma aprovação vigente para o SHA e uma decisão Vortex auditada. A entrega tem uma identidade separada e só emite envelopes para o SHA escolhido pelo operador. O courier inicia HTTPS de saída e grava a missão na fila SQLite existente antes de reportar o resultado terminal. A credencial de transporte e a chave de assinatura são distintas. Um resultado terminal não pode ser revertido para `queued`.

Procedimento de staging:

1. Usar Worker e D1 de staging já autorizados, ou staging local com fixtures isolados. O snapshot de produção pode servir de base ao bundle, preservando as rotas legadas e o módulo original. Aplicar as migrações aditivas de aprovação, despacho e recibo apenas no D1 de staging.
2. Configurar o verificador da identidade ChatGPT no gateway com emissor, audiência, expiração e escopos reais. Expor somente as operações acompanhadas das fontes autorizadas. A configuração de descoberta OAuth deve acompanhar a rota MCP. Não reutilizar os tokens de leitura ou sincronização legados.
3. Vincular a função de autorização ao Vortex DFS com autorização auditável para o efeito de despacho. O contrato existente para leitura não concede esse efeito. Manter despacho bloqueado sem uma decisão durável vinculada à identidade, argumentos e aprovação.
4. Montar o gateway como binding privado. Montar apenas `/control-plane/executor/pull` e `/control-plane/executor/receipt` no ingress HTTPS do Runtime, protegidos pela identidade separada do host. Subir o courier com `FACTORY_DELIVERY_URL`, `FACTORY_DELIVERY_TOKEN` e `FACTORY_DELIVERY_SIGNING_KEY` provisionados pelo canal de segredos, sem expor os valores e sem abrir uma porta local.
5. Conectar ChatGPT à URL de staging e validar `initialize`, escopos de `tools/list` e leitura autorizada. Enviar um canário com aprovação de uso único criada por operador, observar `codex_verified` na mesma missão e confirmar audit trail e rejeição de replay modificado, identidade incorreta e escopo insuficiente. Para Revenue, conectar só o agregado de coorte reconciliada produzido a partir dos dois exports autorizados.
6. Promover somente com os gates vigentes. Conferir o inventário imediatamente antes da promoção, incluindo a versão `89543b6a-344f-4303-9eb9-3c5743b8a11d`, rotas legadas e bindings. Em caso de regressão após a promoção, restaurar a versão registrada pelo procedimento Wrangler aprovado e verificar versão, percentual e rotas antigas. A reversão de código não desfaz estados D1; manter as migrações aditivas e reconciliar recibos em separado.

Os testes de contrato locais exercitam autenticação separada, recusa antes de decisão auditada, validação da assinatura na fila existente, deduplicação e recibo terminal. Eles simulam a identidade e a decisão do Vortex e não equivalem a um canário hospedado. O gateway permanece sem publicação até que as dependências de identidade, autorização e staging sejam provisionadas.

## Separação da autenticação experimental

O Control Plane autentica a identidade MCP pelo verificador configurado no gateway e a entrega por identidade de transporte separada mais HMAC-SHA256 na fila Factory. O assinador LWE experimental não participa dessas decisões. Seus consumidores no backend são os endpoints PQC legados, o benchmark e a persistência de chaves legadas. A correção de verificação mantém a serialização e a geração existentes e restringe resíduos aos valores produzidos pelo gerador de chaves. O algoritmo experimental continua impróprio para identidade de produção.

O courier usa `courier_pending_receipts` no mesmo SQLite da Factory. A aceitação do envelope e o registro do destino do recibo são atômicos. Se uma missão já começou e a janela de entrega remota expirar, o resultado terminal ainda pode ser devolvido após reinício do courier. O gateway aceita repetir o mesmo recibo confirmado sem permitir mudança de um resultado terminal. A unidade `okamoto-factory-courier.service` só deve ser habilitada quando houver uma identidade e um endpoint de staging validados.

## Campos de ativação

O Worker candidato exige `CONTROL_PLANE_OAUTH_RESOURCE` com a URL HTTPS exata de staging terminada em `/control-plane/mcp`, `CONTROL_PLANE_OAUTH_ISSUER` com o emissor existente, e `CONTROL_PLANE_GATEWAY` como binding privado. A descoberta está em `/.well-known/oauth-protected-resource/control-plane/mcp`. O gateway deve validar emissor, audiência igual ao recurso, expiração, tenant e escopos. Habilite Authorization Code com PKCE S256. Use CIMD se o provedor aprovado suportar, ou registre um cliente OAuth dedicado segundo sua política. Use o redirect URI exato exibido no cadastro do ChatGPT. Não use a identidade do courier como identidade do ChatGPT.

Em [ChatGPT Plugins](https://chatgpt.com/plugins), escolha **Add custom MCP server**, informe a URL HTTPS validada de staging e escolha OAuth. Primeiro conceda somente `missions:read` e os escopos de leitura ligados a fontes efetivamente validadas. Para o canário, conceda `missions:dispatch` ao operador de staging e crie uma aprovação de uso único vinculada a sujeito, tenant, SHA e expiração. Verifique OAuth, listagem por escopo, despacho e retorno do mesmo ID com `codex_verified`. Consulte a [referência de autenticação do ChatGPT](https://developers.openai.com/plugins/build/auth).

Provisione no gestor autorizado do host `FACTORY_DELIVERY_URL`, `FACTORY_DELIVERY_TOKEN` e `FACTORY_DELIVERY_SIGNING_KEY`. O URL termina em `/control-plane/executor`. Transporte e HMAC usam valores distintos e exclusivos do ambiente. O cliente Vortex usa somente `control-plane:codex-smoke:audit` e fica vinculado ao tenant e ao SHA de staging. Preserve o cliente legado e as rotas atuais. Confirme os Workers de staging e que o binding do D1 `vortex-staging` pertence a esta integração antes da aplicação das migrações.

## Oferta Stripe preparada para aprovação

A leitura do catálogo live não retornou produto correspondente ao Sprint nem preço unitário USD de `49900`. A inspeção das 15 Payment Links, incluindo seus itens, também não registrou correspondência. Isso descreve o catálogo consultado. Pagamentos e conversões da oferta continuam sem aferição.

Rascunho de ativação para o catálogo existente, sem criação em live:

- Produto `AI Agent Security Sprint`.
- Preço avulso em USD com `unit_amount=49900`.
- Payment Link dedicado à oferta aprovada, com ID de produto e preço associados ao CRM de Sales. Ative somente após aprovação do escopo, termos e identidade comercial. Antes de publicar, reconfirme por nome, preço e referência comercial para evitar duplicata.
- Para conciliar, obtenha da fonte autorizada de Sales a mesma coorte e janela do agregado de Stripe. Identifique apenas pagamentos da oferta pelo ID final, exclua sessões de teste e use conversões pagas confirmadas. Registre somente agregados no Runtime. A evidência de um item de catálogo ou de um link de pagamento não reflete uma venda.

## Release do Control Plane em staging

O workflow `Control Plane MCP staging` só publica a partir de `integration/okamoto-enterprise` e exige o ambiente GitHub `staging`. O push só dispara a publicação quando a variável de repositório `CONTROL_PLANE_STAGING_AUTO_RELEASE=true` estiver habilitada. O disparo manual depende de o GitHub reconhecer o workflow na branch padrão. As execuções são serializadas. A primeira execução exige um Worker dedicado de staging já autorizado com uma versão ativa a 100%, para existir um destino de rollback.

O Worker alvo é `okamoto-control-plane-staging` e aponta por service binding para `okamoto-control-plane-gateway-staging`. O release publica apenas a fachada MCP de staging. O gateway existente precisa fornecer o verificador OAuth, a autorização Vortex e o outbox D1 de staging. A fachada não mantém dados, não aplica migrações e responde 404 fora das rotas do Control Plane.

| GitHub staging | Uso e acesso mínimos |
| --- | --- |
| Variable `CLOUDFLARE_ACCOUNT_ID` | Conta do Worker de staging já aprovado. |
| Variable `CONTROL_PLANE_STAGING_ORIGIN` | URL HTTPS workers.dev exata do Worker `okamoto-control-plane-staging`. |
| Variable `CONTROL_PLANE_OAUTH_ISSUER` | URL HTTPS do emissor autorizado pelo gateway de staging. |
| Secret `CLOUDFLARE_API_TOKEN` | Workers Scripts Edit na conta para ler versões, publicar e reverter. Use identidade dedicada. Não configure permissões D1, DNS ou Zone para este workflow. |
| Secret `CONTROL_PLANE_SMOKE_TOKEN` | Bearer de staging com audiência igual à URL MCP e apenas `cloudflare:read`. Renove pelo canal autorizado antes de expirar. |

O smoke exige discovery correspondente, desafio Bearer, recusa de token inválido, inicialização autenticada, listagem limitada a `workers_get`, leitura autorizada e recusa de despacho pelo escopo. A leitura passa pelo contrato de autorização e auditoria do gateway. Confirme o registro persistido na fonte Vortex autorizada antes de aceitar um canário real. O workflow restaura a versão anterior se o smoke falhar e o candidato ainda detiver 100% do tráfego.

Para o canário, use uma identidade separada com `missions:dispatch` e `missions:read`, aprovação Vortex de uso único vinculada ao SHA e um executor hospedado autorizado. Configure `FACTORY_DELIVERY_URL`, `FACTORY_DELIVERY_TOKEN` e `FACTORY_DELIVERY_SIGNING_KEY` no executor, com volume privado persistente para a fila SQLite, identidade Codex própria e as unidades existentes. O smoke de publicação não concede despacho nem envia uma missão. O aceite operacional requer verificar o mesmo ID no outbox, no registro Vortex e no recibo `codex_verified`.

A regra de revisão exige aprovação de uma identidade humana ou de integração elegível, independente do autor segundo o GitHub. Use revisão automatizada para evidência técnica e um revisor autorizado para aprovação quando o fundador for o autor. Em PR de autoria independente, o fundador pode ser o revisor se o GitHub contabilizar sua aprovação. A regra descarta aprovações após novos commits.

Após um operador autorizado despachar o canário, execute
`python3 autonomous-runtime/control-plane/verify_staging_receipt.py <mission_id>`.
Use `CONTROL_PLANE_STAGING_ORIGIN` e `CONTROL_PLANE_RECEIPT_TOKEN` com apenas
`missions:read`, emitido para o mesmo sujeito que iniciou a missão. O verificador
acompanha o ID por uma janela de 120 segundos e só retorna sucesso para
`codex_verified`. Registre em separado a decisão persistida do Vortex ligada
à aprovação, ao SHA e ao ID. A verificação não cria missões, não repete despachos
e não serve como prova isolada de auditoria.

## Gateway dedicado e bootstrap

Use apenas `okamoto-control-plane-staging` (fachada) e
`okamoto-control-plane-gateway-staging` (gateway privado). O gateway executa o
autorizador Vortex no próprio Worker e persiste sua auditoria junto ao outbox,
no D1 exclusivo `okamoto-control-plane-staging`. A pasta
`autonomous-runtime/control-plane/migrations/` contém somente os schemas de
auditoria, aprovação, despacho e recibo. O D1 comercial e o Runtime existentes
ficam fora desta publicação.

O gateway requer issuer e JWKS HTTPS aprovados, token de acesso `at+jwt` RS256
com `kid`, audiência exata do MCP, tenant, sujeito, expiração e escopos. As
variáveis são `CONTROL_PLANE_OAUTH_ISSUER`, `CONTROL_PLANE_OAUTH_JWKS_URL`,
`CONTROL_PLANE_TENANT_ID`, `CONTROL_PLANE_APPROVED_COMMIT` e
`CONTROL_PLANE_STAGING_D1_ID`. O renderizador
`python3 autonomous-runtime/control-plane/render_gateway_staging.py` produz
somente configuração não secreta. Os secrets do gateway são
`CONTROL_PLANE_VORTEX_API_KEY`, `FACTORY_DELIVERY_TOKEN` e
`FACTORY_DELIVERY_SIGNING_KEY`. O Courier vive no executor autorizado, com
`FACTORY_DELIVERY_URL` apontando para a fachada de staging terminada em
`/control-plane/executor`. Somente `/pull` e `/receipt` chegam ao gateway
pela fachada, e ambas exigem autenticação de transporte separada.

Sequência autorizada de bootstrap:

1. Confirme o banco separado por nome e UUID com
   `GET /accounts/{account_id}/d1/database?name=okamoto-control-plane-staging`.
   Se estiver ausente e a conta tiver capacidade gratuita, crie apenas esse
   banco com `POST /accounts/{account_id}/d1/database` e corpo
   `{"name":"okamoto-control-plane-staging"}`. Confirme o UUID pelo inventário
   antes de aplicar as migrações da pasta dedicada com Wrangler no alvo
   `okamoto-control-plane-staging`.
2. Publique o gateway usando o manifesto renderizado e apenas o binding D1
   `DB`. Mantenha `workers_dev=false`, previews desativados e nenhuma rota.
   Provisione os três secrets por canal protegido no gateway. Na API Cloudflare,
   o upload multipart usa `PUT /accounts/{account_id}/workers/scripts/okamoto-control-plane-gateway-staging`.
   A configuração dos secrets usa `PUT /accounts/{account_id}/workers/scripts/okamoto-control-plane-gateway-staging/secrets`
   com `name`, `type: secret_text` e o valor injetado pelo canal protegido.
3. Para a primeira publicação da fachada, use
   `autonomous-runtime/control-plane/wrangler.bootstrap-staging.json` somente
   se o inventário confirmar que a fachada está ausente. O módulo inicial
   responde 404 e não tem rotas públicas ou bindings externos. Registre o UUID dessa versão
   como referência de rollback. O gate de release existente exige exatamente
   uma versão ativa a 100%; mantenha-o para promover o manifesto com o binding
   `CONTROL_PLANE_GATEWAY`. Em releases posteriores, capture os IDs ativos de
   ambos os Workers, valide o gateway primeiro e execute o smoke autenticado
   da fachada. Em falha, reverta apenas os candidatos que ainda estiverem
   ativos. O rollback de código não desfaz dados ou migrações.
4. Registre a decisão Vortex pelo fingerprint da aprovação que inclui o ID da
   missão. Só faça o canário após aprovação de uso único e com executor
   hospedado autorizado. Confirme o mesmo ID no outbox, na aprovação auditada
   e no recibo `codex_verified`. O smoke de publicação é somente leitura.
