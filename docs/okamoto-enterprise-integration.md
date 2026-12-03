# Integração Okamoto Autonomous Enterprise

A branch `integration/okamoto-enterprise` reúne o Runtime do PR [#64](https://github.com/okamoto-security-labs/Vortex-DFS/pull/64) e a alteração do scanner da Factory do PR [#66](https://github.com/okamoto-security-labs/Vortex-DFS/pull/66). A issue [#67](https://github.com/okamoto-security-labs/Vortex-DFS/issues/67) registra o handshake de leitura. Na inspeção, os três permaneciam abertos e a unidade de usuário `okamoto-factory.service` estava `inactive/dead`, com `MainPID=0`.

| Entrega | Implementação e limite |
| --- | --- |
| Arquitetura | Runtime Worker e D1, serviço Python, sender HMAC, DFS CI, Runtime CI, importer de Sales e rollback do Worker reaproveitados. O script legado da Factory roda Codex num único checkout. A bridge da issue valida metadados e publica um diagnóstico de leitura. |
| Fila | `autonomous-runtime/factory.py` recebe um envelope HMAC tipado por stdin. ID único durável, janela de assinatura de 5 minutos, limite de futuro de 30 segundos, expiração e auditoria transacional. O armazenamento é SQLite privado no próprio host. |
| Executor | Um processo persistente detém um lock exclusivo. Aceita somente o SHA aprovado pelo operador, seleciona comandos fixos e usa Bubblewrap sem rede externa, com código montado somente para leitura e área temporária limitada. Reinício marca missões abertas como interrompidas. |
| Especialistas | Arquitetura, Desenvolvimento, Segurança, QA, SRE e Revenue são seis perfis de verificação determinísticos. Os agentes do Runtime continuam gerando planos pelo fluxo existente. A execução de alterações por agentes e o despacho bidirecional automático seguem pendentes. |
| Paralelismo | Até quatro verificações concorrentes, usando uma branch e uma worktree por missão. Worktrees são removidas após uso. Branches locais e registros de auditoria preservam o vínculo ao SHA. |
| PR e CI | `draft-pr` exige validação dos seis perfis, confere a branch remota por SHA, cria draft para `main` e verifica seu estado. Deve ser acionado por operador com a CLI já autenticada. Os dois CIs executam os testes em runners próprios com token de leitura e checkout sem persistência da credencial. A integração remota e os checks obrigatórios ainda precisam de verificação. |
| Runtime e DFS | `report-failure` envia `service.failed` com metadados fixos e ID estável pela entrada já assinada. O contrato de autorização DFS do Runtime preserva o escopo de leitura. Um resultado do Runtime ou texto da issue precisa de promoção explícita pelo operador para originar missão de Factory. |
| Staging e rollback | QA inclui smoke local de `/healthz` e da entrada assinada. SRE exercita o rollback existente com versões simuladas, incluindo alteração concorrente. Cutover do systemd e staging hospedado exigem configuração do host e alvos autorizados. |
| Sales | Reutiliza `import_sales_leads.py` para encaminhar empresas qualificadas ao fluxo `revenue.prospect` e `sales.no_conversion` para contagens auditáveis. O importer usa ID estável e rejeita contatos. Receita real depende dos registros comerciais autorizados e da reconciliação de pagamentos. |
| Evidências | Os comandos e escopos de teste estão abaixo. Os artefatos de execução ficam em `/tmp/okamoto-runtime-evidence`. |

## Operação

1. Use um clone dedicado, com Git config local sob controle do operador, e um diretório de estado privado persistente. Pré-carregue o SHA validado do candidato. O executor deve rodar sob uma conta dedicada sem acesso a credenciais de publicação, vendas ou produção. Na unidade existente, configure também limites agregados de cgroup para tarefas, CPU e memória.
2. Com material de assinatura provisionado pelo operador no processo de emissão e intake, encadeie `factory.py --state DIR sign SHA PERFIL` e `factory.py --state DIR submit`. Perfis aceitos são `architecture`, `development`, `security`, `qa`, `sre` e `revenue`. Use `factory.py --state DIR worker --repo CLONE --commit SHA --parallel 2` na conta de execução.
3. Use `status` para observar a auditoria. Uma missão interrompida deve ser investigada antes de emitir outro ID. Se uma interrupção deixou uma worktree, confira o SHA e remova a worktree pelo Git no clone dedicado. `report-failure ID` deve rodar em processo separado com acesso autorizado ao sender do Runtime.
4. Após obter as seis validações, a etapa autorizada de publicação disponibiliza `factory/candidate/<SHA>` no GitHub. Aplique proteção contra edição e exclusão concorrentes nessa família de branches antes de habilitar a publicação. Execute `draft-pr SHA` em uma sessão de operação GitHub, com a credencial de missão ausente. Exija aprovação humana e checks independentes do Vortex DFS e do Runtime para qualquer merge.
5. Para o cutover, preserve a definição anterior do serviço, drene o processo legado e verifique o lock da Factory. Valide a nova unidade, a conta e o clone de staging antes de iniciar. Para rollback, pare o candidato, restaure a definição anterior aprovada e reconcilie o estado persistente. Para o Worker, o release existente valida a versão ativa e restaura a versão anterior se o smoke falhar e o candidato ainda estiver ativo. Alterações D1 exigem procedimento próprio.
6. Para Revenue, passe a exportação autorizada de leads qualificados pelo importer em modo validação primeiro. Use contagens reconciliadas de envio, entrega, resposta e conversão para o evento de funil. As drafts ficam sujeitas a revisão e a receita só deve ser apurada com pagamentos confirmados em fonte autorizada.

## Verificações reproduzíveis

- `cargo +1.93.1 test --locked --manifest-path backend/Cargo.toml --test runtime_failure_conformance` passou 9 cenários. `cargo +1.93.1 test --locked --manifest-path backend/Cargo.toml audit_failure_prevents_executor_invocation` passou o teste da falha de auditoria. Com Rust 1.100.1, ambos falharam na compilação de `sqlx-postgres`. Os testes que passaram exercitam a biblioteca Rust.
- `npm test` em `autonomous-runtime/cloudflare-worker` passou os três arquivos de teste. As regressões locais `tests/scans-proxy-regression.cjs` e `tests/prompt-triage-regression.cjs` passaram.
- Os testes de fila `autonomous-runtime/tests/test_factory.py` passaram os casos de replay, colisão, autenticidade, expiração e recuperação. Os testes HTTP dependem de loopback, que o sandbox externo do Codex bloqueou na primeira tentativa.

- No commit `74611d7c169df25528c4425478a1dc4ac2a9aa30`, as seis missões sintéticas terminaram em `validated` pelo executor, com três worktrees simultâneas no máximo. `factory-stage-summary.log` registra o resultado por perfil e `factory-stage.json` registra as transições. O perfil QA inclui os testes HTTP de loopback, a entrada assinada e `/healthz`. O perfil SRE cobre rollback simulado e o de Revenue usa dados sintéticos.
- As duas primeiras tentativas de staging pararam na inicialização do Bubblewrap. O limite de processos era aplicado antes da criação do namespace e o host respondeu com `Resource temporarily unavailable`. A execução passou após mover os limites para dentro do namespace. A rede externa permaneceu isolada.

## Pendências operacionais

- Confirmar CI remoto, regras de proteção de branches e permissões do operador de publicação. A implementação foi mantida em clone separado sem publicação.
- Verificar em staging o caminho Factory → Runtime → DFS com a política e a auditoria do ambiente. Configurar a promoção autorizada de planos do Runtime em missões, mantendo conteúdo externo como evidência.
- Autorizar a atualização da unidade existente depois da validação de staging. Nenhuma configuração do serviço ativo, merge ou implantação remota foi alterada.
- O responsável por Vortex Sales deve identificar a fonte autorizada do export e dos números do funil. Nenhum lead real, transação ou valor de receita foi usado no teste.

## Telemetria persistente no GitHub

A unidade de usuário `okamoto-factory-telemetry.service` publica na issue #67 a cada cinco minutos. Ela usa a sessão GitHub CLI existente e redescobre o comentário a cada execução pelo marcador e autor. Na primeira publicação, cria um comentário. Nas seguintes, atualiza o mesmo registro. Um lock local impede dois publicadores simultâneos. A recuperação em outro host exige parar primeiro a unidade no host anterior.

O comentário usa um esquema fixo. Publica SHA e branch aprovada, contagem de missões por perfil e etapa, checks conhecidos do draft #68, estados de unidades e próximos passos. O SQLite é aberto somente para leitura. Em ausência da fila persistente, o comentário registra a indisponibilidade. Nenhum log bruto, identificador de missão, texto da issue ou mensagem arbitrária entra na renderização. Erros de transporte geram mensagem genérica no journal e uma tentativa no ciclo seguinte.

A unidade instala o script em `~/.local/lib/okamoto-factory/telemetry.py` e lê a fila canônica de `~/.local/state/okamoto-factory/missions.db`. Configure a Factory para usar esse diretório de estado quando houver ativação autorizada. A cópia do script instalada precisa ser atualizada quando o programa mudar. O serviço de usuário acompanha o gerenciador systemd do usuário. Uma máquina que precisa publicar antes do primeiro login ou após logout deve manter esse gerenciador ativo com linger.
