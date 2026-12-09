# EXT3: boundary físico de entrega CnesData

Contrato: [infra-ansible#30](https://github.com/VINIClUS/infra-ansible/issues/30),
v6 ratificado em
[6731115454](https://github.com/VINIClUS/infra-ansible/issues/30#issuecomment-6731115454),
SHA-256 890c569eb4a5c9821c11b4ad63f75e5befa1df1603637f7891f7f3d19e7056c9.
O carrier privado foi nominalmente autorizado em
[6744949900](https://github.com/VINIClUS/infra-ansible/issues/30#issuecomment-6744949900).
Base: EXT2 d6c2fe101f5a5c2287aabc83ed73dd9f9b95f41f;
EXT1 P1/P2 97f8e7e086e3f107401b5eb35ff4017dde21ff34.

Código e testes locais não demonstram Ready nem Produção. Nenhum merge executa
deploy pessoal, apply, DNS, CA, emissão de credenciais ou migração de dados.
Os dados atuais dos dois protótipos são descartáveis; isso não dispensa recuperação
da infraestrutura, isolamento, proveniência, custos ou saúde real.

A composição R2a foi adotada em
[6746258958](https://github.com/VINIClUS/infra-ansible/issues/30#issuecomment-6746258958)
e o handoff público mínimo em
[6746617026](https://github.com/VINIClUS/infra-ansible/issues/30#issuecomment-6746617026).
Runner e host têm um verificador positivo de ClosedReady original; falta,
divergência ou prazo insuficiente recusam deploy/rollback antes de efeitos.
Nenhuma flag dispensa a evidência. #473 termina CLOSED; #474 continua dona de
C/reopen e do aceite global. O produtor real #472/#473 e seus pins integrados
ainda são dependências de Ready. validate não altera a aplicação.

## Interface pública e admissão

O reusable é exclusivamente workflow_call. O caller original deve ser manual,
VINIClUS/CnesData, refs/heads/main, com run, attempt e source SHA exatos.
Os cinco inputs obrigatórios são strings:

| Input | Autoridade conferida |
|---|---|
| plan_evidence_id | identificador original da evidência de plataforma |
| plan_evidence_digest | SHA-256 original da evidência |
| plan_run_id | run original do plano |
| artifact_id | artifact CI original |
| artifact_digest | SHA-256 dos bytes ZIP publicados no GitHub |

Outputs escalares: status, host_evidence_version, host_evidence_sha256,
platform_evidence_version, platform_evidence_sha256. status pertence a
rejected/accepted/recovery_required; accepted é admissão. A conclusão depende
também do Proof/Receipt/Witness autenticado e da ausência de efeitos pendentes.
host_evidence_version identifica a revisão local; host_evidence_sha256 vincula
os bytes finais recebidos. platform_evidence_version continua sendo a versão
S3 original do produtor, sem upload do host.

O único secret explícito, host_governance, contém referências e pins originais
aprovados. Não contém sessões AWS, chaves SSH ou credenciais Cloudflare. O caller
futuro precisa fornecer a representação aprovada, sem secrets:inherit. A ausência
do secret ou uma divergência bloqueia antes de OIDC. Não se presume que o secret,
seus objetos privados ou o caller consumidor já existam.

A representação privada contém Binding fechado v6, envelope original, allowlists
de workflows/images, checks obrigatórios com app_id, source_files por SHA e hash,
archive_member exato, runtime_sha256, runtime_contract_sha256, plan_run_id e região.
O cost_handoff conserva os quatro objetos originais cost/stage/evidence/manifest
mais o source_manifest_sha256 do governance do owner, que deve igualar
evidence.measurement.source_manifest_sha256, e é validado pelo mesmo contrato EXT1, incluindo somas gross, datas, FREE ACTIVE
e bindings. Nenhum literal pass substitui a medição. Os campos runner
identificam role ARN, objetos S3/version/hash/size, os três parâmetros SSM,
hostname/known_hosts e versão/checksum do cloudflared. O fragmento host fixa slot,
porta, hostname, bytes esperados de readiness e checkpoint do proxy (Nginx, ou
Caddy quando `proxy` for `"caddy"`). Esses valores
são configuração do owner; nenhum input público ou frame escolhe comandos,
paths, scripts, URLs de objetos, pins ou overrides.

O bootstrap lê a API do attempt atual, identifica o reusable efetivo em
referenced_workflows e baixa o runtime daquele commit. Não usa github.sha como
SHA do reusable. Antes de OIDC, o Python repete a autenticação, main containment,
checks obrigatórios, arquivos de origem e attempt CI. A data de criação do
artifact precisa estar estritamente dentro do intervalo do attempt original.
O SHA do ZIP, os bytes do archive e todos os compromissos do envelope concordam.
Uma assinatura histórica não recebe TTL novo.

## ClosedReady original e handoff entre jobs

O job literal `closed-ready` do caller `.github/workflows/promote-production.yml`
executa os adapters #472, conserva seus bytes originais de close/drain e PhaseB,
e reobserva membership/permit após B. Publica o artifact único
`cnesdata-closed-ready-<run_id>-<run_attempt>`. Seus três membros exatos são
`close-drain.json`, `phase-b.json` e `closed-ready.json`; máximo ZIP2MiB,
descomprimido1MiB. Os schemas fechados completos estão na adoção R2a acima.

Ambos os verificadores descobrem esse artifact na API repo-scoped original.
Conferem source closure, run/attempt, job concluído com sucesso, criação dentro
do intervalo original, hashes ZIP/membros e todos os bindings. Artifact GitHub
não tem run_attempt próprio: nome derivado, endpoint de jobs do attempt,
intervalo e fonte aprovada são cumulativos. `source_files` deve incluir o caller
e `scripts/promotion/{environment_gate,phase_b,verify_routes,promote_api}.py`
no source SHA aprovado. Não se reescrevem config.json, manifest, archive CI ou A2.

O bundle prova CLOSED da mesma promotion/version, permit=null, membership
inteira sem pending/unknown, proofs originais de execução terminal/ausência
comprovada/send-disabled e checkpoint/rotas após B. A source closure do produto
mantém exclusão durante o host; canary, C e reopen dependem da resposta anterior.
GitHub concurrency ou um booleano do caller não provam esse boundary.

O produto não prevê generation/head do host. Após admissão, o host observa seu
CAS real e grava `closed-ready-binding.json`, ligando o hash original ao head,
geração e binding físicos. O watchdog confere esse vínculo a cada efeito/tick;
o process proof o compromete, e Proof/Receipt o vinculam pela cadeia existente.

O artifact `cnesdata-host-handoff-<run_id>-<run_attempt>` é **público**, com um
único `host-handoff.json` limitado32KiB e retenção1dia. Contém somente a whitelist
adotada: identidade pública do run/reusable, status, commitments de request/
ClosedReady/resposta/proof/receipt/witness, operação/binding/geração e decisão de
recovery original segura ou null. Resposta SSH e diagnóstico completos ficam
0600 no host/job e nunca entram no upload. `clock_boot_id` da decisão original é
um commitment com domínio separado; UUID físico, ARN, path, token, campo extra
ou decisão sensível recusam projeção, sem redigir e alterar seus bytes.

No recovery autenticado, o step gate escreve os cinco outputs existentes e
publica a projeção antes do step final falhar o job. Consumers #473/#474 devem
usar condição explícita pós-falha, autenticar job/steps/source/attempt/intervalo,
hashes e bindings, e importar a mesma decisão/D_rec. Ausência de resposta ou
handoff mantém unknown/CLOSED; nunca fabrica sucesso ou outro choice_at.

## Transporte, instalação e isolamento

Entrada SSH: três frames com prefixo uint64 big-endian de oito bytes, sem quarto
frame nem bytes após EOF. Limites: envelope 64 KiB, tar.gz 16 MiB comprimidos e
descomprimidos, token 16 KiB. O archive contém somente release-manifest.json,
compose.yml e config.json. Manifest embutida é idêntica aos bytes canônicos
externos. Duplicatas, traversal, links, devices, diretórios e extensões PAX/GNU
são recusados antes de staging.

O token GitHub entra por pipe, nunca por argv, ambiente do Python/SSH, logs ou
ledger. O host o mantém em memória e, quando necessário para GHCR, no Docker
config temporário 0700 em /run; ambos são limpos no exit tratado. Credenciais
Cloudflare usam o mecanismo de ambiente documentado do client access ssh,
somente no subprocesso isolado, nunca em argv ou logs. O host key é fixado por
known_hosts e comparado ao fingerprint original antes da conexão.

As quatro roles são disabled-by-default. O playbook exige enable explícito,
um --limit exatamente igual ao inventory_hostname, a tag
personal_platform_delivery, checkpoint do host e evidência de smoke LimnoPulse.
A instalação prepara o forced-command e os diretórios, valida sshd/nginx, mas
não recarrega SSH/Nginx nem inicia a aplicação. A conta não recebe Docker group,
forwarding ou sudo genérico. O único sudo é o interpretador e arquivo root-owned
com --host; as ações SSH são validate/deploy/rollback-previous.

O código novo físico fica em host_gate.py; a closure instalada inclui também
contract.py do EXT1 integrado, com bytes e hash verificados antes de executar seu
validador de custo. Ambos usam standard library, sem imports de checkout/cache.
O SDK boto3 fica exclusivamente no gate hospedado, com runtime-requirements.txt
fixado no mesmo producer e instalação --require-hashes. cloudflared exige versão
imutável e checksum original, sem latest. O helper físico requer Python, Docker
Compose, Nginx, OpenSSL e AWS CLI já governados pelo preflight.

Nginx altera somente o include CnesData. Os outros apps e suas rotas permanecem
fora de seu escopo. O origin fica em loopback; CF-Connecting-IP só é restaurado
do peer loopback do Tunnel e é descartado no upstream. CORS pertence ao FastAPI.
Firewall sem inbound 22/80/443, Tunnel, host key e smoke real são critérios
operacionais próprios, não inferidos da presença desses arquivos.

## Autoridade, lease e tempo

O ledger root-owned 0700 fica em /var/lib/personal-platform/deployments. Registros
imutáveis 0600 são fsync/readback antes do único rename da Authority, que contém
lease e head juntos. Não há bucket, tabela, uploader AWS ou store remoto novo.
CAS compara a snapshot inteira, preservando binding, nonce, generation, revision,
checkpoint anterior e pins. A expiração sozinha nunca permite takeover.

O lease é host-wide, 300s, para workflow/humano/systemd e todos os apps.
Só o readback efetivo de um CAS de renovação aumenta expires_at. O watchdog
verifica owner/CAS e tempo antes de cada efeito e a cada continuação. No pior
caso exige margem estritamente maior que 120+20+15+1 = 156s. Renovação falha
ou ambígua é latched, mesmo que o lease anterior ainda tenha validade.
Processos usam grupos próprios; cancelamento percorre INT/TERM/KILL e comprova
ausência do grupo em até 15s. Isso não comprova cancelamento remoto AWS/Docker.

A janela fixa é min(close confirmado+1800s, deadlines originais). Ela não inclui
o lease renovável no mínimo. Cada etapa tem deadline fixado ao iniciar; budgets
futuros nunca são recreditados durante a etapa. Recovery é uma escolha
irreversível com teto min(F, choice+420s), descontando tempo de parede real,
inclusive auditoria/requests. Reboot, regressão monotônica e descontinuidade
de relógio bloqueiam sucesso. Receipts não antecipam timestamps de eventos.

O conjunto de probes operacionais no host é exatamente a identidade API: a sessão
temporária original do Roles Anywhere do container da API, sem novo AssumeRole no
host gate. Unit e recovery rodam no ECS e não são sondados no host.
O helper confere o principal real e faz GET SigV4 da sonda fixa de objeto ausente:
NoSuchKey 404 é distinto de AccessDenied 403, e o 404 exige ListBucket no bucket
da sonda. Não há quarta role, RunTask, PassRole de verifier, cross-assume ou
escrita no semáforo.

## Credencial do cnesdata: credential_process sem restart

Contrato: amendment-5 de VINIClUS/CnesData#473 e fatia 2A do #55. O host obtém a
sessão Roles Anywhere de 3600 s com o `aws_signing_helper` e publica
`/run/personal-platform/credentials/cnesdata/current/aws-credentials.json`, um
documento `credential_process` v1 com `Version` e `Expiration`. A escrita é
atômica no mesmo diretório: temp `O_EXCL|O_NOFOLLOW`, `fsync`, `fchown`/`fchmod`
para root:10001 0440 antes do `os.replace`, `fsync` do diretório e readback exato
de bytes, dono, modo e `nlink`. O diretório `current/` é root:10001 0710 e os
pais são root 0700, então nenhum usuário do host chega a `current/`. A geração
vigente nunca é apagada nem truncada.

O container monta `current/` como bind de diretório `:ro` em `/run/credentials`.
O perfil AWS é da imagem e o compose do host não pode ter nenhuma variável
`AWS_*`. O bind de arquivo é recusado porque fica preso ao inode antigo depois do
rename. A rotação não reinicia nem recria o container: o botocore renova as
`RefreshableCredentials` no mesmo processo. A unit
`personal-platform-credential-reload` roda pelo timer de 300 s, que fica
instalado e desabilitado até a habilitação operacional. O `tmpfiles.d` recria os
diretórios do tmpfs no boot.

A unit lê a governança por `load_credential_governance`, que não lê o `binding`:
- Exige o mesmo limite do deploy: euid 0, `host-gate.json` privado
  (`read_private`), `enabled is True` e o pin de `runtime_sha256` igual aos bytes
  instalados.
- `credentials` precisa passar por `container_governance`: campos fechados,
  `application == "cnesdata"`, 3600 s, `trust_deadline` e os dois paths fixos da
  folha.
- Só esse objeto fechado segue para o renovador.
- Uma governança só de credenciais (`enabled`, `runtime_sha256` e `credentials`)
  basta para o timer. A governança completa continua aceita.

O `--host` e o `--runner` não mudam: continuam com `load_governance` e
`runner_request`, que validam o `binding` inteiro. Por isso recusam a governança
só de credenciais, e um host assim pode renovar credenciais, mas não aceita
deploy pelo gate.

| Símbolo | Valor | Regra |
|---|---|---|
| D | 3600 s | a governança do host exige `duration_seconds == 3600` e recusa outro valor; o módulo opentofu aceita 900–3600, o catálogo fica no inventário pessoal do personal-infra-live e o profile RA aplicado usa 3600 |
| piso de publicação | 3300 s | o host recusa publicar geração com menos vida |
| R | 1800 s | publica quando restam 1800 s ou menos, ou se o arquivo falta, não é lido ou não é a geração registrada |
| T | 300 s | timer `OnUnitActiveSec=300s`, `OnBootSec=30s` |
| L | 180 s | `TimeoutStartSec=180` |
| F | 960 s | piso do leitor no container |
| A / M | 900 / 600 s | janelas advisory e mandatory do botocore |

A prova de adoção corre um ciclo atrás. Cada publicação grava, em 0600 fora do
mount, o registro da geração (`key_fp = sha256(AccessKeyId)[:12]`, expiração,
`published_at`, `previous_expiration`, `adopt_by` e o container visto) e um
ponteiro de estado. `adopt_by` é `max(previous_expiration − 900, published_at) +
120`, ou seja `previous_expiration − 780` em regime. A partir dele, cada execução
sem adoção registrada procura o container pelos labels
`com.docker.compose.project ∈ {cnesdata-blue, cnesdata-green}` e
`com.docker.compose.service=api`, exatamente um rodando. Depois lê
`docker logs --since` desse Id, só o stdout, linha a linha como JSON. Conta apenas
`service == "central-api"`, `logger == "cnes_infra.aws.credentials"`,
`level == "INFO"` e `event` casando inteiro
`aws_credentials_refreshed key_fp=<12 hex> previous_fp=<12 hex|none> pid=<n>`.

- Mesmo `Id`, `StartedAt` e `RestartCount` e o `key_fp` da geração logado
  depois da publicação: grava o checkpoint `credential-adoption`. Isso vale só
  para o container da última adoção ou para um que a cadeia de releases admite,
  inclusive antes da primeira adoção depois do boot. Fora disso, o resultado é
  `credential_adoption=container_replaced`.
- A cadeia de releases admite o Id que o deploy aceito retido pelo lease grava em
  `candidate-container.json`, logo depois do `start-candidate`. Um deploy
  `ROLLED_BACK` admite também os containers da release para a qual voltou,
  seguindo `previous_accepted_sha256` por até 32 elos; além disso, a observação
  vira `client=unobservable`. O registro `ROLLED_BACK` ainda admite o próprio
  candidato, mesmo quando o rollback foi o `restore_previous` do nginx. Restringir
  isso aos registros sem dispatch `restore-previous` fica como follow-up.
- Nenhum deploy anterior a esta versão tem `candidate-container.json`. Por isso o
  timer só deve ser habilitado depois do primeiro deploy aceito com este
  `host_gate.py`; antes disso, cada ciclo daria `container_replaced`. O EXT-3 já
  exige esse deploy (compose sem `AWS_*`, bind do diretório e re-pin do
  `runtime_sha256`).
- O `restore_previous` não para o candidato. Enquanto ele e a release restaurada
  rodam juntos, o container não é único e a prova sai `client=unobservable` até o
  operador remover o candidato.
- Id novo: só vale se a cadeia admite esse Id e o container logou, desde o seu
  `StartedAt`, a linha de boot `key_fp=<geração> previous_fp=none`. Sem isso, o
  resultado é `credential_adoption=container_replaced`.
- Mesmo Id com `StartedAt` ou `RestartCount` diferente, inclusive em relação à
  última adoção: `credential_adoption=container_restarted` uma vez. A execução
  seguinte rebaseia pela linha de boot.
- Sem a linha: `credential_adoption=missing`. Com deploy aceito e nenhum container
  rodando, acrescenta `client=absent`. Observação Docker ambígua ou falha acrescenta
  `client=unobservable`. Sem deploy aceito e sem container, não há o que adotar.

Os achados saem como `key=value` no stderr, só com códigos, número da geração e
`key_fp`. Eles marcam a unit como failed (saída 2) depois de o lease ser liberado.
A publicação seguinte nunca é retida por falta de prova. Falha do helper ou saída
recusada vira `credential_publication=failed`, também com o lease liberado e a
geração vigente intacta. A sete dias do `trust_deadline` da governança (o
`next_update` da CRL), a unit falha com `credential_trust=expiring`. Perda de
autoridade (guard, CAS ou latch) e grupo de processo não comprovado continuam
fatais e mantêm o lease para recovery revisado. Falhas de integridade do próprio
tenant (diretórios, `state.json` ou registro da geração fora do contrato) param
antes de tomar o lease, então não bloqueiam deploy nem LimnoPulse. Erros de
escrita ou de readback depois de tomar o lease são fatais e também mantêm o lease.
O release grava o checkpoint administrativo `credential-publication`, que o
`prior_owner_terminal` aceita para o owner systemd. Cada execução grava um desses
checkpoints persistentes, cerca de 105 mil por ano a 300 s; um caminho rápido sem
lease quando não há o que fazer fica como follow-up.

Pior caso do lease contra o deploy. A folga do renovador entre ficar devido e
a geração vigente cair abaixo de F + L é `R − F − L = 660 s`. Um deploy com
ClosedReady segura o lease no máximo pela etapa API (180 s), mais o recovery
(420 s) e a terminação (15 s), cerca de 615 s, o que cabe nessa folga só com a
fase favorável do timer. O sucesso
sem recovery fica em cerca de 195 s, e o `validate` faz poucas chamadas limitadas
a 20 s. Uma execução que encontra o lease ocupado falha e tenta de novo no tick
seguinte, então a fase do timer soma até T. No pior alinhamento, o primeiro tick
devido cai com pouco mais de 1500 s restantes e o deploy tomou o lease logo antes
dele. Os 615 s bloqueiam três ticks (cerca de 1500, 1200 e 900 s) e a publicação
começa com cerca de 600 s da sessão anterior, na borda da janela mandatory. Com a
fase favorável, ela começa com cerca de 900 s. Até lá a API loga
`aws_credentials_refresh_failed` na advisory. No pior alinhamento, as chamadas AWS
podem falhar desde os 600 s até o helper terminar, no máximo L = 180 s. Sem
recovery, o deploy bloqueia no máximo um tick. Um deploy que termina em
`RECOVERY_REQUIRED` mantém o lease até o recovery revisado. Nesse caso a API falha
fechada quando a geração vigente entra na janela mandatory, entre cerca de 20 e
50 minutos depois, e o recovery precisa acontecer antes disso.

O caminho `app=limnopulse` continua o legado sem mudança: INI 0400, restart do
client e readback de saúde com `readiness_sha256`. Hoje ele não tem consumidor.

## Efeitos, evidência e recuperação

SEND_PENDING é durável antes do envio. Timeout, falha de transporte ou resultado
incerto preservam membership e effect_possible; incrementar generation não os
apaga. Close mantém a lista antiga até reconciliação autenticada. CLOSED_READY
exige nenhum pending/unknown. Reopen confere as três revisões literais
unit/recovery/audit da mesma activation; somente o readback real preenche
reopen_verified_at. Resposta de open perdida significa recovery, sem afirmar
CLOSED e sem auto-close ou retry.

O produto continua dono de fence/permit/dispatch, plans e applies B/C, canaries e
retention. As operações kernel close/confirm_closed/closed_ready/reopen recebem
o boundary original autorizado do produto; elas não criam autoridade AWS no host.
Cada plan seguinte é produzido sobre o checkpoint real anterior e auditado antes
do apply do mesmo binário. Nenhum plan futuro fictício ou replan durante apply é
aceito como preparação. O wiring consumidor desses handoffs precisa ser conferido
no ensaio integrado; este repositório não modifica o consumer #473 nem o produto.
O CLI host não invoca esses callbacks nem inventa close a partir de seu relógio.
Importa close/F/expirations e deadline API do bundle autenticado. A admissão
original reserva180+840+420; transporte/OIDC/SSH gastam a mesma etapa. Cada efeito
e continuação conserva restante da etapa,840s posteriores,420s de recovery e
lease>156 simultaneamente. Clock Date/RTT/skew/quantização usa margem conservadora
que só encurta. Recovery importa D_rec e convergência<=choice+300, sem reset420.
Campos de fence não observado permanecem null no receipt físico. A conclusão
física da API precede C/reopen de #474; somente a conjunção das evidências
originais concede aceite global dentro dos1800s.

O host mantém os bytes originais para uma única consulta de diagnóstico. A
repetição autenticada consome AVAILABLE→CONSUMED via CAS/fsync antes da resposta.
Não renova lease, credencial, entrada ou artifact, nem renderiza/reenvia efeitos.
Perda após CONSUMED exige recovery revisada. E/W históricos retêm o nonce original
e não se tornam evidência aceita para a nova conexão.

A cadeia de evidência é:

1. Observação física de H/R e Proof sobre fatos concluídos.
2. Receipt E imutável com observed_at do H/R anterior; fsync e leitura exata.
3. Witness W posterior com início/fim reais da leitura de E.
4. Bytes finais da resposta congelados; índice I contém seu SHA-256.
5. Fsync/readbacks posteriores de W/I e envio no mesmo SSH autenticado.

O índice não entra no hash da própria resposta. Nenhum objeto contém timestamp
de seu próprio readback futuro. Guardas valem entre todas as etapas. Perda de
autoridade durante E/W/I não transforma um receipt já serializado em sucesso.
O gate verifica nonce, binding, hashes, tempos e chegada dentro do lease confirmado
e deadlines originais. Evidência copiada depois não altera o evento observado.

### Efeito caddy-switch

O seletor `proxy` do fragmento host escolhe o proxy. Ausente vale `"nginx"`, com o
comportamento anterior. `"caddy"` liga o ramo Caddy; qualquer outro valor recusa
antes de qualquer efeito. No ramo Caddy, `previous_nginx_sha256` não é exigido e as
chaves obrigatórias são `caddyfile_path` (absoluto, no host), `caddy_container`,
`proxy_network`, `caddy_ip` (IPv4 dentro da sub-rede de `proxy_network`),
`previous_caddyfile_sha256` e `previous_caddy_upstream`.

O checkpoint ocorre antes do pull e confere o sha256 do Caddyfile vivo, renderiza o
candidato (`render_caddy`), exige exatamente um bind-mount do arquivo no container,
confere que `caddy_ip` pertence à sub-rede, recusa container já conectado com outro
IP e grava `previous-Caddyfile` e `caddy-checkpoint.json` imutáveis no diretório da
operação. O registro guarda dispositivo e inode do arquivo vivo e se o container já
estava em `proxy_network`.

`render_caddy` troca só o upstream anterior, como token inteiro fora de comentários,
no bloco cuja linha de endereço é exatamente `<public_hostname> {`. O fim do bloco
vem da profundidade de chaves, ignorando chaves em comentários `#` e em strings
entre aspas; placeholders como `{args[0]}` são balanceados. Recusa bloco ausente ou
repetido, token ≠ 1 vez, chaves desbalanceadas, upstream anterior fora de
`central-api:8000` e `cnesdata-(blue|green)-api-1:8000`, e upstream igual ao
anterior. Os bytes fora do bloco ficam idênticos.

O efeito `caddy-switch` registra `before_send` antes de qualquer efeito e segue:

1. `docker network connect --ip` só se o container não estava conectado;
2. validação do candidato dentro do container, em arquivo temporário no mesmo
   diretório do Caddyfile, removido em qualquer desfecho;
3. escrita no mesmo inode: um buffer em offset 0, `ftruncate` e `fsync`, nunca
   rename, porque o Caddyfile é montado como arquivo único; inode diferente recusa;
4. readback do sha256 visto de dentro do container, igual ao candidato;
5. `caddy reload` dentro do container;
6. health pelo Tunnel.

Nenhum reload ocorre sem o readback do passo 4. Falha entre `before_send` e
`outcome` deixa `OUTCOME_UNKNOWN`; a recuperação não restaura sozinha e
`previous-Caddyfile` permanece intacto. A restauração automática só ocorre para
efeitos terminais conhecidos: confere a cópia contra o checkpoint, valida no
container, escreve no mesmo inode, confere o sha visto de dentro, recarrega, valida
o health e só então desconecta a rede, e apenas se esta operação a conectou.

Restauração manual após `OUTCOME_UNKNOWN`: confirmar que o sha256 de
`previous-Caddyfile` é `previous_caddyfile_sha256`; validar a cópia dentro do
container; escrever no mesmo inode do arquivo vivo (nunca rename ou `mv`); conferir
que o sha256 visto de dentro do container é o do checkpoint; então `caddy reload` e
smoke dos dois sites. Se o `caddy-checkpoint.json` indicar `connected_before` falso e
a rede foi conectada por esta operação, desconectar o container de `proxy_network`
somente depois do smoke e se nenhum outro slot depender dela.

O arquivo vivo é lido sem exigir modo 0600, pois é compartilhado com outro site; a
cópia de checkpoint e o registro ficam 0600. O diretório do Caddyfile dentro do
container precisa permitir o arquivo temporário de validação.

## IAM, custo e gates de Produção

host_gate=null preserva o seed e os dois outputs EXT1 existentes. Habilitado,
adiciona o leaf github.host_deploy_role_arn; o fragmento não é shared_outputs v2
completo. Trust usa o sub padrão de ref main (o host não declara environment) e uma condição
job_workflow_ref própria por SHA; o runner compara os dois claims antes do STS.
Não copia o contexto environment:production exclusivo dos gates infra.

Permissões Allow são somente GetObjectVersion por objeto/version exatos,
GetParameter nos três leaves /cnesdata/deploy e Decrypt por chave/service/context
exatos. Há Deny de cross-assume, PassRole, RunTask, escrita/listagem S3,
mutação SSM e operações de cifra/assinatura KMS. Não há leitura de outro app.
EXT1 e EXT2 mantêm seus oito inputs/quatro outputs e ABI/purposes originais.

Ready exige handoffs originais autenticados e suas retenções/readbacks, claims
OIDC reais, contexto IAM efetivo, instalação com todos os modificadores sob o
mesmo lease, clock/CRL/CA e credenciais temporárias reais, recuperação e budgets
ensaiados, transporte e consumer integrados. Os arquivos de configuração, probes,
checkpoints e sessões reais não são fabricados por testes.

Produção exige EXT5/EXT6: LimnoPulse aceito primeiro e smoke antes/depois de
qualquer mudança compartilhada. Demonstrar isolamento/origem inacessível,
concorrência, stale recovery, refresh de cliente, cleanup, rollback exato e
Tunnel. Manter produto <=USD8, agregado <USD15, freeze ao atingir15,
Actions pagos USD0 e CloudFront FREE ACTIVE exato; não usar crédito ou fallback
pago como prova. Deploy-develop e Actions do personal-infra-live permanecem disabled.


### Revisões, alternância de owner e diagnóstico histórico

As revisões `unit`, `recovery` e `audit` são ARNs ECS `task-definition`
versionados da activation original. O ARN Step Functions pertence à state machine
e aos ambientes que a referenciam. O verificador de assinatura confere também a
projeção de identidade/revisões/candidate/Phase A/image contra essa activation;
Phase B conserva os Schedulers anteriores quando o contrato original assim exige.

A transferência de um lease `RELEASED` despacha a prova pelo owner anterior:
workflow exige o run/attempt original terminal success e seu Record terminal;
systemd exige processo ausente, invocation distinta quando aplicável e checkpoint
administrativo durável da aplicação. A leitura pública de terminalidade GitHub usa
HTTPS com identidade/attempt exatos, sem credencial nova. Cada renovação retém o
ponteiro da release aceita no checkpoint administrativo e carrega o checkpoint
anterior no campo já existente `checkpoint_sha256` durante a posse; nenhum campo
foi acrescentado ao LeaseRecord/Authority. Humano exige a observação original de
encerramento da sessão retida pelo recovery root-only revisado, além da ausência
PID/boot/start-time novamente observada. TTL nunca substitui essas provas.

O host descobre o replay antes de qualquer admissão mutante. Ele compara o
Envelope/arquivo/governance privados originais e o commitment do token original;
expiração histórica não rearma janela, lease, OIDC, SSM ou efeitos. O único consumo
`CONSUMED` permanece CAS e durável antes da resposta. No primeiro retorno de falha,
um executor comprovadamente sem capacidade de envio pode entregar diretamente o
diagnóstico original ao runner. Falha conhecida permite restauração apenas do
checkpoint Nginx exato sob o `D_rec` original; efeito incerto permanece fechado.
O transporte pode aguardar essa resposta dentro de F, enquanto a admissão e os
efeitos API continuam limitados à etapa original. A projeção pública continua
marcada `recovery_required` e não é aceite operacional.

Um marcador privado e imutável é gravado antes do primeiro OIDC/SSM no runner;
reexecutar a mesma tentativa não solicita credenciais novas. Perda de resposta
após consumo, ausência de prova suficiente ou nova execução sem diagnóstico
retido permanece recovery revisada. Os testes de integração executam os
entrypoints host/SSH/runner e o classificador reais com pipes/processo filho e
endpoints externos sintéticos; não representam uma execução de produção.
