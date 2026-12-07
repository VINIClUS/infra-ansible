# samba_ad_guest

Lifecycle manual dedicado ao substrato Samba, independente de
`viniclus.infra_core.proxmox_lxc_guest`. Defaults `samba_ad_guest_enabled: false` e
`samba_ad_guest_apply: false`. Exige um request privado, `--limit` exato do nó
do template e somente `--tags samba_ad_guest`. Não entra no deploy de main.

A entrada `samba_ad_guest_request` segue o exemplo inerte
`contracts/samba_ad/s1-lab-example.yml`. Não carrega o manifesto S0 diretamente.
`apply: false` ou check mode faz somente leituras. Toda entrada vai por stdin;
a task tem `no_log` e não recebe segredos. Saída contém estado/contagem, e o
executável também retorna digest do guest para o operador privado.

O script stdlib `tools/samba_ad/guest.py` usa pvesh local no nó de origem e seu
proxy de cluster. Revalida quorum, nós, VMID/nome/MAC/IP (incluindo cloud-init),
RAM conservadora no destino e piso vivo na origem (reserva >=2 GiB),
storage completo em origem/destino,
config/digest do template local, isolamento e ausência de devices/hooks extras
(incluindo passthrough/virtiofs). VMs fixam sockets=1 e balloon=0 para manter o
dimensionamento declarado.
Faz full clone local parado, remove features do clone LXC, configura endereço
estático e firewall, cresce somente o disco próprio e migra offline. Confere
identidade, storage e tamanho no destino antes do boot. Nunca altera templates.

A política por guest tem IN/OUT DROP, ipfilter-net0, macfilter e DHCP/NDP/RA
desativados. O primeiro boot mantém `link_down=1`; somente após readback das
cadeias/hook/drop/anti-spoof IPv4 e IPv6 do pve-firewall no nó destino conecta a
NIC. O backend legado PVE é exigido; outro backend falha fechado. Requer arping
no PVE, iptables-save/ip6tables-save e a confiança SSH estrita própria do cluster.
A role também exige cadeia restrita do roteador e hash da política persistente.

Reexecução requer `expected_digest` atual e configuração/firewall/power state
idênticos. `action: start` inicia explicitamente um clone próprio parado com digest
atual, revalida RAM/reserva no destino e mantém a NIC isolada até verificar firewall. Não adota recursos, não
reinicia guest e não corrige drift em silêncio.
Uma falha parcial fica isolada; consultar tarefas UPID e config antes de qualquer
recuperação. `action: absent` remove exclusivamente laboratório parado, com mesmo
marcador/hash, nome, VMID, tipo e digest atual, na origem ou destino declarados.
Não para guest automaticamente. Arquivos de firewall preexistentes bloqueiam criação.

Laboratório usa `scope: lab` e nomes sob `lab.ad.test`. `scope: production`
é recusado sem bundle operacional privado S2 completo, qualificado e vinculado
ao alvo, pin e auditoria de estado específicos; sem override booleano.
O consumidor é reutilizável; não há pin público preenchido ou escolha real.
Cada subject referencia template completo (node/kind/VMID/digest) do fingerprint.
Somente subjects daquele template efetivamente testado no placement do alvo
podem qualificá-lo; templates globais não autorizam combinações não testadas.
VM Debian de laboratório usa o mesmo lifecycle para fallback; não cria outro LXC
quando a primeira prova protegida já falha. Consultar [runbook](../../docs/samba-ad-s1.md).

S2 acrescenta `action: stop`, exclusivamente lab, com identidade/digest atuais,
configuração própria conectada ou isolada, firewall próprio e pending vazio.
Shutdown limitado a 60 s sem forceStop; timeout não faz kill ou delete. Já parado
é no-op e check-mode só lê. `absent` confere firewall próprio e readback de VMID,
firewall e volumes; resíduos bloqueiam sucesso e nunca são apagados por glob.
Persistir laudo antes da limpeza. Ver [contrato S2](../../docs/samba-ad-s2.md).

## Readback após revisão S1 round 1

Antes de `start` e antes de conectar, a varredura repete nome/MAC/IP em config
ativa e desejada de todos os outros VMIDs, e ARP-DAD no segmento. Somente o próprio
VMID é excluído. DAD independe da ausência do arquivo firewall. `current=1`, pending
vazio e link efetivo no PVE são exigidos; pending não é sucesso nem motivo para
reiniciar guests. Uma falha deixa diagnóstico para recuperação por console.

O gate lê IPv4/IPv6, ipsets, bridge e hooks. Compara o caminho FORWARD/FWBR, a
ordem e todas as regras do guest com a matriz, os membros exatos dos dois ipsets,
MAC, accept-mark e netfilter da bridge. ACCEPT anterior, política antiga, set
amplo, hook divergente ou variante desconhecida falham fechados. Regras finais
DROP explícitas precedem helpers implícitos do PVE. Intervalos canônicos usam
hífen no contrato/nft e dois-pontos no PVE; o parser PVE instalado recusa erros
em regras e warnings de compile são fatais. Nenhuma liberação por fragmentos.

O roteador exige `samba_ad_guest_router_contract` (interface e matriz exata),
`samba_ad_guest_router_runtime_sha256` de artefato JSON carregado/revisado e o hash
persistente já existente. `router_guard.py --fingerprint` normaliza counters e
handles, mas não aprova o artefato. O gate compara runtime novo, matriz, hook inet
e jumps pela interface antes de LAN/ops; um hash correto de disco não o substitui.

## Revisão S1 round 2

O parent FWBR exige transferência por jump: goto para helper não é aceito sem
prova de terminação total, pois RETURN/fim poderia pular o binding próprio. Jump
para helper que só nega/loga/retorna permanece permitido. O parser conserva o
tipo de transferência e reconhece as formas nativas ICMP/multiport/mark e
assinaturas SHA1/base64 do PVE. Referências a chains não declaradas invalidam
a evidência, inclusive depois de DROP. Helpers alcançáveis continuam analisados;
a presença de ACCEPT neles não é ignorada por serem padrões do PVE.

As fixtures de teste são completas e sintéticas, com helpers e políticas de
host separados, e têm validação xtables em namespace local. Uma captura privada
readonly de baseline carregado comprova parsing, sem declarar probe pronto.

## Admissão de memória por fase

Clone e migração offline ficam parados: a origem precisa manter >=2 GiB de RAM
viva livre, sem descontar RAM de um guest que não inicia ali. No destino a admissão
usa o menor entre memória viva livre e total menos os máximos configurados dos
guests running; desconta a nova alocação e exige >=2 GiB restantes. Configurações
stopped de terceiros não reservam RAM nessa conta. Estado desconhecido, memória
ausente, não inteira, negativa ou sem limite conhecido falha fechado. Templates
não entram na soma. Não para, redimensiona ou migra terceiros para abrir espaço.

O start explícito repete a admissão somente no destino e não conta o próprio
guest duas vezes. Storage continua conferido em ambos os nós antes da criação.
Observação não é reserva transacional; aprovações de múltiplos recursos precisam
considerar o budget acumulado. O contrato de produção mantém 4 GiB por DC e o
bloqueio de produção até S2; não reduzir dimensionamento para satisfazer o gate.
# Consumer específico da CA (S3)

O envelope `samba-ad-ca-substrate-bundle/v1`, purpose `ca`, autoriza somente a
VM declarada no manifesto privado: QEMU, 2 vCPU, 2048 MiB e 20 GiB. Vincula
target/ownership, manifesto S0 inerte, template/digest, placement, política,
versões vivas e parecer privado imutável. Exige referências de auditoria de
estado S1/S2 e prova do substrato CA no mesmo template/nó, com cleanup do
candidato. Não produz essas provas ou autentica um parecer apenas por hash.

Reutiliza o motor S1, sem novo clone/migrate/firewall, e conserva limit/tag,
defaults falsos, capacidade, propriedade e readbacks. O contrato dos DCs e a
qualificação S2 de dois nós permanecem separados. Provas QEMU já medidas só
são reaproveitadas se cobrem template e placement da CA; os checks mínimos CA
são ACL, systemd, relógio, auditoria, isolamento e rede. Não exige uma floresta
Samba na CA nem converte a prova CA em qualificação DC.

O contrato é código consumidor; não existe pin operacional público nem CA
criada por este incremento. A execução requer configuração privada revisada
e despacho com os gates reais satisfeitos. A evidência é carregada antes do
lifecycle; a CA não é autorizada por um booleano de bypass ou por usar sizing DC.
