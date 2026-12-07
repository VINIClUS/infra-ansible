# infra-ansible

## Objetivo

Este repositorio contem codigo Ansible generico para operar a infraestrutura:

- baseline de servidores;
- hardening SSH;
- usuarios e sudo;
- firewall;
- backup;
- monitoramento;
- provisionamento Proxmox;
- integracao com bootstraps externos;
- validacoes operacionais.

## Limites

- Nao manter inventario real de producao neste repositorio.
- Nao manter segredos, IPs sensiveis ou vault real neste repositorio.
- Usar exemplos em `inventories/example` e `docs`.
- Nao duplicar logica interna dos repos `esus-pec-bootstrap` e
  `sus-siha-bootstrap`; integra-los por versao, tag ou commit.
- Tratar `packer-proxmox-templates` como fonte dos templates Proxmox/Packer.
- Ansible de produto vive no repositorio do produto, com o proprio inventario:
  Proxmox MCP em `ProxmoxMCP/infra/ansible`, agent-context em
  `agent-context-infra/ansible` e o servico e o deploy do esusdata no privado
  `esusdata-infra`. Aqui ficam so as pecas compartilhadas que eles usam (o
  runner generico, a rota do edge e a criacao do LXC do esusdata).

## Perfis de runtime, segredos e estado

- No perfil municipal/Proxmox, `infra-ansible-inventory` e o inventario
  privado e o ansible-vault desse inventario e o vault primario e unico. Os
  backups do controller Semaphore ficam cifrados com age no proprio LXC
  (`/var/backups/semaphore`); a copia fora do host e o `vzdump` do LXC no
  `proxmox_backup_storage` (`keep-last=2`). Infisical e MinIO foram
  descomissionados e nao devem ser reintroduzidos.
- No perfil pessoal, o repositorio privado `personal-infra-live` compoe o
  inventario e fixa as revisoes; SSM Parameter Store, KMS e IAM Roles Anywhere
  fornecem segredos e identidades temporarias, e S3 recebe estado e evidencias.
- Os perfis nao compartilham inventario, identidades, segredos, artefatos ou
  estado.
- Este repositorio guarda somente contratos, paths e nomes de chaves, nunca
  valores. Tokens e access keys devem vir do runtime seguro do perfil correto.

## Núcleo compartilhado

Os roles genéricos de base Linux e Proxmox (`common_base`, `proxmox_sdn`,
`network_router` e os demais) vivem na collection `viniclus.infra_core`, no
repositório [`infra-ansible-core`](https://github.com/VINIClUS/infra-ansible-core),
com tags `X.Y.Z`. Este repositório e os repos de domínio extraídos dele a consomem
pelo `requirements.yml`, fixando uma tag, e os playbooks chamam esses roles pelo
FQCN (`viniclus.infra_core.<role>`) com a tag no nome curto:

```bash
ansible-galaxy collection install -r requirements.yml -p .ansible/collections
```

Instale antes de rodar playbooks ou testes. Mudanças nos roles do núcleo são
feitas no `infra-ansible-core`, nunca copiadas para cá.

O `requirements.yml` é um lock exato: toda collection, inclusive as dependências
transitivas, tem versão `X.Y.Z`, e o núcleo vem só pela URL git na tag fixada. O
`ansible.cfg` procura collections só em `.ansible/collections` (ignorado pelo
git), com `collections_scan_sys_path = False`. Assim nenhuma cópia instalada em
`~/.ansible` ou no sistema muda o resultado. A CI e o deploy do controller
exigem que o conjunto instalado seja igual ao lock.

No controller, o deploy instala o lock inteiro num diretório novo, confere o
conjunto e só então troca o `.ansible/collections` (ver
`roles/infra_ansible_deployer/README.md`). Para subir uma versão, publique a tag
no `infra-ansible-core` ou escolha a versão na Galaxy e mude só o `version` no
`requirements.yml`, junto com as transitivas novas, se houver.

## Validacao

O [contrato Samba AD DC S0](docs/samba-ad-contract.md) define dados inertes,
validação local e execução manual futura, separados do deploy automático.
Não há provisionamento de floresta nesta etapa.

Os [testes nativos de bootstrap](docs/ci-native-bootstrap.md) usam contexto
publico explicito na CI e exigem um gate separado e estrito no consumidor
privado antes de promover uma revisao publica.

Sempre que criar ou alterar Ansible:

- rodar `yamllint` se disponivel;
- rodar `ansible-lint` se disponivel;
- rodar `ansible-playbook --syntax-check` quando houver inventario de exemplo;
- rodar o validador local do scaffold.

```powershell
rtk powershell -NoProfile -ExecutionPolicy Bypass -File tests\Validate-InfraAnsibleScaffold.ps1
rtk powershell -NoProfile -ExecutionPolicy Bypass -File tests\Validate-AnsibleContainer.ps1
```

Antes de abrir um pull request, valide localmente a sintaxe do workflow com
[`act`](https://github.com/nektos/act), sem executar jobs, deploys ou fornecer
segredos. O wrapper passa `/dev/null` explicitamente para `--secret-file`,
`--env-file`, `--input-file` e `--var-file`, impedindo que o `act` leia os
arquivos locais padrao ignorados `.secrets`, `.env`, `.input` e `.vars`:

```bash
./tools/github/validate-workflow-locally.sh
```

Para usar Ansible sem instalar no host, construa o container local:

```powershell
rtk docker build -t infra-ansible-tools:local -f tools\ansible\Dockerfile .
```

## Lab container host

`playbooks/lab-container-host.yml` importa o baseline Linux seguro e acrescenta
o role `viniclus.infra_core.container_runtime`. Ele permanece inerte ate que um inventory efemero
declare explicitamente um usuario tecnico existente:

```yaml
container_runtime_enabled: true
container_runtime_technical_user: vagrant
```

O entrypoint e destinado ao harness local; ele nao consome o inventory privado,
nao altera regras de firewall ou SSH e nao deve ser usado para provisionar
hosts de producao sem uma revisao dedicada.

Samba AD S1: os entrypoints manuais dedicados, exemplos inertes, gates e sequência
de aplicação estão em [docs/samba-ad-s1.md](docs/samba-ad-s1.md). O deploy automático
não executa esse lifecycle.

Samba AD S3: a [PKI manual](docs/samba-ad-s3.md) mantém raiz offline, emissor
loopback e seis identidades separadas. Defaults permanecem inertes; integração
com Samba, telemetria e aceite em runtime dependem das etapas posteriores.

## Executor pelo Tailscale

O Executor da plataforma pessoal e os roles `tailscale_node` e
`executor_service` foram movidos para o repositório privado
`VINIClUS/personal-ansible`.
