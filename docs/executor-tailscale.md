# Executor na plataforma pessoal, acessível só pelo tailnet

`playbooks/executor.yml` coloca um host do grupo `personal_platform` no tailnet
(`tailscale_node`) e roda o [Executor](https://github.com/UsefulSoftwareCo/executor)
em loopback (`executor_service`). O `tailscale serve` termina o HTTPS no endereço
do nó no tailnet e faz proxy para `127.0.0.1:4788`. Nenhuma porta pública é aberta,
e SSH público, firewall, Caddy, cloudflared e os outros projetos Compose não são
alterados.

O playbook é manual: não está no allowlist de `tools/deploy/infra_ansible_deploy.py`
nem em workflow. Ele exige um `--limit` que selecione exatamente um host e recusa
`--check`. Os dois roles ficam desligados por padrão.

## Inventário privado

Os valores reais ficam no inventário privado do perfil pessoal, no grupo
`personal_platform`, nunca neste repositório:

```yaml
tailscale_node_hostname: example-node
executor_service_image: ghcr.io/usefulsoftwareco/executor-selfhost:1.6.11@sha256:<digest>
executor_service_web_base_url: https://example-node.tailnet-example.ts.net
```

Os flags `tailscale_node_enabled` e `executor_service_enabled` não ficam no
inventário: cada execução os passa com `-e`, como os demais playbooks do perfil
pessoal. Use JSON, porque os roles exigem booleanos e `-e chave=true` chega
como string.

`executor_service_web_base_url` precisa ser exatamente a URL do serve:
`https://<hostname>.<tailnet>.ts.net`, com `:<porta>` só quando
`tailscale_node_serve_https_port` não é 443. O playbook compara as duas e para
se forem diferentes, porque o Executor recusa login de outra origem e fixa nela
os callbacks OAuth.

Fixe a imagem por digest. Para resolver o digest de uma tag sem baixar a imagem:

```sh
docker buildx imagetools inspect ghcr.io/usefulsoftwareco/executor-selfhost:<tag>
```

## Pré-requisitos

- MagicDNS e **HTTPS Certificates** habilitados na página DNS do admin console
  do Tailscale. O certificado publica o nome do nó e do tailnet nos logs de
  Certificate Transparency.
- Uma auth key **one-off, pre-approved**, sem reuso (`tskey-auth-...`), exportada
  como `TAILSCALE_AUTHKEY` só no shell que roda o primeiro join. Ela não entra
  em inventário, vault ou arquivo, e chega ao `tailscale up` pelo stdin.
- Snapshot ou backup recente do provedor, se o host for de produção.

## Execução

Antes, registre uma linha de base no host: `docker ps` com a saúde dos containers,
os endpoints públicos dos outros projetos e `nft list ruleset`.

```sh
export TAILSCALE_AUTHKEY=tskey-auth-...   # só no primeiro join
ansible-playbook -i <inventário privado> playbooks/executor.yml --limit <host> \
  -e '{"tailscale_node_enabled": true, "executor_service_enabled": true}'
unset TAILSCALE_AUTHKEY
```

Execuções seguintes não precisam da chave. Para rodar só uma parte, use as tags
`tailscale_node` ou `executor_service` (com o flag do role correspondente).

Depois do primeiro join:

1. No admin console, desabilite o **key expiry** do nó. Um nó sem tag expira
   em 180 dias e sai do tailnet sem aviso.
2. Abra `https://<hostname>.<tailnet>.ts.net` num dispositivo do tailnet e crie
   a conta admin. A primeira conta criada vira a dona da instância; faça isso
   logo depois de subir.
3. Conecte os clientes MCP. No Claude Code:

   ```sh
   claude mcp add --transport http executor https://<hostname>.<tailnet>.ts.net/mcp
   ```

   O primeiro uso abre o consentimento OAuth no navegador.

## Verificação

- No host: `ss -tlnp` mostra a porta 4788 só em `127.0.0.1`;
  `docker inspect executor-executor-1` está `healthy`; `tailscale serve status`
  mostra o proxy para `http://127.0.0.1:4788`; `tailscale status --json` não
  tem `Self.KeyExpiry` depois que você desabilita a expiração.
- Do tailnet: `curl -sI https://<hostname>.<tailnet>.ts.net/api/health` retorna
  200 do Executor. Se outro serviço responder no lugar, use
  `tailscale_node_serve_https_port: 8443` e ponha `:8443` na URL.
- Fora do tailnet: a porta 4788 do IP público é recusada, e os endpoints e
  containers dos outros projetos continuam iguais à linha de base.
- A diferença do `nft list ruleset` fica restrita às chains `ts-*` do Tailscale.

## Backup

`/srv/executor/data` guarda o SQLite e a chave que decifra todas as credenciais
das integrações. Se ele se perder, será preciso cadastrar todas as integrações de
novo. Ainda não há job de backup. Antes de atualizar a imagem, pare o container e
copie o diretório (principalmente `data.db` e os arquivos `*.key`).

## Rollback

```sh
docker compose -f /opt/executor/compose.yml down
tailscale serve reset
tailscale down
apt purge tailscale
rm /etc/apt/sources.list.d/tailscale.list /usr/share/keyrings/tailscale-archive-keyring.gpg
```

Remova também a máquina no admin console. O diretório de dados fica no host até
ser removido à mão.
