# infra-ansible Architecture

`infra-ansible` owns reusable Ansible code only. It does not own production
inventory, secret values, Packer template builds, or domain bootstrap logic.

## Repository Boundaries

- `packer-proxmox-templates` builds and validates immutable Proxmox templates.
- `infra-ansible` keeps the Ansible that is specific to this estate: the
  controller, Semaphore and deployer roles, edge routes, `samba_ad`, and
  `bootstrap_bridge`. It validates, clones, configures, and orchestrates
  infrastructure from the Packer templates.
- `infra-ansible-core` (collection `viniclus.infra_core`) owns the generic
  Linux and Proxmox roles.
- `ProxmoxMCP` owns the Proxmox MCP roles (`infra/ansible`).
- `agent-context-infra` owns the agent-context roles (`ansible/`).
- The private `esusdata-infra` owns the esusdata deploy.
- `VINIClUS/cnesdata-delivery` owns the CnesData delivery (gate, reusable
  workflows, trust roots and the VPS host roles).
- The private `personal-ansible` owns the Executor and Tailscale roles.
- `infra-ansible-inventory` stores private inventory, environment metadata,
  encrypted or runtime secret references, and the shared municipal topology.
- `esus-pec-bootstrap` remains the source for e-SUS PEC operational automation.
- `sus-siha-bootstrap` remains the source for DATASUS/SIHA operational
  automation.

This is the target ownership; some of these extractions are still in review,
so a role can temporarily remain here until its pull request merges.

## Shared core collection

The generic Linux baseline and Proxmox roles are published as the Ansible
collection `viniclus.infra_core` from the public `infra-ansible-core`
repository, versioned by immutable `X.Y.Z` tags. This repository and the domain
repositories extracted from it consume the core through `requirements.yml`
(`type: git`, `version: X.Y.Z`) instead of copying roles.

`requirements.yml` is an exact lock: every Galaxy collection, transitive
dependencies included, is pinned to `X.Y.Z`. `ansible.cfg` resolves
collections only from the git-ignored `.ansible/collections`
(`collections_scan_sys_path = False`), so nothing installed under `~/.ansible`
or the system changes a run. CI and the production deploy both require the
installed set to equal the lock; the deploy builds it in a fresh directory and
swaps it in before running any playbook.

Playbooks here call those roles by FQCN (`viniclus.infra_core.<role>`); the
role names used in the sections below, such as `proxmox_firewall` or
`network_router`, refer to that collection unless they belong to a domain
stack.

## Runtime profiles

The existing integration model below is the municipal/Proxmox profile.
`infra-ansible-inventory` and its ansible-vault are contracts of that profile,
not global dependencies of every consumer of this reusable repository.

The separate personal profile is composed by the private
`personal-infra-live` repository. It uses SSM Parameter Store, KMS and IAM
Roles Anywhere for secrets and temporary identity, and S3 for OpenTofu state,
deployment evidence and the approved personal backup contracts. The municipal
and personal profiles share no inventory, identity, secret, artifact or state.

## Municipal/Proxmox Integration Model

Ansible consumes stable contracts from sibling repositories:

- template names, VMIDs, storage pools, and bridges from Packer outputs;
- bootstrap repository path and pinned ref for e-SUS PEC and SIHA operations;
- `infra-ansible-inventory` ansible-vault variables for runtime secrets.

Controller backups are local: Semaphore writes age-encrypted backups to
`/var/backups/semaphore` inside its LXC and the off-host copy is the Proxmox
`vzdump` of that LXC on `proxmox_backup_storage` (`keep-last=2`).

Infisical and MinIO were decommissioned and must not be reintroduced.

## Municipal shared infrastructure and project ownership

This section applies to the municipal/Proxmox profile. This repository provides
reusable automation. The private
`infra-ansible-inventory` repository owns only shared platform topology:
Proxmox, edge networking, Cloudflare, and operational infrastructure.
Application hosts, variables, and secret paths belong to their project
repositories.

A project's ansible-vault variables must not read the shared infrastructure
group's secrets or another project's.

## Municipal runtime secret flow

Roles read secrets as ordinary inventory variables (e.g. `pve_token_secret`,
`cloudflare_api_token`), each defined in `infra-ansible-inventory` as a
`{{ vault_* }}` indirection in a plaintext `group_vars/*/vars.yml`, resolving
to an encrypted `group_vars/*/vault.yml`. `ansible-playbook` decrypts them at
run time via `--vault-password-file`, itself resolved by
`tools/vault/get-vault-pass.sh` from `ANSIBLE_VAULT_PASSWORD` or
`vault/.vault-pass`. No launcher process, no ephemeral network token, no
separate bootstrap-credential exchange step.

The public contract is the inventory group a role's tasks run against and the
variable names it reads — the same contract as any other inventory variable.
A role gains access to a secret only if its tasks execute against a host that
belongs to the group hosting that secret's `vault.yml`.

The first implementation layer is intentionally read-only by default. Playbooks
that can change real infrastructure must require explicit inventory variables,
`--limit`, and a narrow tag.

## Municipal persistent Proxmox backup storage

The `proxmox_backup_storage` role owns the host-side persistence boundary for
full VM backups. It mounts the private inventory's verified source outside any
application release directory and registers an absent Proxmox `dir` storage
through `pvesm`. Proxmox receives `content backup`, `is_mountpoint=1`, and
`prune-backups keep-last=2`.

`infra-ansible-inventory` owns the source, filesystem type, options, node list,
and protected credential-file reference. `ProxmoxMCP` owns only read-only
contract verification and its existing approval-gated recovery execution. The
broker never mounts filesystems or changes Proxmox storage configuration.

## Proxmox cluster firewall and network isolation

The `proxmox_firewall` role owns `/etc/pve/firewall/cluster.fw`, each node's
`host.fw`, and the `.fw` files of guests declared in the private inventory. It
is the first step of isolating the cluster: host and guest policy on the
existing `vmbr0`, plus a guard that admits VXLAN (UDP 4789) only from the
cluster nodes, before any SDN VXLAN zone is created. Later steps (SDN zone and
VNets, the `rtr-01` router guest, node routes, guest re-addressing) are
separate roles with their own tags.

`infra-ansible-inventory` owns every IPset, alias, security group and rule.
`ProxmoxMCP` keeps using the API and never changes firewall or SDN state.

## Proxmox private network (SDN VXLAN, zone router, node routes)

The private network is built by four roles, each with its own playbook and
tag, applied in this order after the firewall guard is active:

1. `proxmox_sdn` reconciles one SDN VXLAN zone (peers equal to the node
   addresses, explicit `vxlan-port`) and its VNets, then applies them under the
   shared `proxmox_change_guard` (HA watchdogs released, dead-man timer that
   restores each node's `/etc/network/interfaces.d/sdn`). VXLAN zones are layer
   2: no subnet, gateway or IPAM is configured on the nodes.
2. `proxmox_router_vm` full-clones the cloud-init template into the router VM
   (uplink NIC plus one NIC per VNet, PVE firewall off on every router NIC),
   adds storage replication and an HA resource pinned by a strict
   node-affinity rule to the nodes that hold the replicated storage.
3. `network_router` configures that guest: IPv6 off, IPv4 forwarding, an
   nftables zone policy (forward default drop, MSS clamping, masquerade except
   towards the cluster nodes) and dnsmasq bound to the VNet interfaces only.
4. `proxmox_node_routes` routes the private range from every node through the
   router with an ifupdown2 `if-up.d` hook, without reloading the network.

Zone data (VNet ids and tags, router addresses, forward allowances, routes)
lives only in `infra-ansible-inventory`.

Guests move into the VNets one at a time with `proxmox_guest_network`: a cold
change (stop, snapshot, set, single start) that keeps the guest MAC, writes the
VNet MTU into the guest itself (ifupdown2 would reset it to 1500), verifies the
guest from inside and from its node, and puts the previous settings back on
any failure. A LAN host reaches the VNets dependably only through its own
route to the zone router; through the LAN gateway's static route the path is
asymmetric and bulk traffic into the VNets stalls. `proxmox_guest_routes`
installs that route in a LAN guest (an ifupdown2 `if-up.d` hook written
through `pct exec`), as `proxmox_node_routes` does on the nodes.
`proxmox_guest_nic` hot-plugs a secondary NIC without a gateway into a
running guest (the edge proxy's leg on the services VNet) and keeps its VNet
MTU in the guest across reboots.

## Contrato de identidade Samba AD

O [contrato S0](samba-ad-contract.md) mantém exemplos fictícios em
`contracts/samba_ad/` e topologia real somente no inventário privado.
Nenhum playbook existente ou deploy automático consome o manifesto Samba.
Rede, provisionamento, compatibilidade, PKI e domínio serão implementados nas
etapas próprias do plano, com auditoria independente.
O catálogo vigente contém dois DCs, uma CA e os dois clientes piloto novos;
o coletor de observabilidade existente permanece como dependência externa.
