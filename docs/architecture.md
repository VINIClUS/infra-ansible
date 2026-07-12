# infra-ansible Architecture

`infra-ansible` owns reusable Ansible code only. It does not own production
inventory, secret values, Packer template builds, or domain bootstrap logic.

## Repository Boundaries

- `packer-proxmox-templates` builds and validates immutable Proxmox templates.
- `infra-ansible` validates, clones, configures, and orchestrates infrastructure
  from those templates.
- `infra-ansible-inventory` stores private inventory, environment metadata, and
  encrypted or runtime secret references.
- `esus-pec-bootstrap` remains the source for e-SUS PEC operational automation.
- `sus-siha-bootstrap` remains the source for DATASUS/SIHA operational
  automation.

## Integration Model

Ansible consumes stable contracts from sibling repositories:

- template names, VMIDs, storage pools, and bridges from Packer outputs;
- bootstrap repository path and pinned ref for e-SUS PEC and SIHA operations;
- Infisical paths for runtime secrets;
- MinIO buckets for artifacts, backups, and validation evidence.

The Proxmox MCP production boundary is intentionally asymmetric. `ProxmoxMCP`
owns the immutable application image and the versioned runtime contract in
`config/infisical/proxmox-secrets.json`. The root-owned infrastructure deployer
reads that manifest from the exact approved application Git object, validates
its schema, root secret path, and environment names, and passes those names to
Ansible as structured data. It never reads a mutable sibling checkout.
Runtime values cross the controller boundary only as nested data in the fixed
`PROXMOX_MCP_RUNTIME_JSON` envelope; application-controlled names cannot become
root Ansible process environment-variable names.

`infra-ansible` owns the production Compose file, guest configuration, image
tag/digest/OCI-revision binding, activation, health check, and rollback
orchestration. The production LXC receives only the infrastructure-owned
Compose contract, the digest-pinned image, protected runtime material, and its
persistent data volume. It receives no application Git checkout, controller
archive, source release directory, or Git package.

## Shared infrastructure and project ownership

This repository provides reusable automation. The private
`infra-ansible-inventory` repository owns only shared platform topology:
Proxmox, edge networking, Cloudflare, MinIO, and operational infrastructure.
Private application topology remains inventory data. Application runtime
contracts and release artifacts belong to their application project
repositories; deployment policy and production orchestration belong here.

Each domain uses its own Infisical Machine Identity and MinIO service account.
A project identity must not read the shared infrastructure project or another
project's paths, and projects must not share infrastructure bucket credentials.

## Runtime secret flow

`Invoke-InfisicalAnsible.ps1` passes Universal Auth bootstrap variables to the
tools container by environment-variable name, never by value on the command
line. The container exchanges them for an ephemeral token, exports only the
requested project, environment, and paths, allowlists required keys, removes
the bootstrap credentials, and then replaces itself with `ansible-playbook`.

The public contract is project ID, environment, and a mapping of named secret
contracts. Each contract associates one absolute Infisical path with its exact
required environment-variable names. Names must be uppercase and unique across
paths. Validation emits counts only. Static `INFISICAL_TOKEN`, project slugs,
the former flattened path/key variables, and implicit access to all project
secrets are unsupported.

The first implementation layer is intentionally read-only by default. Playbooks
that can change real infrastructure must require explicit inventory variables,
`--limit`, and a narrow tag.

## Existing LXC policy and capacity boundary

`proxmox_lxc_policy` is not a lifecycle role. It selects one existing resource,
proves exact VMID, node, LXC type, hostname, and unprivileged mode, then reads
the current configuration digest. Its only possible mutation is one
digest-guarded configuration PUT whose body contains `digest`, `onboot`, and
`protection`; a fresh GET proves the result. Creation, deletion, movement,
start, stop, and recreation remain outside this role.

`proxmox_storage_capacity` is a separate GET-only boundary. It reads `rpool`
status, emits a bounded summary, warns at 85%, and fails at 90%. Raw capacity
responses and credentials never enter its summary. Both roles are disabled by
default and run locally with an exact limit and a single dedicated tag.

The Authentik OAuth blueprint is infrastructure-owned and version-reviewed in
the Authentik role. It renders only inventory-approved strict redirect URIs;
client credentials and the user password hash remain `!Env` references. The
service and blueprint inventory gates both remain disabled by default.

## Persistent Proxmox backup storage

The `proxmox_backup_storage` role owns the host-side persistence boundary for
full VM backups. It mounts the private inventory's verified source outside any
application release directory and registers an absent Proxmox `dir` storage
through `pvesm`. Proxmox receives `content backup`, `is_mountpoint=1`, and
`prune-backups keep-last=2`.

`infra-ansible-inventory` owns the source, filesystem type, options, node list,
and protected credential-file reference. `ProxmoxMCP` owns only read-only
contract verification and its existing approval-gated recovery execution. The
broker never mounts filesystems or changes Proxmox storage configuration.
