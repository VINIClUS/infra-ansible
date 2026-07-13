# proxmox_mcp_service

Deploys the immutable image for an exact `ProxmoxMCP` commit on one approved,
unprivileged production Debian LXC guest. The role is disabled by default and
requires production mode, an exact `--limit`, and only the
`proxmox_mcp_service` tag.

The infrastructure deployer obtains the required and optional environment names
from the exact application SHA's canonical runtime manifest and supplies the
lists to this role. Runtime values come from the resulting allowlisted
controller envelope. The role parses only `PROXMOX_MCP_RUNTIME_JSON`, verifies
that it contains every required name and no undeclared name, and keeps parsing
and validation under `no_log`. Required values must be populated; all populated
required or optional values reject NUL, CR, and LF. The structured OpenSSH
public-key validation remains separate from this scalar runtime validation.

The guest is image-only. It installs Docker and Compose, receives the
infrastructure-owned production Compose file, and pulls both the immutable SHA
tag and approved digest. It verifies that the tag and digest resolve to the
same image and that the OCI revision equals the requested commit before
activation. The guest has no application Git checkout, controller-archive
flow, source release directories, or Git package.

For upgrades from the previous source-capable role, each production run
idempotently removes the guest `git` package and the legacy
`/opt/proxmox-mcp/releases` and `/opt/proxmox-mcp/current` paths before image
activation.

The SQLite database and audit log remain in the fixed Docker volume
`proxmox_mcp_data`, including across activation and deployer-managed rollback.
Only a public SSH key is copied. The private key remains on the controller.

The repository default binds port 3100 to loopback and ingress remains disabled
by default. An RFC1918 bind is accepted only when
`proxmox_mcp_service_ingress_allowlist_enabled` is true and the dedicated
playbook applies `docker_ingress_allowlist` first with the edge proxy's exact
source IPv4. The bind is supplied as `proxmox_mcp_service_listen_address`, and
production requires `proxmox_mcp_service_image` as an explicit registry image
pinned by digest.

The deployed HTTP service receives only variables consumed by its runtime.
Operator-only recovery inputs, OpenAI placeholders, lifecycle metadata, and
Infisical bootstrap credentials are not copied into the service environment.
Backup and restore remain local CLI operations and stay disabled while the
persistent Proxmox storage contract is incomplete.

The LXC template may carry an inherited `mp1`, but this role does not mount or
bind `/mnt/infra-backups/proxmox` into Compose. That volume is not treated as
the host Proxmox backup storage.

```bash
ansible-playbook \
  -i <private-inventory> \
  playbooks/proxmox-mcp-service.yml \
  --limit <exact-host> \
  --tags proxmox_mcp_service
```
