# infra_ansible_deployer

Installs the root-owned boundary used by the unprivileged production GitHub
Actions runner. The runner can pass one candidate SHA to
`/usr/local/sbin/infra-ansible-deploy`; it cannot choose an inventory,
playbook, host limit, tag, secret path, required secret, or rollback action.
The command-scoped sudo policy forbids caller environment preservation, sets a
fixed secure path, and uses a full-string SHA regular expression. Sudo dispatch
is still not treated as validation. The Python boundary accepts exactly one
lowercase 40-character SHA and independently requires it to equal both the
public GitHub `main` ref and a clean root-owned checkout.

Infisical CLI 0.43.84 and PowerShell 7.6.3 are installed from their exact
upstream release archives with pinned SHA-256 checksums. This keeps the role
installable on stock Debian without a vendor APT repository or an unpinned
`latest` channel. Both tools are extracted into immutable version directories
and activated through root-owned links in `/usr/local/bin`.

Set `infra_ansible_deployer_public_sha` and
`infra_ansible_deployer_inventory_sha` to exact commits during bootstrap. The
role checks out both repositories under `/srv`, owned by root. Bootstrap also
requires `ANSIBLE_EDGE_SSH_PRIVATE_KEY`, `INFRA_INVENTORY_DEPLOY_KEY`,
`INFISICAL_UNIVERSAL_AUTH_CLIENT_ID`, and
`INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET` in the Ansible controller
environment. The dedicated edge key is validated as an OpenSSH private key and
installed at `/etc/infra-ansible-deploy/edge-ssh-key`. Their values are
installed only in mode-0600 root files, and all secret-bearing tasks use
`no_log`.

The same bootstrap also installs `/usr/local/sbin/proxmox-mcp-deploy`, but the
MCP boundary has its own Infisical project and a separate Machine Identity.
Set the non-secret `proxmox_mcp_infisical_project_id` in private inventory and
provide `PROXMOX_MCP_INFISICAL_UNIVERSAL_AUTH_CLIENT_ID` and
`PROXMOX_MCP_INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET` only while applying this
role. Reusing the infrastructure project or Machine Identity is rejected.

The infrastructure Infisical project must expose only these deployment values
at `/proxmox-mcp-deploy`:

- `PROXMOX_MCP_DEPLOY_KEY`: read-only SSH deploy key for the private source
  repository;
- `PROXMOX_MCP_SSH_PRIVATE_KEY`: dedicated key for the managed MCP LXC;
- `GHCR_READ_USERNAME` and `GHCR_READ_TOKEN`: private package read access.

After checking out and validating the requested application SHA, the deployer
reads `config/infisical/proxmox-secrets.json` from that exact Git object. It
accepts only runtime-contract schema version 1, root Infisical path `/`, valid
unique environment names, and names backed by manifest entries. The manifest's
production required and optional lists are passed to Ansible as structured
extra vars, so this repository does not duplicate the application's runtime
name catalog.

The ProxmoxMCP project is exported separately from the manifest-declared path
and only its declared production runtime values are forwarded to Ansible. NUL,
CR, and LF are rejected in required and populated optional values. Both SSH
private keys are materialized below `/run/proxmox-mcp-deploy` with mode 0600 and
removed before the process exits. The MCP host public key is derived from the
temporary private key, never read from a runner home directory.

Application runtime values cross the root Ansible process boundary only in the
fixed `PROXMOX_MCP_RUNTIME_JSON` envelope. Manifest-controlled names are nested
JSON keys, never controller environment-variable names, so names such as
`PATH`, `ANSIBLE_CONFIG`, or `GHCR_READ_TOKEN` cannot alter Ansible execution or
collide with the separate registry credential. Secret values remain absent from
command-line arguments, and envelope parsing and validation use `no_log`.

An MCP release dispatch accepts only the current private repository `main`
SHA and one `sha256` image digest. The deployment checks the immutable SHA tag,
the approved digest, and the OCI revision label before Compose is reconciled.
Registry credentials exist only around the image pulls and are removed in an
Ansible `always` block. State is recorded at
`/var/lib/proxmox-mcp-deploy/state.json` with mode 0600. A failed upgrade rolls
back to the previous SHA and digest without removing the persistent Docker
volume; a first deployment failure is recorded without attempting deletion.
If the first deployment is interrupted or fails before a healthy release is
recorded, the durable `pending` transaction is retained and subsequent runs
raise `RecoveryRequired`. With no prior healthy `current` release there is no
automatic rollback target; an operator must inspect the failed deployment and
explicitly clear or repair the state before retrying. The deployer never
silently deletes this evidence.

The root-owned application checkout exists only on the controller to validate
current `main` and read the exact release manifest. Application source is not
copied to the production guest.

This dispatch runs only `playbooks/proxmox-mcp-service.yml`, with limit
`proxmox-mcp-lxc` and tag `proxmox_mcp_service`. It does not run Authentik,
does not change Cloudflare or edge routing, and does not enable backup.

At deployment time the boundary locks the mode-0600 regular file
`/run/infra-ansible/deploy.lock` inside a root-only mode-0700 runtime
directory, validates public `main`, updates private
inventory `main`, runs both private inventory validators, records its exact
commit, and then runs only the fixed controller, edge, and Cloudflare Access
sequence. It obtains only each run's fixed Infisical allowlist. Secret values
are child environment values and never command-line arguments. A failure after
the controller switch invokes the fixed rollback playbook before the original
failure is returned.
