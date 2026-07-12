# Authentik service role

This disabled-by-default role reconciles Authentik 2026.5.4 and PostgreSQL
16-alpine on one Debian LXC. It accepts only one exact inventory host through
`--limit` and only the `authentik_service` tag. Port 9000 binds to loopback and
LAN ingress is disabled by default. An RFC1918 address is accepted only when
`authentik_service_ingress_allowlist_enabled` is true and the dedicated
playbook applies `docker_ingress_allowlist` first for the edge proxy's exact
source IPv4. Port 9443 is not exposed. No container receives the Docker socket,
no outpost is enabled, and no backup path is mounted.

PostgreSQL and Authentik `/data` use the explicitly named Docker volumes
`authentik-postgresql-data` and `authentik-data`. Compose preserves these fixed
names when containers are recreated or release images change.

The image references include an amd64 registry digest. Re-check them before a
planned upgrade with `docker manifest inspect --verbose` and compare the amd64
descriptor with `authentik_service_image` and
`authentik_service_postgres_image`.

## Required invocation and variables

Set `authentik_service_enabled: true`, the private address, the external HTTPS
`authentik_service_public_url`, and one or more exact HTTPS
`authentik_service_redirect_uris`. The sole HTTP exception is the exact local
bootstrap redirect `http://127.0.0.1:31890/callback`; wildcards are rejected.
The separate `authentik_service_blueprint_enabled` inventory gate is also
disabled by default and must be enabled only after the exact redirect list has
been reviewed. The repository does not infer or invent a ChatGPT redirect URI.
Run only:

```text
ansible-playbook -i <inventory> playbooks/authentik-service.yml \
  --limit <one-exact-host> --tags authentik_service
```

The controller environment must contain only these role inputs:

- `PG_PASS`
- `AUTHENTIK_SECRET_KEY`
- `AUTHENTIK_BOOTSTRAP_PASSWORD_HASH`
- `AUTHENTIK_BOOTSTRAP_TOKEN`
- `AUTHENTIK_MCP_CLIENT_ID`
- `AUTHENTIK_MCP_CLIENT_SECRET`
- `AUTHENTIK_VINICIUS_PASSWORD_HASH`

The role writes them to a root-owned `0600` dotenv file with `no_log`. The two
`AUTHENTIK_BOOTSTRAP_*` variables are read and materialized only while the
bootstrap marker does not exist. The marker is created only after the local
ready check and OIDC discovery validation succeed. In that same first run, the
role rewrites the protected file without those variables and recreates only the
worker, so the one-time values do not remain in its environment.

## Fail-closed blueprint contract

Authentik's 2026.5 schema documents the models and `!Env`, but does not expose
a provider attribute that proves enforcement of PKCE S256. Consequently this
role does not invent one. The reviewed blueprint is infrastructure-owned at
`templates/proxmox-mcp-blueprint.yaml.j2`; inventory supplies only the exact
redirect list and keeps its activation gate disabled until that list is
verified. Otherwise the fail-closed contract stops deployment.

The reviewed idempotent (`state: present`) blueprint must contain:

- `authentik_providers_oauth2.oauth2provider` with `client_type: confidential`,
  only the `authorization_code` grant, application slug `proxmox-mcp`, and
  every inventory redirect with `matching_mode: strict`;
- `authentik_core.application`, `authentik_core.user` named `vinicius`,
  `authentik_core.group` named `proxmox-mcp-users`, and membership between
  them;
- scopes `proxmox.read`, `proxmox.plan`, and `proxmox.dry_run`, with audience
  `https://mcp.proxmox.vinisantana.com/mcp`;
- `!Env AUTHENTIK_MCP_CLIENT_ID`,
  `!Env AUTHENTIK_MCP_CLIENT_SECRET`, and
  `!Env AUTHENTIK_VINICIUS_PASSWORD_HASH`, never rendered values;
- an independently verified client contract that always uses PKCE S256.

The role renders and mounts the reviewed file read-only at
`/blueprints/custom/proxmox-mcp.yaml`. The host copy is root-owned `0644`
because it contains contract YAML and `!Env` names only, never resolved secret
values. It validates discovery over the private IP while sending the external
Host and `X-Forwarded-Proto: https`, and requires the response issuer
`<public-url>/application/o/proxmox-mcp/` and JWKS
`<public-url>/application/o/proxmox-mcp/jwks/`.

Bootstrap-token revocation is intentionally manual. A safe automated delete
cannot be proven from the documentation without first resolving the token's
object identity using a read-only request. Validate it read-only, then revoke
the exact token in a separately reviewed operation; this role never deletes
tokens or Authentik data automatically.
