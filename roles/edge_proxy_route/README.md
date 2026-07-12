# Edge proxy route

This role owns three fixed Nginx profiles on the existing edge proxy. The
Semaphore profile preserves the original default: `ansible.vinisantana.com`
forwards HTTP and HTTPS origin traffic, including WebSocket upgrades, to the
stable Ansible controller address on port 3000. Authentik and MCP are disabled
by default.

Set `edge_proxy_route_controller_address` to the controller's stable private
IPv4 address in the RFC1918 `10/8`, `172.16/12`, or `192.168/16` ranges. The
role rejects non-canonical, public, loopback, link-local, multicast, and
unspecified addresses, any domain other than `ansible.vinisantana.com`, and an
upstream other than the derived HTTP endpoint on port 3000.

When explicitly enabled, Authentik proxies the complete
`auth.vinisantana.com` host to one reserved RFC1918 address on port 9000. The
MCP profile proxies only `POST /mcp`,
`GET /.well-known/oauth-protected-resource`, and
`GET /.well-known/oauth-protected-resource/mcp` to one reserved RFC1918 address
on port 3100. `/health`, `/api`, other paths, and wrong methods return 404 at
Nginx. Both profiles preserve `Host`, force `X-Forwarded-Proto` to `https`, and
disable proxy response and request buffering for streaming.

Public Authentik or MCP routes require Cloudflare Origin CA material supplied
at runtime through the fixed names `CLOUDFLARE_ORIGIN_CA_CERT` and
`CLOUDFLARE_ORIGIN_CA_KEY`. The role stores both as root-owned mode-0600 files,
checks the private key, and requires the certificate SAN set to be exactly
`auth.vinisantana.com` and `mcp.proxmox.vinisantana.com` before `nginx -t`.
The role never generates a certificate or private key.

The role renders a candidate, compares it with the managed file, creates a
timestamped backup when the route changes, and atomically moves the candidate
into place. A chained handler runs `nginx -t` before it can notify the reload.
Known-Host `/api/ping` must return exactly HTTP 200 and `pong`; an unknown Host
must continue to return HTTP 404. Any validation or probe failure restores the
preceding file (or removes a newly introduced file), validates and reloads that
restored state, and then fails the play.

The template never declares `default_server`. The existing catch-all server on
CT 110 remains solely responsible for explicit unknown-host 404 responses.
Timestamped route backups are retained for operator-managed pruning.
