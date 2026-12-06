# tailscale_node

Joins one Ubuntu or Debian host to a tailnet and, optionally, publishes one
loopback HTTP backend over HTTPS on the node's tailnet address with
`tailscale serve`. Disabled by default (`tailscale_node_enabled: false`); only
`playbooks/executor.yml` uses it, by hand, with an exact `--limit`. It is not in
the deploy allowlist or any workflow.

The footprint is deliberately small, because the target can be a shared
production host:

- installs the `tailscale` package from the official repository
  (`pkgs.tailscale.com/<channel>/<distro>/<codename>`, keyring under
  `/usr/share/keyrings`) and keeps `tailscaled` enabled;
- joins with `--accept-dns=false`, so the host and its containers keep their
  current resolver, and converges `--ssh=false`, no advertised routes and no
  exit node on every run;
- never touches sshd, the host firewall, Docker, Caddy, cloudflared or any
  other service; public SSH stays as it is.

## Join

The first run needs a one-off, pre-approved auth key (`tskey-auth-...`) in the
controller environment as `TAILSCALE_AUTHKEY`. It is never an Ansible variable
or inventory value: the join task reads it with an env lookup under `no_log` and
passes it to `tailscale up --auth-key=file:/dev/stdin` on stdin, so it never
reaches argv, disk or logs (the playbook also enables pipelining). Once the node
is `Running`, later runs skip the join and need no key.

The node must register exactly as `tailscale_node_hostname`. If the tailnet
already has a machine with that name, Tailscale appends a suffix and the role
fails closed; rename or remove the other machine first.

## Serve

With `tailscale_node_serve_enabled: true` (default) the role requires a
certificate domain for the node (MagicDNS and HTTPS Certificates enabled in the
admin console) and reconciles
`tailscale serve --bg --https=<port> http://127.0.0.1:<backend port>`. It sets
the fact `tailscale_node_serve_url` (`https://<node>.<tailnet>.ts.net`, plus
`:<port>` when the port is not 443), which the playbook compares with the
application's configured origin.

Serve is handled inside tailscaled for the node's tailnet address, so it does
not conflict with another process publishing the same port on other
interfaces.

| Variable | Default | Meaning |
| --- | --- | --- |
| `tailscale_node_enabled` | `false` | Master switch. |
| `tailscale_node_hostname` | `""` | Required machine name (lowercase DNS label). |
| `tailscale_node_apt_channel` | `stable` | `stable` or `unstable`. |
| `tailscale_node_up_timeout` | `120s` | Bound for `tailscale up`. |
| `tailscale_node_serve_enabled` | `true` | Publish the backend with `tailscale serve`. |
| `tailscale_node_serve_https_port` | `443` | HTTPS port on the tailnet address. |
| `tailscale_node_serve_target` | `http://127.0.0.1:4788` | Loopback backend (only `http://127.0.0.1` is supported). |

`--check` is refused: the probes are real and the join cannot be simulated.

## Rollback

```sh
tailscale serve reset
tailscale down
apt purge tailscale
rm /etc/apt/sources.list.d/tailscale.list /usr/share/keyrings/tailscale-archive-keyring.gpg
```

Then remove the machine in the admin console.
