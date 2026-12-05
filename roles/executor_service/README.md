# executor_service

Runs the [Executor](https://github.com/UsefulSoftwareCo/executor) self-host
image (the single-container MCP integration server, its web UI and a SQLite
database) as one Compose project published on loopback only. Disabled by default
(`executor_service_enabled: false`); only `playbooks/executor.yml` uses it, by
hand, with an exact `--limit`, after `tailscale_node` has published the loopback
port on the tailnet. It is not in the deploy allowlist or any workflow.

## What it creates

- `/opt/executor/compose.yml` (root, `0644`), project and network `executor`;
- `/srv/executor/data` (`65532:65532`, `0700`), bind-mounted at `/data`.

The container:

- publishes only `127.0.0.1:4788`, on its own bridge network, never attached to
  another project's network;
- runs as `65532:65532` with a read-only root filesystem, a `noexec` `/tmp`
  tmpfs, `cap_drop: [ALL]`, `no-new-privileges`, memory, CPU and PID limits,
  bounded `json-file` logs and `restart: unless-stopped`;
- sets `EXECUTOR_ALLOW_LOCAL_NETWORK=false`, so sandboxed code cannot reach
  loopback or private addresses (the host's databases listen on loopback), and
  leaves stdio MCP disabled.

No secret is managed here. On first boot Executor generates its session secret
and its secret-encryption key under `/data`; the first account created in the
browser becomes the owner, and later users join through invite links.

The role reconciles the project with `docker_compose_v2` (`pull: missing`,
`wait: true`) and then requires `GET http://127.0.0.1:4788/api/health` to return
200. It never removes containers, volumes or data.

## Inputs

| Variable | Default | Meaning |
| --- | --- | --- |
| `executor_service_enabled` | `false` | Master switch. |
| `executor_service_image` | `""` | Required, `<registry>/<repo>:<tag>@sha256:<digest>`. |
| `executor_service_web_base_url` | `""` | Required `https://` origin, equal to the tailscale serve URL. |
| `executor_service_port` | `4788` | Loopback port (>= 1024). |
| `executor_service_project_dir` | `/opt/executor` | Compose project directory. |
| `executor_service_data_dir` | `/srv/executor/data` | Data directory bind-mounted at `/data`. |
| `executor_service_memory_limit` | `1g` | Container memory limit. |

The role targets the 1.6.x line (UID 65532, port 4788, `/data`). The 2.0 betas
run as root, change the port and paths and embed telemetry; do not point this
role at them without reviewing the image first.

`--check` is refused.

## Backups

`/srv/executor/data` holds the database and the key that decrypts every stored
integration credential. Losing it means re-adding every integration. A backup
job is not part of this role yet; snapshot the directory (primarily `data.db`
and the `*.key` files) before upgrades.
