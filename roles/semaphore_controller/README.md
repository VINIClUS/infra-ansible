# Semaphore controller role

Installs the pinned native amd64 Semaphore release by extracting its verified
official package into an immutable version directory. PostgreSQL data,
Semaphore state, and protected configuration remain outside that release.
The active release is selected with an atomic symlink replacement.

The role is disabled by default. An enabled run fails closed unless it targets
one Debian 13 amd64 systemd host through an exact `--limit` and only the
`semaphore_controller` tag.

## Required controller secrets

Sourced from infra-ansible-inventory's `group_vars/ansible_controllers/vault.yml`
as ordinary inventory variables, never as environment variables:

- `semaphore_db_password`
- `semaphore_access_key_encryption` (base64-encoded 16, 24, or 32-byte key)
- `semaphore_admin_password` (first setup only)

The first setup runs through protected standard input with Ansible logging
disabled. Secrets are not command arguments. The generated cookie secrets are
retained while the final configuration is rendered as root-owned mode `0640`.
The administrator password is not stored in the configuration and should be
rotated after first login.

The role installs and starts `semaphore.service`. It binds Semaphore to the
canonical IPv4 address in `semaphore_controller_interface`, which defaults to
the fail-closed loopback value `127.0.0.1`; use `0.0.0.0` only when the guest
firewall restricts port 3000 to the trusted edge proxy. Health remains local:
the role succeeds only after `GET http://127.0.0.1:3000/api/ping` returns HTTP
200 with the exact body `pong`, without trimming or whitespace normalization.

## Local encrypted backups

Every deployment takes an age-encrypted PostgreSQL and configuration backup
before any change. It is stored on the controller itself, in
`semaphore_controller_backup_dir` (default `/var/backups/semaphore`, `root:root`
mode `0700`), as `<backup_id>.tar.age` with mode `0600`. The file is written to
a hidden `.partial` name and renamed into place, so a failed run never leaves a
truncated backup behind, and plaintext staging is always removed.

Retention keeps the newest `semaphore_controller_backup_keep_last` backups
(default `5`, must be an integer of at least `2`). Pruning, done by
`/usr/local/sbin/semaphore-backup-prune`, never removes the backup just created,
the backup named by an armed one-shot rollback marker, or the backup recorded in
the deployment state, and it ignores files that are not named
`<backup_id>.tar.age`.

The daily `semaphore-backup.timer` uses the same directory and retention. It
needs no network access and no cloud SDK.

Rollback reads the exact `<backup_id>.tar.age` from that directory and refuses
to run when the identifier is malformed, when it is not the immediately
preceding deployment, or when the file is missing or not a root-only regular
file. The redacted deployment evidence stays local at
`/var/lib/infra-ansible/semaphore/deployment-evidence.json`.

The copy outside the host is the Proxmox `vzdump` of the controller LXC on the
`proxmox_backup_storage` storage with `keep-last=2`; the backup directory is
inside the container, so it is included. The role itself no longer talks to any
object storage.
