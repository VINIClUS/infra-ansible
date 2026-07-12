# proxmox_lxc_policy

Reconciles only `onboot` and `protection` on one existing, exact,
unprivileged LXC. The role is disabled by default. It first reads the cluster
resource identity and the CT configuration, validates VMID, node, type,
hostname, unprivileged mode, and the current 40-character lowercase SHA-1
configuration digest,
then sends a digest-guarded `PUT` containing only `digest`, `onboot`, and
`protection`. A final GET must prove convergence.

The role cannot create, clone, delete, move, start, stop, or recreate a guest.
It requires controller API credentials from `PVE_HOST`, `PVE_TOKEN_ID`, and
`PVE_TOKEN_SECRET`, a private inventory, one exact `--limit localhost`, and
only `--tags proxmox_lxc_policy`.

```text
ansible-playbook -i <private-inventory> playbooks/proxmox-lxc-policy.yml \
  --limit localhost --tags proxmox_lxc_policy
```

The private catalog activation flag remains false until the exact existing
identity and desired policy have been reviewed.
