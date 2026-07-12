# proxmox_storage_capacity

Performs one read-only Proxmox API GET for `rpool` status, calculates the used
percentage, warns at 85%, and stops the run at 90%. The role is disabled by
default and has no shell, command, PUT, POST, DELETE, storage configuration, or
guest lifecycle path.

The exported `proxmox_storage_capacity_summary` contains only node, storage,
used percentage, status, fixed thresholds, and `readonly: true`; raw byte
counts, API responses, hosts, and credentials are omitted. Run it with a
private inventory, one exact limit, and one exact tag:

```text
ansible-playbook -i <private-inventory> playbooks/proxmox-storage-capacity.yml \
  --limit localhost --tags proxmox_storage_capacity
```

Set `proxmox_storage_capacity_enabled: true` as a boolean only in the reviewed
private inventory; command-line `key=value` extra vars are strings and are
deliberately rejected by the boolean activation gate.
