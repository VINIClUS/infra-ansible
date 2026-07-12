# infisical_runtime

Validates the runtime secret contract for Infisical without storing or printing
secret values. Authentication happens before Ansible starts through
`tools/ansible/Invoke-InfisicalAnsible.ps1`, using a Machine Identity with
Universal Auth.

The role validates the project ID, environment, and
`infisical_secret_contracts`. Each named contract is a mapping with exactly two
fields: an absolute `path` and a non-empty `required_keys` list. Required keys
must be unique uppercase environment-variable names across every path.
The infrastructure-owned `/proxmox` contract requires exactly `PVE_HOST`,
`PVE_TOKEN_ID`, and `PVE_TOKEN_SECRET`; application runtime credentials are a
separate contract and are never sourced from the infrastructure project.

The validation summary reports contract, path, and required-key counts only; it
does not copy paths or names into the summary. Authentication remains Universal
Auth, and the role rejects the legacy static-token/project-slug contract.
Secret values are allowlisted and injected by the launcher; the role never
fetches, persists, or prints them.
