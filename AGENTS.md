# Repository Guidelines

## Project Structure & Module Organization

This repository holds reusable Ansible code and deployment contracts. `README` (no extension) is the human-facing overview in Brazilian Portuguese; keep agent-only rules in this file.

- `playbooks/`: one entry point per flow. Mutating playbooks declare a single dedicated tag.
- `roles/<name>/`: reusable roles, each with a `README.md` describing its contract and defaults.
- `inventories/example/`: example inventory only; used by CI for `--syntax-check`.
- `tools/ansible/`: tools container (`Dockerfile`) and the Infisical launcher (`Invoke-InfisicalAnsible.ps1`, `infisical_ansible.py`).
- `tools/deploy/`, `tools/release/`, `tools/github/`: production deployers, release manifest, and GitHub repository settings.
- `tests/`: pytest suites (`test_*.py`) and PowerShell validators (`Validate-*.ps1`).
- `docs/architecture.md`, `docs/safety.md`: boundaries and safety policy.

## Repository Boundary

- Do not store real production inventory, secret values, sensitive IPs, or vault files here. Real topology belongs to the private `infra-ansible-inventory` repository.
- Do not duplicate internal logic from `esus-pec-bootstrap` or `sus-siha-bootstrap`; integrate them by pinned version, tag, or commit.
- Treat `packer-proxmox-templates` as the source of Proxmox templates.
- Application runtime contracts belong to their application repositories (for example `ProxmoxMCP`); deployment policy and production orchestration belong here.

## Secrets

Infisical is the primary vault and MinIO is the destination for artifacts, backups, and evidence. This repository records contracts, paths, and key names, never values. Never pass secrets as command-line arguments; the launcher takes Universal Auth credentials by environment-variable name from the untracked `.env`. When adding a variable, update `.env.example` with the name only. Validation output must report counts or presence, never values.

## Build, Test, and Development Commands

Prefix shell commands with `rtk` when working in this repository. Human-facing docs (`README`, role READMEs) show plain commands.

- `rtk docker build -t infra-ansible-tools:local -f tools\ansible\Dockerfile .`: build the tools container.
- `rtk pytest -q`: run the pytest suite.
- `rtk yamllint .` and `rtk ansible-lint .`: lint.
- `rtk ansible-playbook -i inventories/example/hosts.yml <playbook> --syntax-check`: syntax-check each changed playbook.
- `rtk powershell -NoProfile -ExecutionPolicy Bypass -File tests\Validate-InfraAnsibleScaffold.ps1`: required files and documentation terms.
- `rtk powershell -NoProfile -ExecutionPolicy Bypass -File tests\Validate-AnsibleContainer.ps1`: tools container contract.

These mirror `.github/workflows/pipeline.yml`. Run them whenever Ansible, tests, or docs change. A push to `main` deploys to production through the self-hosted runner, so do not push without explicit user approval.

## Change Rules

- New roles and contracts that touch real infrastructure default to disabled and require explicit inventory variables, an exact `--limit`, and a narrow tag.
- Prefer read-only (GET) verification before any mutation, and guard mutations with digests or equivalent preconditions.
- Tests pin phrases in `README`, role READMEs, `docs/architecture.md`, and `docs/safety.md` (see `tests/test_public_auth_ingress_docs.py` and `tests/Validate-InfraAnsibleScaffold.ps1`). Keep those phrases when rewording, and keep the root README filename as `README`.
- Update the role README in the same commit as the role behavior it documents.

## Commit & Pull Request Guidelines

Use Conventional Commits with an optional scope, for example `fix(policy): report Proxmox mutations accurately` or `feat: harden existing Proxmox LXC policy`. Keep commits atomic. Pull requests should list the validation commands run and any inventory variables the change requires. Never include credentials, tokens, private keys, or real inventory.

## Production Environment Guardrails

Treat production hosts and the public edge (Cloudflare, Authentik, Proxmox MCP) as read-only unless the user explicitly approves a specific change. The host `192.168.1.253` is the e-SUS PEC production server; operational work there belongs in `esus-pec-bootstrap`.
