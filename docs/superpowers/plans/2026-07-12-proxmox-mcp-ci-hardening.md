# Proxmox MCP CI Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development and superpowers:test-driven-development task-by-task.

**Goal:** Make the local ProxmoxMCP release pipeline self-contained, remove cross-repository responsibility leaks, and leave production rollout fully automatic after merge.

**Architecture:** ProxmoxMCP owns the immutable image and canonical runtime manifest. infra-ansible consumes that manifest from the exact approved application commit and owns production Compose, deployment, rollback, Authentik, and existing-guest policy. infra-ansible-inventory owns only private topology, verified facts, secret-path catalogs, and activation gates.

**Tech Stack:** TypeScript/Vitest, GitHub Actions/GHCR, Python/pytest, Ansible, Infisical, Proxmox VE 9, Cloudflare, MinIO.

## Global Constraints

- Never log or commit secret values.
- Preserve all existing fail-closed defaults, immutable SHA/digest verification, rollback state, and disabled backup.
- Do not add delete, stop, recreate, restore, or arbitrary host-shell paths.
- Production runtime uses the infrastructure-owned Compose file; no application source is installed on the target LXC.
- The application Infisical project uses root path `/` and a Machine Identity distinct from infrastructure.
- The current mains are local-only; commits stay local until the prerequisites and full verification pass.

### Task 1: Canonical application runtime contract and isolated CI

- Extend `config/infisical/proxmox-secrets.json` with a versioned production required/optional contract and make readiness consume the parsed contract.
- Remove tests that require sibling repositories; every application test must pass from an isolated archive checkout.
- Keep dispatch schema v1 unchanged.
- Remove tracked SDD execution reports, normalize `docs/plan.md` whitespace, and add repository-hygiene coverage.
- Follow TDD: reproduce isolated checkout failure first, then implement and run focused/full tests.

### Task 2: LXC SSH bootstrap through the broker

- Reuse `PVE_SSH_PUBLIC_KEY_FILE` for LXC execution without accepting raw key material in MCP/tool payloads.
- Validate exactly one public key, send `ssh-public-keys` through the Proxmox config API after clone and before start, and keep it out of plans/audit.
- Add request/executor tests that fail before implementation and cover encoding, ordering, missing config, and redaction.

### Task 3: Infrastructure consumes the app contract and owns production deployment

- Parse the canonical manifest from the exact checked-out `app_sha`; validate schema/path/names and pass production names to Ansible.
- Remove duplicated runtime-name constants where the manifest is authoritative.
- Reject NUL/CR/LF for application runtime required and optional values while retaining structured OpenSSH key validation.
- Make `proxmox_mcp_service` production-image-only on the guest: no git/controller archive/source directories or git package; keep image tag/digest/OCI revision verification.
- Update architecture and role documentation and tests.

### Task 4: Existing-LXC policy, Authentik contract, and capacity gate

- Add reusable `proxmox_lxc_policy` using read/validate/update/readback with Proxmox config digest; it may change only `onboot` and `protection`.
- Add tests proving there is no create/delete/stop/start/recreate path and catalog CT 401 desired policy.
- Finalize the reviewed Authentik blueprint template contract with strict redirects and `!Env` secrets while preserving disabled activation gates.
- Add a read-only rpool capacity check with warning at 85% and critical at 90%.

### Task 5: Private inventory topology, secret catalogs, and CI

- Catalog Authentik CT 401, IP `192.168.1.239`, MAC `BC:24:11:43:1D:46`, pve-01, template 9401, rpool, resources, and the verified ED25519 fingerprint.
- Add the host and raw known-host key only after SSH authentication succeeds; keep service, edge, DNS, and blueprint disabled.
- Record Cloudflare zone ID `468468ba04bb44fb47675f6c697e61be` while leaving target IPv4 empty until API read succeeds.
- Replace the flattened Infisical catalog with path-associated required-key contracts and an external reference to the app manifest.
- Add a secret-free GitHub Actions validation workflow and update tests/docs/env examples.

### Task 6: External prerequisites and controlled rollout

- Create a dedicated GitHub App with Contents write only on infra-ansible and set the two ProxmoxMCP repository secrets without logging them.
- Create a distinct ProxmoxMCP Machine Identity; repair trusted-IP/authentication failures and verify names only.
- Confirm/create Infisical path contracts, MinIO service credentials, Cloudflare zone permissions, and two-SAN Origin CA material.
- Atomically reduce local dotenv files to bootstrap/non-secret metadata and remove legacy/static/duplicated credentials only after remote readback.
- Install the dedicated public key in CT 401 via console, reconcile onboot/protection, publish inventory then infra, bootstrap the controller once, and publish ProxmoxMCP last.

