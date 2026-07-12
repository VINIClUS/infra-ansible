from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def test_role_scaffold_is_disabled_and_pins_the_runtime():
    defaults = read("roles/authentik_service/defaults/main.yml")

    assert "authentik_service_enabled: false" in defaults
    assert "authentik_service_resource_kind: lxc" in defaults
    assert "authentik_service_version: 2026.5.4" in defaults
    assert (
        "ghcr.io/goauthentik/server:2026.5.4@sha256:"
        "35036bf185ebd12480ef053d6db92082bce6cd1f9bd4c9f375b78d2180f3504d"
    ) in defaults
    assert (
        "docker.io/library/postgres:16-alpine@sha256:"
        "7a396fd264a2067788b6551122b50f162bf6136312c7fc9d74381cb92c648382"
    ) in defaults
    assert 'authentik_service_private_address: ""' in defaults
    assert "authentik_service_blueprint_contract_verified: false" in defaults


def test_role_requires_debian_lxc_one_exact_limit_and_only_its_tag():
    tasks = read("roles/authentik_service/tasks/main.yml")

    assert "ansible_facts.os_family == 'Debian'" in tasks
    assert "ansible_facts.architecture == 'x86_64'" in tasks
    assert "authentik_service_resource_kind == 'lxc'" in tasks
    assert "ansible_limit | trim == inventory_hostname" in tasks
    assert "ansible_play_hosts_all | length == 1" in tasks
    assert "ansible_run_tags | list | sort == ['authentik_service']" in tasks
    assert "authentik_service_blueprint_contract_verified | bool" in tasks
    assert "ansible.builtin.meta: end_role" in tasks


def test_dedicated_playbook_has_the_narrow_role_tag():
    playbook = read("playbooks/authentik-service.yml")

    assert "hosts: linux_guests" in playbook
    assert "serial: 1" in playbook
    assert "role: authentik_service" in playbook
    assert "- authentik_service" in playbook


def test_compose_has_only_the_required_private_services_and_storage():
    compose = read("roles/authentik_service/templates/compose.yml.j2")

    for service in ("postgres:", "server:", "worker:"):
        assert service in compose
    assert "authentik_service_image" in compose
    assert "authentik_service_postgres_image" in compose
    assert 'authentik_service_private_address }}:9000:9000' in compose
    assert compose.count("healthcheck:") == 3
    assert "/var/lib/postgresql/data" in compose
    assert "/media" in compose
    assert "/blueprints/custom/proxmox-mcp.yaml" in compose
    assert "/var/run/docker.sock" not in compose
    assert "9443" not in compose
    assert "/mnt/infra-backups" not in compose
    assert "outpost" not in compose.lower()


def test_secrets_are_allowlisted_protected_and_bootstrap_is_one_time():
    defaults = read("roles/authentik_service/defaults/main.yml")
    tasks = read("roles/authentik_service/tasks/main.yml")
    environment = read("roles/authentik_service/templates/authentik.env.j2")

    expected_names = {
        "PG_PASS",
        "AUTHENTIK_SECRET_KEY",
        "AUTHENTIK_BOOTSTRAP_PASSWORD_HASH",
        "AUTHENTIK_BOOTSTRAP_TOKEN",
        "AUTHENTIK_MCP_CLIENT_ID",
        "AUTHENTIK_MCP_CLIENT_SECRET",
        "AUTHENTIK_VINICIUS_PASSWORD_HASH",
    }
    for name in expected_names:
        assert f"  - {name}" in defaults
    assert "no_log: true" in tasks
    assert 'mode: "0600"' in tasks
    assert "authentik_service_bootstrap_marker" in tasks
    assert "authentik_service_bootstrap_pending" in environment
    assert "authentik_service_bootstrap_env_names" in environment
    assert "authentik_service_required_env_names" in environment
    assert "lookup('ansible.builtin.env', item)" in tasks


def test_blueprint_contract_is_external_idempotent_and_fail_closed():
    defaults = read("roles/authentik_service/defaults/main.yml")
    tasks = read("roles/authentik_service/tasks/main.yml")
    readme = read("roles/authentik_service/README.md")

    assert 'authentik_service_blueprint_src: ""' in defaults
    assert 'authentik_service_blueprint_sha256: ""' in defaults
    assert "hash('sha256') == authentik_service_blueprint_sha256" in tasks
    assert "proxmox-mcp.yaml" in tasks
    for contract in (
        "authentik_providers_oauth2.oauth2provider",
        "authentik_core.application",
        "authentik_core.user",
        "authentik_core.group",
        "proxmox-mcp-users",
        "proxmox.read",
        "proxmox.plan",
        "proxmox.dry_run",
        "https://mcp.proxmox.vinisantana.com/mcp",
        "matching_mode: strict",
        "client_type: confidential",
        "!Env AUTHENTIK_MCP_CLIENT_SECRET",
        "!Env AUTHENTIK_VINICIUS_PASSWORD_HASH",
    ):
        assert contract in readme
    assert "PKCE S256" in readme
    assert "fail-closed" in readme


def test_role_reconciles_then_checks_health_and_slug_oidc_paths():
    tasks = read("roles/authentik_service/tasks/main.yml")
    defaults = read("roles/authentik_service/defaults/main.yml")

    assert "community.docker.docker_compose_v2" in tasks
    assert "wait: true" in tasks
    assert "/-/health/ready/" in tasks
    health_task = tasks.split("Confirm the private Authentik readiness endpoint", 1)[1]
    health_task = health_task.split("Read application-specific OpenID discovery locally", 1)[0]
    assert "status_code: 200" in health_task
    assert "authentik_service_oidc_discovery_url" in tasks
    assert "authentik_service_oidc_issuer" in defaults
    assert "/application/o/proxmox-mcp/" in defaults
    assert "authentik_service_oidc_jwks_url" in defaults
    assert "/application/o/proxmox-mcp/jwks/" in defaults
    assert "authentik_service_bootstrap_marker" in tasks
    assert "state: touch" in tasks
    post_marker = tasks.split("Record bootstrap completion only after local validation", 1)[1]
    assert "authentik_service_bootstrap_pending: false" in post_marker
    assert "services:" in post_marker
    assert "- worker" in post_marker
    assert "recreate: always" in post_marker


def test_role_never_installs_with_curl_or_automatically_revokes_tokens():
    role_root = ROOT / "roles/authentik_service"
    contract = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(role_root.rglob("*"))
        if path.is_file()
    )

    assert "curl |" not in contract
    assert "curl|" not in contract
    assert "state: absent" not in read("roles/authentik_service/tasks/main.yml")
    assert "revocation is intentionally manual" in contract


def test_repository_env_example_lists_names_without_values():
    example = read(".env.example")
    for name in (
        "PG_PASS",
        "AUTHENTIK_SECRET_KEY",
        "AUTHENTIK_BOOTSTRAP_PASSWORD_HASH",
        "AUTHENTIK_BOOTSTRAP_TOKEN",
        "AUTHENTIK_MCP_CLIENT_ID",
        "AUTHENTIK_MCP_CLIENT_SECRET",
        "AUTHENTIK_VINICIUS_PASSWORD_HASH",
    ):
        assert f"{name}=\n" in example
