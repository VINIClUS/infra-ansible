from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def test_role_is_disabled_and_requires_pinned_release_contract():
    defaults = read("roles/proxmox_mcp_service/defaults/main.yml")
    assert "proxmox_mcp_service_enabled: false" in defaults
    assert 'proxmox_mcp_service_repo_ref: ""' in defaults
    assert "proxmox_mcp_service_data_volume: proxmox_mcp_data" in defaults
    assert "  - docker-compose\n" in defaults
    assert "docker-compose-v2" not in defaults
    assert "proxmox_mcp_service_listen_address: 127.0.0.1" in defaults
    assert "proxmox_mcp_service_ingress_allowlist_enabled: false" in defaults
    assert 'proxmox_mcp_service_ingress_source_ipv4: ""' in defaults
    assert 'proxmox_mcp_service_image: ""' in defaults
    assert "proxmox_mcp_service_resource_kind: lxc" in defaults
    assert "proxmox_mcp_service_required_env_names: []" in defaults
    assert "proxmox_mcp_service_optional_env_names: []" in defaults
    assert "  - OPENAI_API_KEY" not in defaults
    assert "  - OWNER" not in defaults
    assert "  - TTL_HOURS" not in defaults


def test_role_requires_narrow_limit_tag_and_protects_runtime_material():
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")
    assert "ansible_limit" in tasks
    assert "ansible_run_tags" in tasks
    assert "proxmox_mcp_service" in tasks
    assert "proxmox_mcp_service_repo_ref is match('^[0-9a-f]{40}$')" in tasks
    assert "no_log: true" in tasks
    assert "community.docker.docker_compose_v2" in tasks
    assert "proxmox_mcp_service_ssh_public_key_file" in tasks
    assert "docker\n          volume\n          rm" not in tasks
    assert "proxmox_mcp_service_resource_kind == 'lxc'" in tasks
    assert "deploy_controller_archive.yml" not in tasks


def test_guest_role_is_image_only_and_contains_no_source_deployment_topology():
    role_root = ROOT / "roles/proxmox_mcp_service"
    defaults = read("roles/proxmox_mcp_service/defaults/main.yml")
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")

    assert not (role_root / "tasks/deploy_controller_archive.yml").exists()
    assert not (role_root / "templates/compose-project.env.j2").exists()
    assert "  - git\n" not in defaults
    for forbidden in (
        "proxmox_mcp_service_repo_url",
        "proxmox_mcp_service_release_source",
        "proxmox_mcp_service_controller_repo_path",
        "proxmox_mcp_service_release_root",
        "proxmox_mcp_service_current_path",
        "ansible.builtin.git",
        "git archive",
        "compose.mcp.yml",
    ):
        assert forbidden not in defaults + tasks


def test_role_does_not_bind_the_inherited_backup_path():
    forbidden_path = "/mnt/infra-backups/proxmox"
    role_root = ROOT / "roles/proxmox_mcp_service"
    role_contract = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(role_root.rglob("*"))
        if path.is_file() and path.suffix in {".j2", ".yaml", ".yml"}
    )
    assert forbidden_path not in role_contract

    # The upstream repository is available in the local multi-repository
    # workspace, but a standalone GitHub checkout must remain testable.
    upstream_compose = ROOT.parent / "ProxmoxMCP/compose.mcp.yml"
    if upstream_compose.is_file():
        assert forbidden_path not in upstream_compose.read_text(encoding="utf-8")


def test_role_materializes_only_the_allowlisted_runtime_environment():
    runtime_env = read("roles/proxmox_mcp_service/templates/proxmox-mcp.env.j2")
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")
    assert "='" in runtime_env
    assert "proxmox_mcp_service_runtime_environment[name]" in runtime_env
    assert "lookup('ansible.builtin.env', name)" not in runtime_env
    assert "lookup('ansible.builtin.env', 'PROXMOX_MCP_RUNTIME_JSON')" in tasks
    assert "proxmox_mcp_service_runtime_envelope | from_json" in tasks
    assert "lookup('ansible.builtin.env', item)" not in tasks
    assert "difference(proxmox_mcp_service_runtime_environment.keys()" in tasks
    assert "Materialize the allowlisted Proxmox MCP environment" in tasks


def test_role_idempotently_removes_legacy_guest_source_topology():
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")

    assert "Remove the legacy guest Git package" in tasks
    git_cleanup = tasks.split("Remove the legacy guest Git package", 1)[1].split(
        "- name:", 1
    )[0]
    assert "name: git" in git_cleanup
    assert "state: absent" in git_cleanup
    assert "Remove legacy guest source release paths" in tasks
    source_cleanup = tasks.split("Remove legacy guest source release paths", 1)[1].split(
        "- name:", 1
    )[0]
    assert "state: absent" in source_cleanup
    assert "/opt/proxmox-mcp/releases" in source_cleanup
    assert "/opt/proxmox-mcp/current" in source_cleanup
    assert tasks.index("Remove legacy guest source release paths") < tasks.index(
        "Activate the infrastructure-owned production Compose project"
    )


def test_playbook_and_collection_are_explicit():
    playbook = read("playbooks/proxmox-mcp-service.yml")
    requirements = read("requirements.yml")
    assert "hosts: linux_guests" in playbook
    assert "serial: 1" in playbook
    assert "role: proxmox_mcp_service" in playbook
    assert "community.docker" in requirements


def test_private_bind_requires_allowlisting_and_production_image_requires_digest():
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")

    assert "proxmox_mcp_service_ingress_allowlist_enabled is boolean" in tasks
    assert "proxmox_mcp_service_listen_address == '127.0.0.1'" in tasks
    assert "proxmox_mcp_service_ingress_allowlist_enabled | bool" in tasks
    assert "ghcr\\.io/viniclus/proxmox-mcp-broker@sha256:[0-9a-f]{64}" in tasks
    assert "build: never" in tasks
    assert "pull: never" in tasks
    assert "build: always" not in tasks
    assert tasks.index("Install only the declared Proxmox MCP runtime packages") < tasks.index(
        "Activate the Docker ingress allowlist before publishing MCP"
    ) < tasks.index("Activate the infrastructure-owned production Compose project")


def test_private_image_is_bound_to_commit_tag_digest_and_oci_revision():
    defaults = read("roles/proxmox_mcp_service/defaults/main.yml")
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")

    assert "proxmox_mcp_service_image_repository: ghcr.io/viniclus/proxmox-mcp-broker" in defaults
    assert "GHCR_READ_USERNAME" in tasks
    assert "GHCR_READ_TOKEN" in tasks
    assert "community.docker.docker_login" in tasks
    assert "state: absent" in tasks
    assert "docker\n          pull" not in tasks
    assert "{{ proxmox_mcp_service_image_repository }}:{{ proxmox_mcp_service_repo_ref }}" in tasks
    assert "{{ proxmox_mcp_service_image }}" in tasks
    assert "RepoDigests" in tasks
    assert "org.opencontainers.image.revision" in tasks
    assert "proxmox_mcp_service_repo_ref" in tasks
    assert "proxmox_mcp_service_tag_image.Id ==\n            proxmox_mcp_service_digest_image.Id" in tasks
    assert tasks.index("Authenticate only for the private MCP image pull") < tasks.index(
        "Pull the immutable commit tag"
    ) < tasks.index("Activate the infrastructure-owned production Compose project") < tasks.index(
        "Remove private registry authentication"
    )
    registry_section = tasks.split(
        "Authenticate only for the private MCP image pull", 1
    )[1]
    assert "always:" in registry_section
    assert "no_log: true" in registry_section


def test_production_compose_is_infrastructure_owned_and_hardened():
    defaults = read("roles/proxmox_mcp_service/defaults/main.yml")
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")
    compose = read("roles/proxmox_mcp_service/templates/compose.production.yml.j2")
    systemd = read("roles/proxmox_mcp_service/templates/proxmox-mcp.service.j2")

    assert "proxmox_mcp_service_environment == 'production'" in tasks
    assert "src: compose.production.yml.j2" in tasks
    assert "dest: \"{{ proxmox_mcp_service_config_path }}/compose.production.yml\"" in tasks
    assert tasks.index("Bind the commit tag digest and OCI revision") < tasks.index(
        "Materialize the infrastructure-owned production Compose contract"
    ) < tasks.index(
        "Activate the infrastructure-owned production Compose project"
    )
    assert tasks.index("Activate the infrastructure-owned production Compose project") < tasks.index(
        "Confirm the configured health endpoint"
    )
    assert "compose.production.yml" in systemd
    assert "compose.mcp.yml" not in systemd

    assert "services:" in compose
    assert compose.count("  proxmox-mcp:") == 1
    assert "image: \"{{ proxmox_mcp_service_image }}\"" in compose
    assert "{{ proxmox_mcp_service_listen_address }}:3100:3100" in compose
    assert "proxmox_mcp_data:/var/lib/proxmox-mcp" in compose
    assert "{{ proxmox_mcp_service_config_path }}/proxmox-mcp.pub" in compose
    assert "/run/secrets/proxmox-mcp.pub" in compose
    assert "read_only: true" in compose
    assert "cap_drop:" in compose and "- ALL" in compose
    assert "no-new-privileges:true" in compose
    assert "tmpfs:" in compose
    assert "healthcheck:" in compose
    for forbidden in (
        "privileged:",
        "devices:",
        "/var/run/docker.sock",
        "network_mode: host",
        "pid: host",
    ):
        assert forbidden not in compose
    assert "proxmox_mcp_service_registry_config_dir: /run/proxmox-mcp-registry" in defaults


def test_production_requires_exact_registry_runtime_and_private_bind_contracts():
    tasks = read("roles/proxmox_mcp_service/tasks/main.yml")
    assert "proxmox_mcp_service_registry_config_dir ==\n        '/run/proxmox-mcp-registry'" in tasks
    assert "proxmox_mcp_service_environment == 'production'" in tasks
    assert "match('^192\\.168\\.(?:[0-9]{1,3}\\.)[0-9]{1,3}$')" in tasks
    assert "proxmox_mcp_service_config_path == '/etc/proxmox-mcp'" in tasks
    assert tasks.index("Validate narrow Proxmox MCP deployment contract") < tasks.index(
        "Remove the temporary registry configuration"
    )


def test_playbook_applies_allowlist_before_the_mcp_service_with_one_narrow_tag():
    import yaml

    play = yaml.safe_load(read("playbooks/proxmox-mcp-service.yml"))[0]

    assert [role["role"] for role in play["roles"]] == [
        "docker_ingress_allowlist",
        "proxmox_mcp_service",
    ]
    assert all(role["tags"] == ["proxmox_mcp_service"] for role in play["roles"])
    ingress = play["roles"][0]["vars"]
    assert ingress["docker_ingress_allowlist_enabled"] == (
        "{{ proxmox_mcp_service_ingress_allowlist_enabled }}"
    )
    assert ingress["docker_ingress_allowlist_chain_name"] == "PROXMOX-MCP-INGRESS"
    assert ingress["docker_ingress_allowlist_source_ipv4"] == (
        "{{ proxmox_mcp_service_ingress_source_ipv4 }}"
    )
    assert ingress["docker_ingress_allowlist_port"] == 3100
