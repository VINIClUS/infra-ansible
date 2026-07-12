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
