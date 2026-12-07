"""Contracts between this repository's playbooks and the pinned viniclus.infra_core."""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "viniclus.infra_core."
COLLECTION_PATHS = (ROOT / ".ansible/collections", Path.home() / ".ansible/collections",
                    Path("/usr/share/ansible/collections"))
NARROW_TAG_PLAYBOOKS = {
    "proxmox-backup-storage.yml": "proxmox_backup_storage",
    "proxmox-firewall.yml": "proxmox_firewall",
    "proxmox-sdn.yml": "proxmox_sdn",
    "proxmox-router-vm.yml": "proxmox_router_vm",
    "network-router.yml": "network_router",
    "proxmox-node-routes.yml": "proxmox_node_routes",
    "proxmox-guest-network.yml": "proxmox_guest_network",
    "proxmox-guest-routes.yml": "proxmox_guest_routes",
    "proxmox-guest-nic.yml": "proxmox_guest_nic",
}


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def load(path: str):
    return yaml.safe_load(read(path))


def core_roles() -> set[str]:
    for base in COLLECTION_PATHS:
        roles = base / "ansible_collections/viniclus/infra_core/roles"
        if roles.is_dir():
            return {path.name for path in roles.iterdir() if path.is_dir()}
    pytest.fail("viniclus.infra_core is not installed: ansible-galaxy collection install -r requirements.yml "
                "-p .ansible/collections")


def role_entries():
    for path in sorted((ROOT / "playbooks").glob("*.yml")):
        for play in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            for entry in play.get("roles", []):
                yield path.name, entry if isinstance(entry, dict) else {"role": entry}


def test_core_roles_are_called_by_fqcn_with_their_short_tag():
    core = core_roles()
    for playbook, entry in role_entries():
        name = entry["role"]
        assert name not in core, f"{playbook} calls core role {name} without {PREFIX}"
        if name.startswith(PREFIX):
            assert name.removeprefix(PREFIX) in core, f"{playbook}: {name} is not in the pinned core"
            assert entry.get("tags", [name.removeprefix(PREFIX)]) == [name.removeprefix(PREFIX)], playbook


def test_no_local_role_shadows_or_calls_a_core_role_by_short_name():
    core = core_roles()
    assert not core & {path.name for path in (ROOT / "roles").iterdir()}
    for path in (ROOT / "roles").rglob("*.yml"):
        for role in core:
            assert f"name: {role}\n" not in path.read_text(encoding="utf-8"), f"{path} includes {role}"


@pytest.mark.parametrize(("playbook", "role"), sorted(NARROW_TAG_PLAYBOOKS.items()))
def test_guarded_core_playbooks_pass_exactly_the_narrow_role_tag(playbook, role):
    play = load(f"playbooks/{playbook}")[0]
    assert play["roles"][0] == {"role": PREFIX + role, "tags": [role]}


def test_firewall_playbook_targets_proxmox_nodes_one_at_a_time():
    play = load("playbooks/proxmox-firewall.yml")[0]
    assert play["hosts"] == "proxmox_nodes"
    assert play["serial"] == 1


def test_cloudflare_access_playbook_runs_only_the_access_role_on_localhost():
    assert load("playbooks/cloudflare-access.yml") == [
        {
            "name": "Reconcile path-scoped Cloudflare Access",
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "roles": [
                {
                    "role": PREFIX + "cloudflare_access_application",
                    "tags": ["cloudflare_access_application"],
                }
            ],
        }
    ]


def test_public_lab_playbook_reuses_the_safe_baseline_and_targets_linux_guests():
    """The lab entrypoint must not bypass SSH or firewall contract validation."""
    playbook = load("playbooks/lab-container-host.yml")

    assert playbook[0] == {
        "name": "Import safe Linux baseline contract",
        "ansible.builtin.import_playbook": "linux-baseline.yml",
    }
    assert playbook[1]["hosts"] == "linux_guests"
    assert playbook[1]["gather_facts"] is True
    assert playbook[1]["roles"] == [PREFIX + "container_runtime"]


def test_lxc_playbook_runs_only_on_bootstrap_host_with_the_local_runtime():
    playbook = read("playbooks/provision-ansible-controller.yml")
    assert "hosts: ansible_controller_bootstrap" in playbook
    assert "connection: local" in playbook
    assert f"role: {PREFIX}proxmox_lxc_guest" in playbook
    assert yaml.safe_load(playbook)[0]["vars"]["ansible_python_interpreter"] == "{{ ansible_playbook_python }}"


def test_plan_documents_two_step_reconcile_and_start():
    plan = read("docs/superpowers/plans/2026-07-11-ansible-controller-cicd.md")
    task_two = plan.split("### Task 2:", maxsplit=1)[1].split("### Task 3:", maxsplit=1)[0]
    reconcile = task_two.index("- name: Reconcile non-destructive target configuration")
    start = task_two.index("- name: Start reconciled target")

    assert "state: present" in task_two[reconcile:start]
    assert "update: true" in task_two[reconcile:start]
    assert "state: started" in task_two[start:]


def test_docs_describe_the_private_network_roles_and_guest_moves():
    architecture = read("docs/architecture.md")
    safety = read("docs/safety.md")
    for role in ("proxmox_sdn", "proxmox_router_vm", "network_router", "proxmox_node_routes",
                 "proxmox_change_guard", "proxmox_guest_network"):
        assert role in architecture
    assert "nft --check" in safety
    assert "ifquery --check -a" in safety
    assert "ha-manager set --state" in safety
    assert "network_routers:" in read("inventories/example/hosts.yml")
