from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def load_yaml(path: str):
    return yaml.safe_load(read(path))


def task_named(name: str) -> dict:
    return next(
        task
        for task in load_yaml("roles/proxmox_storage_capacity/tasks/main.yml")
        if task["name"] == name
    )


def test_capacity_gate_is_disabled_read_only_and_fixed_to_rpool_thresholds():
    defaults = load_yaml("roles/proxmox_storage_capacity/defaults/main.yml")
    example = load_yaml("inventories/example/group_vars/all.yml")

    assert defaults["proxmox_storage_capacity_enabled"] is False
    assert example["proxmox_storage_capacity_enabled"] is False
    assert defaults["proxmox_storage_capacity_storage"] == "rpool"
    assert defaults["proxmox_storage_capacity_warning_percent"] == 85
    assert defaults["proxmox_storage_capacity_critical_percent"] == 90

    tasks = read("roles/proxmox_storage_capacity/tasks/main.yml").lower()
    assert "method: get" in tasks
    for forbidden in ("method: put", "method: post", "method: delete", "ansible.builtin.command", "ansible.builtin.shell"):
        assert forbidden not in tasks


def test_capacity_gate_reads_storage_status_without_mutation():
    read_task = task_named("Read rpool capacity")
    request = read_task["ansible.builtin.uri"]

    assert request["method"] == "GET"
    assert "/nodes/" in request["url"]
    assert "/storage/" in request["url"]
    assert request["url"].endswith("/status' }}")
    assert read_task["changed_when"] is False
    assert read_task["no_log"] is True


def test_capacity_gate_warns_at_85_and_fails_at_90():
    warning = task_named("Warn when rpool reaches warning capacity")
    critical = task_named("Stop when rpool reaches critical capacity")

    assert warning["when"] == [
        "proxmox_storage_capacity_used_percent | float >= proxmox_storage_capacity_warning_percent | float",
        "proxmox_storage_capacity_used_percent | float < proxmox_storage_capacity_critical_percent | float",
    ]
    assert (
        "proxmox_storage_capacity_used_percent | float < proxmox_storage_capacity_critical_percent | float"
        in critical["ansible.builtin.assert"]["that"]
    )


def test_capacity_summary_is_redacted_and_contains_only_bounded_fields():
    summary = task_named("Record redacted rpool capacity summary")[
        "ansible.builtin.set_fact"
    ]["proxmox_storage_capacity_summary"]

    assert set(summary) == {
        "node",
        "storage",
        "used_percent",
        "status",
        "warning_percent",
        "critical_percent",
        "readonly",
    }
    assert summary["readonly"] is True
    rendered = str(summary).lower()
    for forbidden in ("token", "authorization", "api_host", "total", "used_bytes", "available"):
        assert forbidden not in rendered


def test_capacity_playbook_is_local_and_requires_exact_tag():
    play = load_yaml("playbooks/proxmox-storage-capacity.yml")[0]

    assert play["hosts"] == "localhost"
    assert play["connection"] == "local"
    assert play["gather_facts"] is False
    assert play["roles"] == [
        {"role": "proxmox_storage_capacity", "tags": ["proxmox_storage_capacity"]}
    ]
    assertions = task_named("Validate narrow read-only capacity contract")[
        "ansible.builtin.assert"
    ]["that"]
    assert "ansible_limit | trim == inventory_hostname" in assertions
    assert "ansible_play_hosts_all == [inventory_hostname]" in assertions
    assert "ansible_run_tags | list | sort == ['proxmox_storage_capacity']" in assertions
    assert "proxmox_storage_capacity_api_port | int >= 1" in assertions
    assert "proxmox_storage_capacity_api_port | int <= 65535" in assertions
