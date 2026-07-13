import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def load_yaml(path: str):
    return yaml.safe_load(read(path))


def task_named(name: str) -> dict:
    return next(
        task
        for task in load_yaml("roles/proxmox_lxc_policy/tasks/main.yml")
        if task["name"] == name
    )


def run_policy_role(tmp_path: Path, overrides: dict) -> subprocess.CompletedProcess:
    playbook = tmp_path / "validate-proxmox-lxc-policy.yml"
    playbook.write_text(
        """---
- name: Validate existing-LXC policy fixture
  hosts: localhost
  connection: local
  gather_facts: false
  roles:
    - role: proxmox_lxc_policy
      tags:
        - proxmox_lxc_policy
""",
        encoding="utf-8",
    )
    variables = {
        "proxmox_lxc_policy_enabled": True,
        "proxmox_lxc_policy_api_host": "pve-01.example.test",
        "proxmox_lxc_policy_api_token_id": "root@pam!automation",
        "proxmox_lxc_policy_api_token_secret": "fixture-secret",
        "proxmox_lxc_policy_vmid": 401,
        "proxmox_lxc_policy_node": "pve-01",
        "proxmox_lxc_policy_hostname": "authentik",
    }
    variables.update(overrides)
    return subprocess.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            str(playbook),
            "--limit",
            "localhost",
            "--tags",
            "proxmox_lxc_policy",
            "--extra-vars",
            json.dumps(variables),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_policy_is_disabled_and_requires_one_exact_limit_and_tag():
    defaults = load_yaml("roles/proxmox_lxc_policy/defaults/main.yml")
    assertions = task_named("Validate narrow existing-LXC policy contract")[
        "ansible.builtin.assert"
    ]["that"]

    assert defaults["proxmox_lxc_policy_enabled"] is False
    assert "ansible_limit | trim == inventory_hostname" in assertions
    assert "ansible_play_hosts_all == [inventory_hostname]" in assertions
    assert "ansible_run_tags | list | sort == ['proxmox_lxc_policy']" in assertions
    assert "proxmox_lxc_policy_api_port | int >= 1" in assertions
    assert "proxmox_lxc_policy_api_port | int <= 65535" in assertions


@pytest.mark.parametrize(
    "overrides",
    (
        {"proxmox_lxc_policy_api_host": "https://pve-01.example.test"},
        {"proxmox_lxc_policy_api_host": "user@pve-01.example.test"},
        {"proxmox_lxc_policy_api_host": "pve-01.example.test/api"},
        {"proxmox_lxc_policy_api_host": "pve-01.example.test injected"},
        {"proxmox_lxc_policy_api_host": "pve-01.example.test\r\ninjected"},
        {"proxmox_lxc_policy_api_token_id": "root@pam!automation\ninjected"},
        {"proxmox_lxc_policy_api_token_secret": "fixture\r\ninjected"},
    ),
)
def test_policy_rejects_unsafe_api_credentials_before_any_uri_call(
    tmp_path, overrides
):
    result = run_policy_role(tmp_path, overrides)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "Read existing Proxmox resource identity" not in output


def test_policy_reads_and_validates_exact_existing_lxc_identity_and_digest():
    identity = task_named("Prove the exact existing LXC identity")[
        "ansible.builtin.assert"
    ]["that"]
    config = task_named("Prove current LXC configuration and digest")[
        "ansible.builtin.assert"
    ]["that"]
    readback = task_named("Prove final existing-LXC policy")[
        "ansible.builtin.assert"
    ]["that"]

    for check in (
        "proxmox_lxc_policy_identity | length == 1",
        "proxmox_lxc_policy_identity[0].vmid | int == proxmox_lxc_policy_vmid | int",
        "proxmox_lxc_policy_identity[0].node == proxmox_lxc_policy_node",
        "proxmox_lxc_policy_identity[0].type == proxmox_lxc_policy_type",
    ):
        assert check in identity
    assert "proxmox_lxc_policy_config.json.data.hostname == proxmox_lxc_policy_hostname" in config
    assert "proxmox_lxc_policy_config.json.data.unprivileged | int == 1" in config
    for assertions in (config, readback):
        assert any(
            "digest" in check and "^[0-9a-f]{40}$" in check
            for check in assertions
        )


def test_policy_digest_is_exactly_40_lowercase_hex_characters():
    digest_pattern = re.compile(r"^[0-9a-f]{40}$")

    assert digest_pattern.fullmatch("0123456789abcdef" * 2 + "01234567")
    for rejected in (
        "a" * 39,
        "a" * 41,
        "A" * 40,
        "g" * 40,
    ):
        assert digest_pattern.fullmatch(rejected) is None


def test_policy_put_is_digest_guarded_and_can_change_only_onboot_and_protection():
    update = task_named("Update only approved existing-LXC policy fields")
    request = update["ansible.builtin.uri"]

    assert request["method"] == "PUT"
    assert request["body_format"] == "form-urlencoded"
    assert set(request["body"]) == {"digest", "onboot", "protection"}
    assert request["body"]["digest"] == "{{ proxmox_lxc_policy_config.json.data.digest }}"
    assert update["when"] == (
        "proxmox_lxc_policy_current_onboot != proxmox_lxc_policy_onboot or "
        "proxmox_lxc_policy_current_protection != proxmox_lxc_policy_protection"
    )
    assert update["changed_when"] is True


def test_policy_reads_back_and_proves_identity_and_desired_policy():
    tasks = load_yaml("roles/proxmox_lxc_policy/tasks/main.yml")
    names = [task["name"] for task in tasks]
    assert names.index("Update only approved existing-LXC policy fields") < names.index(
        "Read back existing LXC configuration"
    ) < names.index("Prove final existing-LXC policy")

    assertions = task_named("Prove final existing-LXC policy")[
        "ansible.builtin.assert"
    ]["that"]
    for check in (
        "proxmox_lxc_policy_postflight.json.data.hostname == proxmox_lxc_policy_hostname",
        "proxmox_lxc_policy_postflight.json.data.unprivileged | int == 1",
        "proxmox_lxc_policy_postflight.json.data.onboot | bool == proxmox_lxc_policy_onboot | bool",
        "proxmox_lxc_policy_postflight.json.data.protection | bool == proxmox_lxc_policy_protection | bool",
    ):
        assert check in assertions


def test_policy_has_no_lifecycle_or_recreation_path():
    tasks = read("roles/proxmox_lxc_policy/tasks/main.yml").lower()

    for forbidden in (
        "community.proxmox.proxmox:",
        "state: present",
        "state: absent",
        "state: started",
        "state: stopped",
        "clone:",
        "recreate",
        "method: post",
        "method: delete",
    ):
        assert forbidden not in tasks


def test_example_catalogs_authentik_ct_401_policy_but_keeps_activation_disabled():
    example = load_yaml("inventories/example/group_vars/all.yml")
    catalog = example["proxmox_lxc_policy_catalog"]

    assert example["proxmox_lxc_policy_catalog_enabled"] is False
    assert catalog == [
        {
            "vmid": 401,
            "node": "pve-01",
            "hostname": "authentik",
            "type": "lxc",
            "unprivileged": True,
            "onboot": True,
            "protection": True,
        }
    ]


def test_dedicated_policy_playbook_is_local_and_exactly_tagged():
    play = load_yaml("playbooks/proxmox-lxc-policy.yml")[0]

    assert play["hosts"] == "localhost"
    assert play["connection"] == "local"
    assert play["gather_facts"] is False
    task = play["tasks"][0]
    assert task["ansible.builtin.include_role"]["name"] == "proxmox_lxc_policy"
    assert task["tags"] == ["proxmox_lxc_policy"]
    assert task["when"] == "proxmox_lxc_policy_catalog_enabled | bool"
    assert task["loop"] == "{{ proxmox_lxc_policy_catalog }}"
