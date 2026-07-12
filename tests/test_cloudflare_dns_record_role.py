from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
ROLE = "roles/cloudflare_dns_record"


def read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def load_yaml(relative_path: str):
    return yaml.safe_load(read(relative_path))


def task_named(tasks: list[dict], name: str) -> dict:
    return next(task for task in tasks if task["name"] == name)


def test_role_is_disabled_and_contract_is_fixed_to_two_proxied_a_records():
    defaults = load_yaml(f"{ROLE}/defaults/main.yml")

    assert defaults == {
        "cloudflare_dns_record_enabled": False,
        "cloudflare_dns_record_api_url": "https://api.cloudflare.com/client/v4",
        "cloudflare_dns_record_api_token_env_name": "CLOUDFLARE_API_TOKEN",
        "cloudflare_dns_record_account_id": "",
        "cloudflare_dns_record_zone_id": "",
        "cloudflare_dns_record_target_ipv4": "",
        "cloudflare_dns_record_names": [
            "auth.vinisantana.com",
            "mcp.proxmox.vinisantana.com",
        ],
        "cloudflare_dns_record_type": "A",
        "cloudflare_dns_record_proxied": True,
        "cloudflare_dns_record_ttl": 1,
    }


def test_role_runs_only_on_localhost_with_inventory_metadata_and_env_token():
    tasks = read(f"{ROLE}/tasks/main.yml")

    assert "cloudflare_dns_record_enabled is boolean" in tasks
    assert "ansible_connection == 'local'" in tasks
    assert "ansible_run_tags | list | sort == ['cloudflare_dns_record']" in tasks
    assert "cloudflare_dns_record_account_id is match('^[0-9a-f]{32}$')" in tasks
    assert "cloudflare_dns_record_zone_id is match('^[0-9a-f]{32}$')" in tasks
    assert "cloudflare_dns_record_target_ipv4.split('.') | map('int') | max <= 255" in tasks
    assert "lookup('ansible.builtin.env', cloudflare_dns_record_api_token_env_name)" in tasks
    assert "cloudflare_dns_record_api_token_env_name == 'CLOUDFLARE_API_TOKEN'" in tasks
    assert "lookup('ansible.builtin.env', 'CLOUDFLARE_ACCOUNT_ID')" not in tasks
    assert "lookup('ansible.builtin.env', 'CLOUDFLARE_ZONE_ID')" not in tasks
    assert "lookup('ansible.builtin.env', 'CLOUDFLARE_TARGET')" not in tasks
    assert "no_log: true" in tasks


def test_api_lists_by_exact_name_and_never_disables_tls_verification():
    tasks = load_yaml(f"{ROLE}/tasks/main.yml")
    query = task_named(tasks, "Read exact Cloudflare DNS names")
    uri = query["ansible.builtin.uri"]

    assert uri["method"] == "GET"
    assert "?name={{ item | urlencode }}&per_page=100" in uri["url"]
    assert uri["headers"]["Authorization"] == (
        "Bearer {{ cloudflare_dns_record_api_token }}"
    )
    assert uri["validate_certs"] is True
    assert query["loop"] == "{{ cloudflare_dns_record_names }}"
    assert query["no_log"] is True
    role_contract = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted((ROOT / ROLE).rglob("*.yml"))
    )
    assert "validate_certs: false" not in role_contract
    assert "http://api.cloudflare.com" not in role_contract


def test_reconciliation_fails_on_multiple_type_or_content_conflicts_before_mutation():
    tasks = load_yaml(f"{ROLE}/tasks/reconcile.yml")
    names = [task["name"] for task in tasks]
    conflict = task_named(tasks, "Reject conflicting Cloudflare DNS state")
    contract = read(f"{ROLE}/tasks/reconcile.yml")

    assert "cloudflare_dns_record_existing | length <= 1" in contract
    assert "cloudflare_dns_record_existing[0].type == 'A'" in contract
    assert "cloudflare_dns_record_existing[0].content == cloudflare_dns_record_target_ipv4" in contract
    assert names.index("Reject conflicting Cloudflare DNS state") < names.index(
        "Create absent proxied Cloudflare DNS record"
    )
    assert names.index("Reject conflicting Cloudflare DNS state") < names.index(
        "Reconcile proxy fields on matching Cloudflare DNS record"
    )
    assert conflict["ansible.builtin.assert"]["fail_msg"]
    assert "method: DELETE" not in contract
    assert "method: PUT" not in contract


def test_reconciliation_creates_absent_patches_only_matching_and_reads_back():
    tasks = load_yaml(f"{ROLE}/tasks/reconcile.yml")
    create = task_named(tasks, "Create absent proxied Cloudflare DNS record")
    patch = task_named(tasks, "Reconcile proxy fields on matching Cloudflare DNS record")
    verify = task_named(tasks, "Read back exact Cloudflare DNS record")
    contract = read(f"{ROLE}/tasks/reconcile.yml")

    assert create["ansible.builtin.uri"]["method"] == "POST"
    assert create["ansible.builtin.uri"]["body"] == {
        "name": "{{ cloudflare_dns_record_name }}",
        "type": "A",
        "content": "{{ cloudflare_dns_record_target_ipv4 }}",
        "proxied": True,
        "ttl": 1,
    }
    assert patch["ansible.builtin.uri"]["method"] == "PATCH"
    assert patch["ansible.builtin.uri"]["body"] == {"proxied": True, "ttl": 1}
    assert "cloudflare_dns_record_existing[0].content == cloudflare_dns_record_target_ipv4" in patch[
        "when"
    ]
    assert verify["ansible.builtin.uri"]["method"] == "GET"
    assert "Verify reconciled Cloudflare DNS record" in contract
    assert contract.count("validate_certs: true") == 3
    assert contract.count("no_log: true") >= 3


def test_dedicated_playbook_and_env_example_use_the_existing_token_name():
    play = load_yaml("playbooks/cloudflare-dns-records.yml")[0]
    example = read(".env.example")

    assert play["hosts"] == "localhost"
    assert play["connection"] == "local"
    assert play["gather_facts"] is False
    assert play["roles"] == [
        {"role": "cloudflare_dns_record", "tags": ["cloudflare_dns_record"]}
    ]
    assert "CLOUDFLARE_API_TOKEN=\n" in example
    assert "CLOUDFLARE_TOKEN=" not in example
    assert "CLOUDFLARE_ACCOUNT_ID=" not in example
    inventory = read("inventories/example/group_vars/all.yml")
    assert 'cloudflare_dns_record_account_id: ""' in inventory
    assert 'cloudflare_dns_record_zone_id: ""' in inventory
    assert 'cloudflare_dns_record_target_ipv4: ""' in inventory
