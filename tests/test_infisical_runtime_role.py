import json
import subprocess
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def load_yaml(path: str):
    return yaml.safe_load(read(path))


def valid_vars() -> dict:
    return {
        "infisical_project_id": "fixture-project-id",
        "infisical_environment": "staging",
        "infisical_secret_contracts": {
            "proxmox": {
                "path": "/proxmox",
                "required_keys": ["PVE_HOST", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET"],
            },
            "minio": {
                "path": "/minio",
                "required_keys": [
                    "OBJECT_STORAGE_ACCESS_KEY",
                    "OBJECT_STORAGE_SECRET_KEY",
                ],
            },
        },
    }


def run_role(tmp_path: Path, extra_vars: dict) -> subprocess.CompletedProcess:
    playbook = tmp_path / "validate-infisical-runtime.yml"
    playbook.write_text(
        """---
- name: Validate Infisical runtime fixture
  hosts: localhost
  connection: local
  gather_facts: false
  roles:
    - infisical_runtime
  tasks:
    - name: Display redacted contract summary
      ansible.builtin.debug:
        var: infisical_runtime_contract_summary
""",
        encoding="utf-8",
    )
    return subprocess.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            str(playbook),
            "--extra-vars",
            json.dumps(extra_vars),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_accepts_path_associated_contracts_and_reports_only_counts(tmp_path):
    result = run_role(tmp_path, valid_vars())

    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert '"contract_count": 2' in output
    assert '"path_count": 2' in output
    assert '"required_key_count": 5' in output
    assert '"authentication": "universal-auth"' in output
    assert "PVE_HOST" not in output
    assert "PVE_TOKEN_ID" not in output
    assert "PVE_TOKEN_SECRET" not in output
    assert "OBJECT_STORAGE_ACCESS_KEY" not in output
    assert "OBJECT_STORAGE_SECRET_KEY" not in output
    assert '"proxmox"' not in output
    assert '"minio"' not in output
    assert "/proxmox" not in output
    assert "/minio" not in output


@pytest.mark.parametrize(
    "contracts",
    (
        {"proxmox": "/proxmox"},
        {"proxmox": {"required_keys": ["PVE_HOST"]}},
        {"proxmox": {"path": "/proxmox"}},
        {
            "proxmox": {
                "path": "/proxmox",
                "required_keys": ["PVE_HOST", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET"],
                "unexpected": True,
            }
        },
        {"proxmox": {"path": "/proxmox", "required_keys": []}},
        {
            "proxmox": {
                "path": "/proxmox",
                "required_keys": "PVE_HOST",
            }
        },
    ),
)
def test_rejects_malformed_path_associated_entries(tmp_path, contracts):
    variables = valid_vars()
    variables["infisical_secret_contracts"] = contracts

    result = run_role(tmp_path, variables)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "Each Infisical secret contract must contain exactly one absolute path" in output


def test_rejects_non_absolute_secret_paths(tmp_path):
    variables = valid_vars()
    variables["infisical_secret_contracts"]["proxmox"]["path"] = "proxmox"

    result = run_role(tmp_path, variables)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "Each Infisical secret contract must contain exactly one absolute path" in output


@pytest.mark.parametrize(
    "invalid_name",
    ("lowercase", "1_LEADING_DIGIT", "HAS-DASH", "", 123),
)
def test_rejects_invalid_required_environment_names(tmp_path, invalid_name):
    variables = valid_vars()
    variables["infisical_secret_contracts"]["proxmox"]["required_keys"] = [
        invalid_name
    ]

    result = run_role(tmp_path, variables)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "Required Infisical key names must be unique uppercase environment names" in output


def test_rejects_required_names_repeated_across_paths(tmp_path):
    variables = valid_vars()
    variables["infisical_secret_contracts"]["minio"]["required_keys"].append(
        "PVE_TOKEN_SECRET"
    )

    result = run_role(tmp_path, variables)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "Required Infisical key names must be unique uppercase environment names" in output


@pytest.mark.parametrize(
    "legacy_variable",
    ("infisical_token_env_var", "infisical_project_slug"),
)
def test_preserves_legacy_static_token_rejection(tmp_path, legacy_variable):
    variables = valid_vars()
    variables[legacy_variable] = "legacy-value"

    result = run_role(tmp_path, variables)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "Static token and project slug variables are no longer supported" in output


def test_defaults_and_public_example_expose_only_path_associated_contracts():
    defaults = load_yaml("roles/infisical_runtime/defaults/main.yml")
    example = load_yaml("inventories/example/group_vars/all.yml")

    assert set(defaults) == {
        "infisical_runtime_project_id",
        "infisical_runtime_environment",
        "infisical_runtime_api_url",
        "infisical_runtime_secret_contracts",
    }
    assert "infisical_secret_paths" not in example
    assert "infisical_required_keys" not in example
    assert example["infisical_secret_contracts"] == {
        "proxmox": {
            "path": "/proxmox",
            "required_keys": ["PVE_HOST", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET"],
        },
        "edge_proxy": {
            "path": "/edge-proxy",
            "required_keys": ["CLOUDFLARE_API_TOKEN"],
        },
        "minio": {
            "path": "/minio",
            "required_keys": [
                "OBJECT_STORAGE_ACCESS_KEY",
                "OBJECT_STORAGE_SECRET_KEY",
            ],
        },
    }


def test_public_proxmox_contract_uses_only_infrastructure_pve_credentials():
    example = load_yaml("inventories/example/group_vars/all.yml")

    assert example["infisical_secret_contracts"]["proxmox"] == {
        "path": "/proxmox",
        "required_keys": ["PVE_HOST", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET"],
    }


def test_role_documentation_defines_the_path_associated_redacted_contract():
    documentation = read("roles/infisical_runtime/README.md")

    for expected in (
        "infisical_secret_contracts",
        "path",
        "required_keys",
        "absolute",
        "unique uppercase environment-variable names",
        "counts only",
        "Universal Auth",
        "static-token",
        "PVE_HOST",
        "PVE_TOKEN_ID",
        "PVE_TOKEN_SECRET",
    ):
        assert expected in documentation
