import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "roles/executor_service"
PLAYBOOK = ROOT / "playbooks/executor.yml"
DIGEST = "sha256:" + "a" * 64
IMAGE = f"ghcr.io/usefulsoftwareco/executor-selfhost:1.6.11@{DIGEST}"
BASE_URL = "https://example-node.tailnet-example.ts.net"

FAKE_DOCKER = r"""#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\n")
sys.exit(0)
"""


def load(relative: str):
    return yaml.safe_load((ROLE / relative).read_text(encoding="utf-8"))


def out(result) -> str:
    return result.stdout + result.stderr


STUB_COMPOSE_MODULE = """#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule

AnsibleModule(argument_spec={}, bypass_checks=True).fail_json(msg="stub docker_compose_v2 must never run")
"""


def stub_collections(tmp_path: Path) -> Path:
    """A community.docker stand-in so the role parses where the collection is absent (CI)."""
    root = tmp_path / "collections"
    modules = root / "ansible_collections/community/docker/plugins/modules"
    modules.mkdir(parents=True, exist_ok=True)
    (modules / "docker_compose_v2.py").write_text(STUB_COMPOSE_MODULE, encoding="utf-8")
    return root


def ansible_env(tmp_path: Path, extra_path: Path | None = None) -> dict:
    path = f"{extra_path}:{os.environ['PATH']}" if extra_path else os.environ["PATH"]
    return {
        **os.environ,
        "PATH": path,
        "ANSIBLE_COLLECTIONS_PATH": str(stub_collections(tmp_path)),
        "ANSIBLE_ROLES_PATH": str(ROOT / "roles"),
        "ANSIBLE_LOCAL_TEMP": str(tmp_path / "ans-local"),
        "ANSIBLE_REMOTE_TEMP": str(tmp_path / "ans-remote"),
        "ANSIBLE_HOME": str(tmp_path / "ans-home"),
    }


def render_compose(tmp_path: Path, **overrides) -> dict:
    """Render the real template through Ansible with the role defaults."""
    dest = tmp_path / "compose.yml"
    playbook = tmp_path / "render.yml"
    playbook.write_text(
        f"""---
- hosts: all
  gather_facts: false
  vars_files:
    - {ROLE / "defaults/main.yml"}
  tasks:
    - ansible.builtin.template:
        src: {ROLE / "templates/compose.yml.j2"}
        dest: {dest}
        mode: "0644"
""",
        encoding="utf-8",
    )
    variables = {
        "executor_service_image": IMAGE,
        "executor_service_web_base_url": BASE_URL,
        "ansible_python_interpreter": sys.executable,
        **overrides,
    }
    command = ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook), "-e", json.dumps(variables)]
    result = subprocess.run(command, cwd=ROOT, env=ansible_env(tmp_path), capture_output=True, text=True, check=False)
    assert result.returncode == 0, out(result)
    return yaml.safe_load(dest.read_text(encoding="utf-8"))


def run_role(tmp_path: Path, **variables):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text(FAKE_DOCKER, encoding="utf-8")
    fake.chmod(0o755)
    log = tmp_path / "docker.log"
    log.touch()
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        "---\n- hosts: all\n  gather_facts: false\n  tasks:\n"
        "    - ansible.builtin.import_role: {name: executor_service}\n",
        encoding="utf-8",
    )
    extra = {
        "executor_service_enabled": True,
        "executor_service_image": IMAGE,
        "executor_service_web_base_url": BASE_URL,
        "executor_service_project_dir": str(tmp_path / "opt/executor"),
        "executor_service_data_dir": str(tmp_path / "srv/executor/data"),
        "ansible_python_interpreter": sys.executable,
        **variables,
    }
    command = ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook), "-e", json.dumps(extra)]
    env = {**ansible_env(tmp_path, bin_dir), "FAKE_LOG": str(log)}
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, check=False)
    return result, log.read_text(encoding="utf-8").splitlines()


def test_disabled_by_default_with_required_inputs_empty():
    defaults = load("defaults/main.yml")
    assert defaults["executor_service_enabled"] is False
    assert defaults["executor_service_image"] == ""
    assert defaults["executor_service_web_base_url"] == ""
    assert defaults["executor_service_port"] == 4788
    assert defaults["executor_service_uid"] == 65532
    assert defaults["executor_service_gid"] == 65532
    main = load("tasks/main.yml")
    assert main[0]["ansible.builtin.assert"]["that"] == "executor_service_enabled is boolean"
    assert main[1]["ansible.builtin.meta"] == "end_role"


def test_compose_is_loopback_only_hardened_and_isolated(tmp_path):
    compose = render_compose(tmp_path)
    assert compose["name"] == "executor"
    assert list(compose["services"]) == ["executor"]
    service = compose["services"]["executor"]
    assert service["image"] == IMAGE
    assert service["ports"] == ["127.0.0.1:4788:4788"]
    assert service["user"] == "65532:65532"
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["pids_limit"] == 256
    assert service["mem_limit"] == "1g"
    assert service["restart"] == "unless-stopped"
    assert service["networks"] == ["executor"]
    assert compose["networks"] == {"executor": {"name": "executor", "driver": "bridge"}}
    assert service["volumes"] == [{"type": "bind", "source": "/srv/executor/data", "target": "/data"}]
    for forbidden in ("privileged", "network_mode", "pid", "ipc", "cap_add", "devices", "extra_hosts"):
        assert forbidden not in service


def test_compose_environment_keeps_sandbox_off_the_local_network(tmp_path):
    environment = render_compose(tmp_path)["services"]["executor"]["environment"]
    assert environment == {"EXECUTOR_WEB_BASE_URL": BASE_URL, "EXECUTOR_ALLOW_LOCAL_NETWORK": "false"}
    template = (ROLE / "templates/compose.yml.j2").read_text(encoding="utf-8")
    for absent in ("EXECUTOR_ALLOW_STDIO_MCP", "BETTER_AUTH_SECRET", "EXECUTOR_SECRET_KEY", "BOOTSTRAP_ADMIN"):
        assert absent not in template


def test_compose_follows_port_and_url_overrides(tmp_path):
    compose = render_compose(
        tmp_path, executor_service_port=14788, executor_service_web_base_url=f"{BASE_URL}:8443"
    )
    service = compose["services"]["executor"]
    assert service["ports"] == ["127.0.0.1:14788:4788"]
    assert service["environment"]["EXECUTOR_WEB_BASE_URL"] == f"{BASE_URL}:8443"


def compose_plugin_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(["docker", "compose", "version"], capture_output=True, check=False)
    return probe.returncode == 0


@pytest.mark.skipif(not compose_plugin_available(), reason="docker compose plugin not installed")
def test_compose_file_is_valid_for_docker_compose(tmp_path):
    render_compose(tmp_path)
    result = subprocess.run(
        ["docker", "compose", "-f", str(tmp_path / "compose.yml"), "config", "--quiet"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_disabled_role_never_calls_docker(tmp_path):
    result, calls = run_role(tmp_path, executor_service_enabled=False)
    assert result.returncode == 0, out(result)
    assert calls == []
    assert not (tmp_path / "opt").exists()


@pytest.mark.parametrize(
    "variable, value",
    [
        ("executor_service_image", "ghcr.io/usefulsoftwareco/executor-selfhost:latest"),
        ("executor_service_image", f"ghcr.io/usefulsoftwareco/executor-selfhost@{DIGEST}"),
        ("executor_service_image", ""),
        ("executor_service_web_base_url", "http://example-node.tailnet-example.ts.net"),
        ("executor_service_web_base_url", f"{BASE_URL}/"),
        ("executor_service_web_base_url", ""),
        ("executor_service_port", 80),
        ("executor_service_data_dir", "/data"),
        ("executor_service_data_dir", "relative/data"),
        ("executor_service_project_dir", "/opt/executor/../etc"),
        ("executor_service_uid", 0),
        ("executor_service_enabled", "yes"),
    ],
)
def test_contract_refuses_bad_inputs_before_any_change(tmp_path, variable, value):
    result, calls = run_role(tmp_path, **{variable: value})
    assert result.returncode != 0
    assert "executor_service" in out(result)
    assert calls == []
    assert not (tmp_path / "opt").exists()


def test_tasks_wait_for_health_and_never_delete():
    text = (ROLE / "tasks/main.yml").read_text(encoding="utf-8")
    assert "community.docker.docker_compose_v2" in text
    assert "wait: true" in text
    assert "/api/health" in text
    assert "state: absent" not in text
    assert "remove_orphans" not in text
    assert "pull: always" not in text


def personal_inventory(tmp_path: Path, hosts: list[str]) -> Path:
    inventory = tmp_path / "hosts.ini"
    lines = ["[personal_platform]"] + [f"{host} ansible_connection=local" for host in hosts]
    inventory.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return inventory


def run_playbook(tmp_path: Path, hosts: list[str], *args: str):
    command = ["ansible-playbook", "-i", str(personal_inventory(tmp_path, hosts)), str(PLAYBOOK)]
    command += ["-e", "ansible_become=false", "-e", f"ansible_python_interpreter={sys.executable}", *args]
    return subprocess.run(command, cwd=ROOT, env=ansible_env(tmp_path), capture_output=True, text=True, check=False)


@pytest.mark.parametrize(
    "hosts, args",
    [
        (["one", "two"], ()),
        (["one", "two"], ("--limit", "one,two")),
        (["one"], ()),
        (["one"], ("--limit", "one", "--check")),
    ],
)
def test_playbook_refuses_without_exact_limit_or_with_check(tmp_path, hosts, args):
    result = run_playbook(tmp_path, hosts, *args)
    assert result.returncode != 0
    assert "--limit" in out(result)
    assert "tailscale_node :" not in result.stdout


def test_playbook_is_inert_when_both_roles_are_disabled(tmp_path):
    result = run_playbook(tmp_path, ["one"], "--limit", "one")
    assert result.returncode == 0, out(result)


def test_playbook_orders_roles_and_checks_the_served_origin():
    play = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))[0]
    assert play["hosts"] == "personal_platform"
    assert play["vars"]["ansible_pipelining"] is True
    tasks = play["tasks"]
    assert tasks[0]["ansible.builtin.import_role"]["name"] == "tailscale_node"
    assert tasks[1]["ansible.builtin.assert"]["that"] == "executor_service_web_base_url == tailscale_node_serve_url"
    assert tasks[2]["ansible.builtin.import_role"]["name"] == "executor_service"


def test_playbook_stays_out_of_the_deploy_boundary_and_workflows():
    assert "executor.yml" not in (ROOT / "tools/deploy/infra_ansible_deploy.py").read_text(encoding="utf-8")
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        text = workflow.read_text(encoding="utf-8")
        assert "playbooks/executor.yml" not in text
        assert "executor_service" not in text
        assert "tailscale_node" not in text
