import subprocess
from pathlib import Path

import jinja2
import yaml


ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "roles/docker_ingress_allowlist"


def read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def load_yaml(relative_path: str):
    return yaml.safe_load(read(relative_path))


def test_role_is_disabled_and_has_a_narrow_single_service_contract():
    defaults = load_yaml("roles/docker_ingress_allowlist/defaults/main.yml")

    assert defaults == {
        "docker_ingress_allowlist_enabled": False,
        "docker_ingress_allowlist_resource_kind": "lxc",
        "docker_ingress_allowlist_chain_name": "",
        "docker_ingress_allowlist_allowed_chain_names": [
            "PROXMOX-MCP-INGRESS",
            "AUTHENTIK-INGRESS",
        ],
        "docker_ingress_allowlist_source_ipv4": "",
        "docker_ingress_allowlist_port": 0,
        "docker_ingress_allowlist_iptables_path": "/usr/sbin/iptables",
        "docker_ingress_allowlist_script_path": "/usr/local/sbin/docker-ingress-allowlist",
        "docker_ingress_allowlist_unit_name": "docker-ingress-allowlist.service",
    }


def test_role_installs_only_iptables_and_validates_exact_values():
    tasks = load_yaml("roles/docker_ingress_allowlist/tasks/main.yml")
    contract = read("roles/docker_ingress_allowlist/tasks/main.yml")
    apt_tasks = [task for task in tasks if "ansible.builtin.apt" in task]

    assert len(apt_tasks) == 1
    assert apt_tasks[0]["ansible.builtin.apt"]["name"] == "iptables"
    assert "docker_ingress_allowlist_enabled is boolean" in contract
    assert "docker_ingress_allowlist_resource_kind == 'lxc'" in contract
    assert "docker_ingress_allowlist_chain_name in docker_ingress_allowlist_allowed_chain_names" in contract
    assert "docker_ingress_allowlist_port | int in [3100, 9000]" in contract
    assert "docker_ingress_allowlist_source_ipv4.split('.') | map('int') | max <= 255" in contract
    assert "docker_ingress_allowlist_source_ipv4.split('.') | map('int') | min >= 0" in contract


def test_systemd_requires_docker_and_stop_or_disable_does_not_remove_rules():
    unit = read("roles/docker_ingress_allowlist/templates/docker-ingress-allowlist.service.j2")
    tasks = read("roles/docker_ingress_allowlist/tasks/main.yml")

    assert "After=docker.service" in unit
    assert "Requires=docker.service" in unit
    assert "RemainAfterExit=yes" in unit
    assert "ExecStart={{ docker_ingress_allowlist_script_path }}" in unit
    assert "ExecStop" not in unit
    assert "state: stopped" not in tasks
    assert "enabled: false" not in tasks
    assert "state: absent" not in tasks
    assert "ansible.builtin.service_facts" in tasks
    assert "'docker.service' in ansible_facts.services" in tasks
    parsed = load_yaml("roles/docker_ingress_allowlist/tasks/main.yml")
    enable = next(task for task in parsed if task["name"] == "Enable persistent Docker ingress allowlist")
    start = next(task for task in parsed if task["name"] == "Reconcile Docker ingress when Docker is installed")
    assert "state" not in enable["ansible.builtin.systemd_service"]
    assert enable["ansible.builtin.systemd_service"]["enabled"] is True
    assert start["ansible.builtin.systemd_service"]["state"] == "started"
    assert start["when"] == "'docker.service' in ansible_facts.services"


def test_script_reconciles_only_its_chain_and_one_exact_docker_user_jump():
    script = read("roles/docker_ingress_allowlist/templates/docker-ingress-allowlist.sh.j2")

    assert 'iptables -F "$CHAIN"' in script
    assert 'iptables -F DOCKER-USER' not in script
    assert 'iptables -X' not in script
    assert 'iptables -P' not in script
    assert 'iptables -S DOCKER-USER' in script
    assert 'first_rule=$(iptables -S DOCKER-USER | sed -n \'2p\')' in script
    assert '"$first_rule" != "-A DOCKER-USER -j $CHAIN"' in script
    assert 'iptables -D DOCKER-USER -j "$CHAIN"' in script
    assert 'iptables -I DOCKER-USER 1 -j "$CHAIN"' in script
    assert '--ctstate ESTABLISHED,RELATED -j ACCEPT' in script
    assert '-s "$SOURCE/32" --dport "$PORT" -j ACCEPT' in script
    assert '--dport "$PORT" -j DROP' in script
    assert 'iptables -A "$CHAIN" -j RETURN' in script
    assert "iptables-save" not in script
    assert "iptables-restore" not in script


def test_rendered_script_is_idempotent_and_preserves_unrelated_rules(tmp_path: Path):
    fake = tmp_path / "iptables"
    state = tmp_path / "state"
    log = tmp_path / "mutations"
    fake.write_text(
        """#!/usr/bin/env python3
import os
import sys
from pathlib import Path

state_path = Path(os.environ["FAKE_IPTABLES_STATE"])
log_path = Path(os.environ["FAKE_IPTABLES_LOG"])
state = state_path.read_text().splitlines() if state_path.exists() else [
    "-N DOCKER-USER",
    "-N UNRELATED",
    "-A DOCKER-USER -j UNRELATED",
    "-A UNRELATED -s 203.0.113.8/32 -j ACCEPT",
]
args = sys.argv[1:]

def save():
    state_path.write_text("\\n".join(state) + "\\n")

def mutation():
    with log_path.open("a") as stream:
        stream.write(" ".join(args) + "\\n")

if args[:1] == ["-S"]:
    chain = args[1]
    print("\\n".join(line for line in state if line == f"-N {chain}" or line.startswith(f"-A {chain} ")))
    raise SystemExit(0 if any(line == f"-N {chain}" for line in state) else 1)
if args[:1] == ["-N"]:
    rule = f"-N {args[1]}"
    if rule in state:
        raise SystemExit(1)
    state.append(rule); mutation(); save(); raise SystemExit(0)
if args[:1] == ["-F"]:
    chain = args[1]
    state[:] = [line for line in state if not line.startswith(f"-A {chain} ")]
    mutation(); save(); raise SystemExit(0)
if args[:1] == ["-C"]:
    rule = "-A " + " ".join(args[1:])
    raise SystemExit(0 if rule in state else 1)
if args[:1] == ["-D"]:
    rule = "-A " + " ".join(args[1:])
    state.remove(rule); mutation(); save(); raise SystemExit(0)
if args[:1] == ["-I"]:
    chain, position, *rest = args[1:]
    rule = f"-A {chain} " + " ".join(rest)
    indexes = [i for i, line in enumerate(state) if line.startswith(f"-A {chain} ")]
    index = indexes[int(position) - 1] if len(indexes) >= int(position) else len(state)
    state.insert(index, rule); mutation(); save(); raise SystemExit(0)
if args[:1] == ["-A"]:
    state.append("-A " + " ".join(args[1:])); mutation(); save(); raise SystemExit(0)
raise SystemExit(2)
""",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    template = jinja2.Template(
        read("roles/docker_ingress_allowlist/templates/docker-ingress-allowlist.sh.j2")
    )
    script = tmp_path / "reconcile"
    script.write_text(
        template.render(
            docker_ingress_allowlist_chain_name="PROXMOX-MCP-INGRESS",
            docker_ingress_allowlist_source_ipv4="192.168.50.10",
            docker_ingress_allowlist_port=3100,
            docker_ingress_allowlist_iptables_path=str(fake),
        ),
        encoding="utf-8",
    )
    script.chmod(0o755)
    environment = {
        "FAKE_IPTABLES_STATE": str(state),
        "FAKE_IPTABLES_LOG": str(log),
    }

    first = subprocess.run([str(script)], env=environment, capture_output=True, text=True)
    assert first.returncode == 0, first.stderr
    first_state = state.read_text(encoding="utf-8")
    first_mutations = log.read_text(encoding="utf-8")

    second = subprocess.run([str(script)], env=environment, capture_output=True, text=True)
    assert second.returncode == 0, second.stderr
    assert state.read_text(encoding="utf-8") == first_state
    assert log.read_text(encoding="utf-8") == first_mutations
    assert "-A DOCKER-USER -j UNRELATED" in first_state
    assert "-A UNRELATED -s 203.0.113.8/32 -j ACCEPT" in first_state
    assert first_state.count("-A DOCKER-USER -j PROXMOX-MCP-INGRESS") == 1
    assert "-A PROXMOX-MCP-INGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" in first_state
    assert "-A PROXMOX-MCP-INGRESS -p tcp -s 192.168.50.10/32 --dport 3100 -j ACCEPT" in first_state
    assert "-A PROXMOX-MCP-INGRESS -p tcp --dport 3100 -j DROP" in first_state
    assert "-A PROXMOX-MCP-INGRESS -j RETURN" in first_state
