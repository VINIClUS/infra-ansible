import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "roles/tailscale_node"
AUTH_KEY = "tskey-auth-kFAKE1CNTRL-FAKESECRETVALUE0123456789"
NODE = "example-node"
CERT_DOMAIN = f"{NODE}.tailnet-example.ts.net"
TARGET = "http://127.0.0.1:4788"

NEEDS_LOGIN = {"BackendState": "NeedsLogin", "Self": {"DNSName": ""}}
RUNNING = {
    "BackendState": "Running",
    "Self": {"DNSName": f"{CERT_DOMAIN}.", "Online": True},
    "CertDomains": [CERT_DOMAIN],
}

FAKE_TAILSCALE = r"""#!/usr/bin/env python3
import json, os, sys

state_path = os.environ["FAKE_STATE"]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
args = sys.argv[1:]
stdin = sys.stdin.read() if args[:1] == ["up"] else ""
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps({"argv": args, "stdin": stdin}) + "\n")


def save():
    with open(state_path, "w", encoding="utf-8") as handle:
        json.dump(state, handle)


if args == ["status", "--json"] and state.get("status_failures", 0) > 0:
    state["status_failures"] -= 1
    save()
    print("failed to connect to local tailscaled", file=sys.stderr)
    sys.exit(1)
elif args == ["status", "--json"]:
    print(json.dumps(state["status"]))
elif args[:1] == ["up"]:
    if state.get("up_rc"):
        print("backend error: invalid key", file=sys.stderr)
        sys.exit(state["up_rc"])
    state["status"] = state["after_up"]
    save()
elif args[:1] == ["set"]:
    pass
elif args == ["serve", "status", "--json"]:
    print(json.dumps(state.get("serve")))
elif args[:3] == ["serve", "--bg", "--yes"] and len(args) == 5:
    port = args[3].removeprefix("--https=")
    host = state["status"]["Self"]["DNSName"].removesuffix(".")
    serve = state.get("serve") or {}
    serve.setdefault("TCP", {})[port] = {"HTTPS": True}
    serve.setdefault("Web", {})[f"{host}:{port}"] = {"Handlers": {"/": {"Proxy": args[4]}}}
    state["serve"] = serve
    save()
else:
    print(f"unexpected tailscale call {args}", file=sys.stderr)
    sys.exit(64)
"""


def load(relative: str):
    return yaml.safe_load((ROLE / relative).read_text(encoding="utf-8"))


def task_text() -> str:
    return "\n".join(path.read_text(encoding="utf-8") for path in sorted((ROLE / "tasks").glob("*.yml")))


class Lab:
    """Fake tailscale on PATH; its state and every call are kept in JSON files."""

    def __init__(self, tmp_path: Path, status: dict, serve=None, up_rc: int = 0, status_failures: int = 0):
        self.root = tmp_path
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        fake = self.bin / "tailscale"
        fake.write_text(FAKE_TAILSCALE, encoding="utf-8")
        fake.chmod(0o755)
        self.state_path = tmp_path / "state.json"
        self.log = tmp_path / "calls.log"
        self.log.touch()
        state = {
            "status": status,
            "after_up": RUNNING,
            "serve": serve,
            "up_rc": up_rc,
            "status_failures": status_failures,
        }
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def calls(self) -> list[dict]:
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def argvs(self) -> list[list[str]]:
        return [call["argv"] for call in self.calls()]

    def state(self) -> dict:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def run(self, tasks: str, auth_key: str | None = AUTH_KEY, **variables):
        playbook = self.root / "play.yml"
        playbook.write_text(f"---\n- hosts: all\n  gather_facts: false\n  tasks:\n{tasks}", encoding="utf-8")
        extra = {
            "tailscale_node_enabled": True,
            "tailscale_node_hostname": NODE,
            "ansible_python_interpreter": sys.executable,
            **variables,
        }
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "ANSIBLE_ROLES_PATH": str(ROOT / "roles"),
            "ANSIBLE_LOCAL_TEMP": str(self.root / "ans-local"),
            "ANSIBLE_REMOTE_TEMP": str(self.root / "ans-remote"),
            "ANSIBLE_PIPELINING": "1",
            "ANSIBLE_HOME": str(self.root / "ans-home"),
            "FAKE_STATE": str(self.state_path),
            "FAKE_LOG": str(self.log),
        }
        env.pop("TAILSCALE_AUTHKEY", None)
        if auth_key is not None:
            env["TAILSCALE_AUTHKEY"] = auth_key
        command = ["ansible-playbook", "-vvvv", "-i", "localhost,", "-c", "local", str(playbook)]
        command += ["-e", json.dumps(extra)]
        return subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, check=False)

    def join_and_serve(self, **kwargs):
        tasks = (
            "    - ansible.builtin.include_role: {name: tailscale_node, tasks_from: join.yml}\n"
            "    - ansible.builtin.include_role: {name: tailscale_node, tasks_from: serve.yml}\n"
            "    - ansible.builtin.debug: {msg: 'SERVE_URL={{ tailscale_node_serve_url }}'}\n"
        )
        return self.run(tasks, **kwargs)


def out(result) -> str:
    return result.stdout + result.stderr


def test_disabled_by_default_and_no_auth_key_variable():
    defaults = load("defaults/main.yml")
    assert defaults["tailscale_node_enabled"] is False
    assert defaults["tailscale_node_hostname"] == ""
    assert defaults["tailscale_node_serve_target"] == TARGET
    assert defaults["tailscale_node_serve_https_port"] == 443
    assert not any("auth" in name for name in defaults)
    main = load("tasks/main.yml")
    assert main[0]["ansible.builtin.assert"]["that"] == "tailscale_node_enabled is boolean"
    assert main[1]["ansible.builtin.meta"] == "end_role"


def test_never_enables_ssh_routes_exit_node_or_host_dns():
    text = task_text()
    assert "--accept-dns=false" in text
    assert "--ssh=false" in text
    assert "--advertise-exit-node=false" in text
    assert "--advertise-routes=\n" in text
    for forbidden in ("--ssh\n", "--ssh=true", "--accept-routes", "--exit-node=", "funnel", "--reset"):
        assert forbidden not in text


def test_auth_key_only_from_environment_on_stdin_with_no_log():
    join = load("tasks/join.yml")
    block = next(task for task in join if "block" in task)["block"]
    up = next(task for task in block if "ansible.builtin.command" in task)
    assert up["no_log"] is True
    assert "--auth-key=file:/dev/stdin" in up["ansible.builtin.command"]["argv"]
    assert up["ansible.builtin.command"]["stdin"] == "{{ lookup('ansible.builtin.env', 'TAILSCALE_AUTHKEY') }}"
    assert not any("TAILSCALE_AUTHKEY" in arg for arg in up["ansible.builtin.command"]["argv"])
    presence = next(task for task in block if "ansible.builtin.set_fact" in task)
    assert presence["no_log"] is True
    assert task_text().count("TAILSCALE_AUTHKEY") == 3


def test_disabled_role_makes_no_tailscale_call(tmp_path):
    lab = Lab(tmp_path, NEEDS_LOGIN)
    result = lab.run("    - ansible.builtin.import_role: {name: tailscale_node}\n", tailscale_node_enabled=False)
    assert result.returncode == 0, out(result)
    assert lab.calls() == []


@pytest.mark.parametrize(
    "variable, value",
    [
        ("tailscale_node_hostname", ""),
        ("tailscale_node_hostname", "Bad_Name"),
        ("tailscale_node_serve_target", "http://0.0.0.0:4788"),
        ("tailscale_node_serve_target", "https://127.0.0.1:4788"),
        ("tailscale_node_serve_https_port", 0),
        ("tailscale_node_enabled", "yes"),
    ],
)
def test_contract_refuses_bad_inputs_before_any_change(tmp_path, variable, value):
    lab = Lab(tmp_path, NEEDS_LOGIN)
    facts = {"distribution": "Ubuntu", "distribution_release": "resolute"}
    result = lab.run(
        "    - ansible.builtin.import_role: {name: tailscale_node}\n", ansible_facts=facts, **{variable: value}
    )
    assert result.returncode != 0
    assert "tailscale_node" in out(result)
    assert lab.calls() == []


def test_first_join_feeds_key_on_stdin_and_serves_https(tmp_path):
    lab = Lab(tmp_path, NEEDS_LOGIN)
    result = lab.join_and_serve()
    assert result.returncode == 0, out(result)
    assert AUTH_KEY not in out(result)
    up = [call for call in lab.calls() if call["argv"][0] == "up"]
    assert len(up) == 1
    assert up[0]["stdin"] == AUTH_KEY
    assert up[0]["argv"] == [
        "up",
        "--auth-key=file:/dev/stdin",
        f"--hostname={NODE}",
        "--accept-dns=false",
        "--timeout=120s",
    ]
    assert ["serve", "--bg", "--yes", "--https=443", TARGET] in lab.argvs()
    assert lab.state()["serve"]["Web"][f"{CERT_DOMAIN}:443"]["Handlers"]["/"]["Proxy"] == TARGET
    assert f"SERVE_URL=https://{CERT_DOMAIN}" in result.stdout
    assert f"SERVE_URL=https://{CERT_DOMAIN}:" not in result.stdout


def test_waits_for_a_freshly_started_tailscaled(tmp_path):
    lab = Lab(tmp_path, NEEDS_LOGIN, status_failures=2)
    result = lab.join_and_serve()
    assert result.returncode == 0, out(result)
    assert lab.argvs()[:3] == [["status", "--json"]] * 3
    assert sum(argv[0] == "up" for argv in lab.argvs()) == 1


def test_rerun_is_idempotent_and_needs_no_key(tmp_path):
    serve = {
        "TCP": {"443": {"HTTPS": True}},
        "Web": {f"{CERT_DOMAIN}:443": {"Handlers": {"/": {"Proxy": TARGET}}}},
    }
    lab = Lab(tmp_path, RUNNING, serve=serve)
    result = lab.join_and_serve(auth_key=None)
    assert result.returncode == 0, out(result)
    assert not any(argv[0] == "up" for argv in lab.argvs())
    assert not any(argv[:2] == ["serve", "--bg"] for argv in lab.argvs())
    assert "changed=0" in result.stdout


def test_running_node_with_other_serve_config_is_reconciled(tmp_path):
    serve = {
        "TCP": {"443": {"HTTPS": True}},
        "Web": {f"{CERT_DOMAIN}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9999"}}}},
    }
    lab = Lab(tmp_path, RUNNING, serve=serve)
    result = lab.join_and_serve(auth_key=None)
    assert result.returncode == 0, out(result)
    assert ["serve", "--bg", "--yes", "--https=443", TARGET] in lab.argvs()


def test_alternate_https_port_is_part_of_the_url(tmp_path):
    lab = Lab(tmp_path, RUNNING)
    result = lab.join_and_serve(auth_key=None, tailscale_node_serve_https_port=8443)
    assert result.returncode == 0, out(result)
    assert ["serve", "--bg", "--yes", "--https=8443", TARGET] in lab.argvs()
    assert f"SERVE_URL=https://{CERT_DOMAIN}:8443" in result.stdout


@pytest.mark.parametrize("auth_key", [None, "", "tskey-client-kNOTONEOFF-secret"])
def test_first_join_requires_a_one_off_auth_key(tmp_path, auth_key):
    lab = Lab(tmp_path, NEEDS_LOGIN)
    result = lab.join_and_serve(auth_key=auth_key)
    assert result.returncode != 0
    assert "TAILSCALE_AUTHKEY" in out(result)
    assert not any(argv[0] == "up" for argv in lab.argvs())


def test_failed_join_reports_stderr_without_the_key(tmp_path):
    lab = Lab(tmp_path, NEEDS_LOGIN, up_rc=1)
    result = lab.join_and_serve()
    assert result.returncode != 0
    assert "invalid key" in out(result)
    assert AUTH_KEY not in out(result)


def test_renamed_machine_fails_closed(tmp_path):
    renamed = {**RUNNING, "Self": {"DNSName": f"{NODE}-1.tailnet-example.ts.net."}}
    lab = Lab(tmp_path, renamed)
    result = lab.join_and_serve(auth_key=None)
    assert result.returncode != 0
    assert "Rename or remove" in out(result)
    assert not any(argv[0] == "serve" for argv in lab.argvs())


def test_certificate_for_another_name_fails_before_serving(tmp_path):
    other = {**RUNNING, "CertDomains": ["other-node.tailnet-example.ts.net"]}
    lab = Lab(tmp_path, other)
    result = lab.join_and_serve(auth_key=None)
    assert result.returncode != 0
    assert f"no certificate domain for {CERT_DOMAIN}" in out(result)
    assert not any(argv[0] == "serve" for argv in lab.argvs())


def test_serve_command_is_bounded_in_time():
    serve = load("tasks/serve.yml")
    command = next(task for task in serve if "--bg" in task.get("ansible.builtin.command", {}).get("argv", []))
    assert command["timeout"] == 120


def test_missing_https_certificates_fail_before_serving(tmp_path):
    no_https = {key: value for key, value in RUNNING.items() if key != "CertDomains"}
    lab = Lab(tmp_path, no_https)
    result = lab.join_and_serve(auth_key=None)
    assert result.returncode != 0
    assert "HTTPS" in out(result)
    assert not any(argv[0] == "serve" for argv in lab.argvs())


def test_apt_source_is_one_line_ending_in_a_real_newline(tmp_path):
    install = load("tasks/install.yml")
    wanted = [task for task in install if "ansible.builtin.set_fact" in task or "ansible.builtin.copy" in task]
    assert len(wanted) == 3
    for task in wanted:
        task.pop("register", None)
        if "ansible.builtin.copy" in task:
            task["ansible.builtin.copy"].pop("owner")
            task["ansible.builtin.copy"].pop("group")
    tasks_file = tmp_path / "source.yml"
    tasks_file.write_text(yaml.safe_dump(wanted, sort_keys=False), encoding="utf-8")
    dest = tmp_path / "tailscale.list"
    facts = {"distribution": "Ubuntu", "distribution_release": "resolute"}
    lab = Lab(tmp_path, NEEDS_LOGIN)
    result = lab.run(
        f"    - ansible.builtin.include_tasks: {tasks_file}\n",
        auth_key=None,
        ansible_facts=facts,
        tailscale_node_source_path=str(dest),
        tailscale_node_keyring_path="/usr/share/keyrings/tailscale-archive-keyring.gpg",
        tailscale_node_apt_channel="stable",
    )
    assert result.returncode == 0, out(result)
    assert dest.read_bytes() == (
        b"deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] "
        b"https://pkgs.tailscale.com/stable/ubuntu resolute main\n"
    )
