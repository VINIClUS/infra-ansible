import configparser
import json
import os
import re
import stat
import subprocess
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from tools.deploy import infra_ansible_deploy as deploy


ROOT = Path(__file__).resolve().parents[1]
SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "f" * 40
INVENTORY_SHA = "e" * 40


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_accepts_only_clean_current_main_sha():
    deploy.validate_request(SHA, SHA, SHA, False)


@pytest.mark.parametrize(
    ("requested", "main", "checkout", "dirty"),
    [
        ("main", SHA, SHA, False),
        (SHA.upper(), SHA, SHA, False),
        (SHA, OTHER_SHA, SHA, False),
        (SHA, SHA, OTHER_SHA, False),
        (SHA, SHA, SHA, True),
    ],
)
def test_rejects_untrusted_request(requested, main, checkout, dirty):
    with pytest.raises(ValueError):
        deploy.validate_request(requested, main, checkout, dirty)


@pytest.mark.parametrize(
    "arguments",
    [
        ["main", INVENTORY_SHA],
        [SHA],
        [SHA, "origin/main"],
        [SHA, "main"],
        [SHA, INVENTORY_SHA.upper()],
        [SHA, INVENTORY_SHA[:39]],
        [SHA, INVENTORY_SHA, "--inventory", "/tmp/hosts.yml"],
        [SHA, INVENTORY_SHA, "--limit", "all"],
        [SHA, INVENTORY_SHA, "--tags", "all"],
        [SHA, INVENTORY_SHA, "unexpected"],
        [SHA, INVENTORY_SHA, OTHER_SHA],
        # sudo matches the arguments as one space-joined string, so it lets this
        # single argument through; the boundary must still refuse it.
        [f"{SHA} {INVENTORY_SHA}"],
        [],
    ],
)
def test_cli_rejects_alternate_execution_inputs_and_unexpected_arguments(arguments):
    with pytest.raises(SystemExit):
        deploy.parse_args(arguments)


def test_cli_accepts_exactly_the_public_and_inventory_shas():
    arguments = deploy.parse_args([SHA, INVENTORY_SHA])

    assert arguments.requested_sha == SHA
    assert arguments.inventory_sha == INVENTORY_SHA


@pytest.mark.parametrize(
    ("requested", "inventory"),
    [("main", INVENTORY_SHA), (SHA, "origin/main"), (SHA, INVENTORY_SHA.upper())],
)
def test_invalid_sha_is_rejected_before_lock_or_network(monkeypatch, requested, inventory):
    def forbidden_lock(*_args, **_kwargs):
        raise AssertionError("lock must not be attempted")

    def forbidden_network(*_args, **_kwargs):
        raise AssertionError("network must not be attempted")

    monkeypatch.setattr(deploy, "deployment_lock", forbidden_lock)
    with pytest.raises(ValueError, match="40 lowercase hex"):
        deploy.deploy_requested_sha(
            requested, inventory, open_url=forbidden_network, base_env={}
        )


def test_public_main_response_requires_an_exact_sha():
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return b'{"object": {"sha": "not-a-sha"}}'

    with pytest.raises(ValueError):
        deploy.fetch_public_main_sha(lambda *_args, **_kwargs: Response())


def test_malformed_sha_is_rejected_before_any_git_subprocess():
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    with pytest.raises(ValueError):
        deploy.prepare_public_checkout("main", fake_run, {"PATH": "/usr/bin"})

    assert calls == []


def test_main_ref_request_ignores_inherited_proxy_ca_and_path(monkeypatch):
    inherited = {
        "PATH": "/tmp/runner-bin",
        "HTTP_PROXY": "http://runner-proxy.invalid",
        "https_proxy": "http://runner-proxy.invalid",
        "ALL_PROXY": "socks5://runner-proxy.invalid",
        "NO_PROXY": "github.com",
        "SSL_CERT_FILE": "/tmp/runner-ca.pem",
        "SSL_CERT_DIR": "/tmp/runner-certs",
        "REQUESTS_CA_BUNDLE": "/tmp/runner-requests.pem",
        "CURL_CA_BUNDLE": "/tmp/runner-curl.pem",
    }
    observed = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return ('{"object": {"sha": "' + SHA + '"}}').encode()

    def open_url(_request, **_kwargs):
        observed.update(inherited)
        return Response()

    @contextmanager
    def unlocked(*_args, **_kwargs):
        yield

    monkeypatch.setattr(deploy, "deployment_lock", unlocked)
    monkeypatch.setattr(
        deploy,
        "prepare_public_checkout",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("stop")),
    )

    with pytest.raises(RuntimeError, match="stop"):
        deploy.deploy_requested_sha(
            SHA, INVENTORY_SHA, open_url=open_url, base_env=inherited
        )

    assert observed["PATH"] == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
    for variable in (
        "HTTP_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ):
        assert variable not in observed


def test_github_opener_uses_no_proxy_and_explicit_system_ca(monkeypatch):
    captured = {}
    sentinel_context = object()
    sentinel_opener = object()

    def fake_context(*, cafile):
        captured["cafile"] = cafile
        return sentinel_context

    def fake_build_opener(*handlers):
        captured["handlers"] = handlers
        return sentinel_opener

    monkeypatch.setattr(deploy.ssl, "create_default_context", fake_context)
    monkeypatch.setattr(deploy.urllib.request, "build_opener", fake_build_opener)

    assert deploy.build_github_opener() is sentinel_opener
    assert captured["cafile"] == "/etc/ssl/certs/ca-certificates.crt"
    proxy_handler, https_handler = captured["handlers"]
    assert proxy_handler.proxies == {}
    assert https_handler._context is sentinel_context


@pytest.mark.parametrize(
    ("mode", "uid", "message"),
    [
        (stat.S_IFIFO | 0o600, 0, "regular file"),
        (stat.S_IFREG | 0o600, 1234, "owned by root"),
        (stat.S_IFREG | 0o640, 0, "mode 0600"),
    ],
)
def test_lock_metadata_rejects_unsafe_type_owner_and_mode(mode, uid, message):
    metadata = SimpleNamespace(st_mode=mode, st_uid=uid)
    with pytest.raises(PermissionError, match=message):
        deploy.validate_lock_metadata(metadata)


def test_lock_rejects_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_text("", encoding="utf-8")
    target.chmod(0o600)
    lock = tmp_path / "deploy.lock"
    lock.symlink_to(target)

    with pytest.raises(OSError):
        with deploy.deployment_lock(str(lock), expected_uid=os.getuid()):
            pass


def test_lock_creates_missing_private_runtime_directory(tmp_path):
    runtime = tmp_path / "runtime"
    lock = runtime / "deploy.lock"

    with deploy.deployment_lock(str(lock), expected_uid=os.getuid()):
        assert runtime.is_dir()
        assert stat.S_IMODE(runtime.stat().st_mode) == 0o700
        assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_lock_serializes_concurrent_callers(tmp_path):
    lock = tmp_path / "deploy.lock"
    entered = threading.Event()
    finished = threading.Event()

    def contender():
        with deploy.deployment_lock(str(lock), expected_uid=os.getuid()):
            entered.set()
        finished.set()

    with deploy.deployment_lock(str(lock), expected_uid=os.getuid()):
        thread = threading.Thread(target=contender)
        thread.start()
        assert not entered.wait(0.1)

    thread.join(timeout=1)
    assert entered.is_set()
    assert finished.is_set()


def test_playbook_commands_are_fixed_and_secret_free():
    for run_spec in (*deploy.FIXED_RUNS, deploy.FIXED_ROLLBACK):
        command, child_env = deploy.build_playbook_invocation(
            run_spec,
            SHA,
            INVENTORY_SHA,
            base_env={
                "PATH": "/tmp/runner-controlled",
                "ANSIBLE_CONFIG": "/tmp/runner-ansible.cfg",
                "https_proxy": "http://runner-proxy.invalid",
                "SSL_CERT_FILE": "/tmp/runner-ca.pem",
            },
            vault_password_file="/etc/infra-ansible-deploy/vault-pass",
        )
        assert deploy.FIXED_INVENTORY in command
        assert run_spec.playbook in command
        assert command[command.index("--limit") + 1] == run_spec.limit
        assert command[command.index("--tags") + 1] == run_spec.tags
        assert command[command.index("--vault-password-file") + 1] == (
            "/etc/infra-ansible-deploy/vault-pass"
        )
        assert "ansible-playbook" in command
        assert child_env["PATH"] == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
        assert "ANSIBLE_CONFIG" not in child_env
        assert "https_proxy" not in child_env
        assert "SSL_CERT_FILE" not in child_env


def test_run_is_rejected_outside_the_fixed_allowlist():
    rogue = deploy.RunSpec("playbooks/site.yml", "all", "all")
    with pytest.raises(ValueError, match="fixed deployment allowlist"):
        deploy.build_playbook_invocation(
            rogue, SHA, INVENTORY_SHA, base_env={"PATH": "/usr/bin"}
        )


def test_external_health_secrets_are_allowlisted_and_only_enter_child_env(
    tmp_path,
):
    decrypted_yaml = (
        "vault_cloudflare_access_client_id: health-client-id\n"
        "vault_cloudflare_access_client_secret: health-client-secret\n"
        "vault_unrelated_secret: must-not-be-forwarded\n"
    )
    calls = []
    results = iter(
        [
            subprocess.CompletedProcess([], 0, stdout=decrypted_yaml, stderr=""),
            subprocess.CompletedProcess([], 0, stdout="", stderr=""),
        ]
    )

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return next(results)

    deploy.run_external_health_check(
        fake_run,
        {"PATH": "/usr/bin"},
        vault_password_file="/etc/infra-ansible-deploy/vault-pass",
    )

    assert calls[0][0] == [
        "ansible-vault",
        "view",
        "--vault-password-file",
        "/etc/infra-ansible-deploy/vault-pass",
        deploy.HEALTH_VAULT_FILE,
    ]
    for command, _kwargs in calls:
        assert "health-client-secret" not in command
    health_env = calls[-1][1]["env"]
    assert health_env["CLOUDFLARE_ACCESS_CLIENT_ID"] == "health-client-id"
    assert health_env["CLOUDFLARE_ACCESS_CLIENT_SECRET"] == "health-client-secret"
    assert "vault_unrelated_secret" not in health_env
    assert "UNRELATED" not in health_env
    health_program = calls[-1][0][2]
    assert '"User-Agent": "infra-ansible-deploy/1"' in health_program


INVENTORY_MAIN_COMMAND = [
    "git", "-C", deploy.INVENTORY_REPO_ROOT,
    "rev-parse", "--verify", "refs/remotes/origin/main^{commit}",
]
INVENTORY_CHECKOUT_COMMAND = [
    "git", "-C", deploy.INVENTORY_REPO_ROOT, "checkout", "--detach", INVENTORY_SHA,
]


def fake_inventory_git(calls, *, main=INVENTORY_SHA, head=INVENTORY_SHA, status=""):
    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if command == INVENTORY_MAIN_COMMAND:
            stdout = main
        elif command[3:] == ["rev-parse", "HEAD"]:
            stdout = head
        elif command[3:] == ["status", "--porcelain"]:
            stdout = status
        elif command[0] == "ansible-inventory":
            stdout = "{}"
        else:
            stdout = ""
        return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")

    return fake_run


def test_inventory_request_accepts_only_a_clean_checkout_of_current_main():
    deploy.validate_inventory_request(INVENTORY_SHA, INVENTORY_SHA, INVENTORY_SHA, False)


@pytest.mark.parametrize(
    ("requested", "main", "checkout", "dirty", "message"),
    [
        ("origin/main", INVENTORY_SHA, INVENTORY_SHA, False, "40 lowercase hex"),
        (INVENTORY_SHA, "origin/main", INVENTORY_SHA, False, "inventory main"),
        (INVENTORY_SHA, INVENTORY_SHA, "", False, "exact SHA"),
        (INVENTORY_SHA, OTHER_SHA, INVENTORY_SHA, False, "not the current inventory main"),
        (INVENTORY_SHA, INVENTORY_SHA, OTHER_SHA, False, "does not match"),
        (INVENTORY_SHA, INVENTORY_SHA, INVENTORY_SHA, True, "dirty"),
    ],
)
def test_inventory_request_rejects_untrusted_state(requested, main, checkout, dirty, message):
    with pytest.raises(ValueError, match=message):
        deploy.validate_inventory_request(requested, main, checkout, dirty)


def test_malformed_inventory_sha_is_rejected_before_any_git_subprocess():
    calls = []

    with pytest.raises(ValueError, match="40 lowercase hex"):
        deploy.prepare_private_inventory("origin/main", fake_inventory_git(calls), {})

    assert calls == []


def test_inventory_behind_or_ahead_of_main_is_refused_before_checkout():
    calls = []

    with pytest.raises(ValueError, match="not the current inventory main"):
        deploy.prepare_private_inventory(
            INVENTORY_SHA, fake_inventory_git(calls, main=OTHER_SHA), {}
        )

    flattened = [call[0] for call in calls]
    assert INVENTORY_MAIN_COMMAND in flattened
    assert not any("checkout" in command for command in flattened)


@pytest.mark.parametrize(
    ("head", "status", "message"),
    [(OTHER_SHA, "", "does not match"), (INVENTORY_SHA, " M hosts.yml", "dirty")],
)
def test_inventory_checkout_must_be_the_clean_requested_commit(head, status, message):
    calls = []

    with pytest.raises(ValueError, match=message):
        deploy.prepare_private_inventory(
            INVENTORY_SHA, fake_inventory_git(calls, head=head, status=status), {}
        )

    assert not any(call[0][0] in {"pwsh", "ansible-inventory"} for call in calls)


def test_inventory_is_updated_and_validated_before_it_is_recorded():
    calls = []

    inventory_sha = deploy.prepare_private_inventory(
        INVENTORY_SHA,
        fake_inventory_git(calls),
        {"PATH": "/usr/bin"},
        vault_password_file="/etc/infra-ansible-deploy/vault-pass",
    )

    assert inventory_sha == INVENTORY_SHA
    flattened = [call[0] for call in calls]
    assert flattened[0][:4] == ["git", "-C", deploy.INVENTORY_REPO_ROOT, "fetch"]
    assert flattened.index(INVENTORY_MAIN_COMMAND) < flattened.index(
        INVENTORY_CHECKOUT_COMMAND
    )
    assert not any("origin/main" in command for command in flattened)
    validator_command = ["pwsh", "-NoProfile", "-File", deploy.INVENTORY_VALIDATOR]
    inventory_command = [
        "ansible-inventory",
        "-i",
        deploy.FIXED_INVENTORY,
        "--list",
        "--vault-password-file",
        "/etc/infra-ansible-deploy/vault-pass",
    ]
    assert validator_command in flattened
    assert inventory_command in flattened
    assert flattened.index(validator_command) < flattened.index(inventory_command)

    validator_call = next(
        call for call in calls if call[0] == validator_command
    )
    assert (
        validator_call[1]["env"]["ANSIBLE_VAULT_PASSWORD_FILE"]
        == "/etc/infra-ansible-deploy/vault-pass"
    )
    inventory_call = next(
        call for call in calls if call[0] == inventory_command
    )
    assert "ANSIBLE_VAULT_PASSWORD_FILE" not in inventory_call[1]["env"]
    assert "ANSIBLE_VAULT_PASSWORD" not in inventory_call[1]["env"]


def test_post_switch_failure_runs_fixed_rollback():
    calls = []

    def playbook_runner(run_spec):
        calls.append(run_spec)
        if run_spec == deploy.FIXED_RUNS[1]:
            raise subprocess.CalledProcessError(1, run_spec.playbook)

    with pytest.raises(subprocess.CalledProcessError):
        deploy.execute_fixed_sequence(playbook_runner, lambda: None)

    assert calls == [deploy.FIXED_RUNS[0], deploy.FIXED_RUNS[1], deploy.FIXED_ROLLBACK]


def test_external_health_failure_runs_fixed_rollback():
    calls = []

    with pytest.raises(RuntimeError, match="health failed"):
        deploy.execute_fixed_sequence(
            calls.append,
            lambda: (_ for _ in ()).throw(RuntimeError("health failed")),
        )

    assert calls == [*deploy.FIXED_RUNS, deploy.FIXED_ROLLBACK]


def test_initial_controller_failure_does_not_run_wrapper_rollback():
    calls = []

    def playbook_runner(run_spec):
        calls.append(run_spec)
        raise subprocess.CalledProcessError(1, run_spec.playbook)

    with pytest.raises(subprocess.CalledProcessError):
        deploy.execute_fixed_sequence(playbook_runner, lambda: None)

    assert calls == [deploy.FIXED_RUNS[0]]


def test_role_installs_only_the_narrow_root_boundary():
    defaults = yaml.safe_load(read("roles/infra_ansible_deployer/defaults/main.yml"))
    tasks = read("roles/infra_ansible_deployer/tasks/main.yml")
    sudoers = read(
        "roles/infra_ansible_deployer/templates/infra-ansible-deploy.sudoers.j2"
    )

    script = read("tools/deploy/infra_ansible_deploy.py")
    readme = read("roles/infra_ansible_deployer/README.md")

    assert script.startswith("#!/usr/bin/python3 -I\n")
    assert defaults["infra_ansible_deployer_public_repo_dest"] == "/srv/infra-ansible"
    assert defaults["infra_ansible_deployer_inventory_repo_dest"] == "/srv/infra-ansible-inventory"
    assert defaults["infra_ansible_deployer_edge_ssh_key_path"] == (
        "/etc/infra-ansible-deploy/edge-ssh-key"
    )
    assert defaults["infra_ansible_deployer_vault_password_path"] == (
        "/etc/infra-ansible-deploy/vault-pass"
    )
    assert "version: \"{{ infra_ansible_deployer_public_sha }}\"" in tasks
    assert "version: \"{{ infra_ansible_deployer_inventory_sha }}\"" in tasks
    assert "dest: /usr/local/sbin/infra-ansible-deploy" in tasks
    assert 'mode: "0755"' in tasks
    assert "dest: /etc/infra-ansible-deploy.env" not in tasks
    assert not Path(
        ROOT / "roles/infra_ansible_deployer/templates/infra-ansible-deploy.env.j2"
    ).exists()
    assert (
        'content: "{{ '
        'infra_ansible_deployer_runtime_secrets.INFRA_INVENTORY_DEPLOY_KEY }}\\n"'
        in tasks
    )
    assert "ANSIBLE_EDGE_SSH_PRIVATE_KEY" in tasks
    assert (
        'content: "{{ '
        'infra_ansible_deployer_runtime_secrets.ANSIBLE_EDGE_SSH_PRIVATE_KEY }}\\n"'
        in tasks
    )
    assert 'dest: "{{ infra_ansible_deployer_edge_ssh_key_path }}"' in tasks
    assert "Install the dedicated edge SSH private key" in tasks
    edge_key_task = tasks.split("Install the dedicated edge SSH private key", 1)[1].split(
        "- name:", 1
    )[0]
    assert 'owner: root' in edge_key_task
    assert 'group: root' in edge_key_task
    assert 'mode: "0600"' in edge_key_task
    assert "no_log: true" in edge_key_task

    assert "Install the ansible-vault password for the inventory repository" in tasks
    assert (
        'content: "{{ infra_ansible_deployer_runtime_secrets.ANSIBLE_VAULT_PASSWORD }}"'
        in tasks
    )
    vault_pass_task = tasks.split(
        "Install the ansible-vault password for the inventory repository", 1
    )[1].split("- name:", 1)[0]
    assert 'dest: "{{ infra_ansible_deployer_vault_password_path }}"' in vault_pass_task
    assert 'owner: root' in vault_pass_task
    assert 'group: root' in vault_pass_task
    assert 'mode: "0600"' in vault_pass_task
    assert "no_log: true" in vault_pass_task

    assert "path: /etc/infra-ansible-deploy.env" in tasks
    assert "state: absent" in tasks.split(
        "path: /etc/infra-ansible-deploy.env", 1
    )[1].split("- name:", 1)[0]

    assert "Defaults!/usr/local/sbin/infra-ansible-deploy secure_path=" in sudoers
    assert "NOPASSWD:NOSETENV:" in sudoers
    assert (
        "/usr/local/sbin/infra-ansible-deploy ^[0-9a-f]{40} [0-9a-f]{40}$" in sudoers
    )
    assert "NOPASSWD: ALL" not in tasks + sudoers
    assert "path: /run/infra-ansible" in tasks
    assert 'mode: "0700"' in tasks

    assert defaults["infra_ansible_deployer_powershell_version"] == "7.6.3"
    assert defaults["infra_ansible_deployer_powershell_sha256"] == (
        "856d0765d2332377f9d7a4aea76efdfde4de51446e7738dde2dfda41dba9e2a7"
    )
    assert "powershell" not in defaults["infra_ansible_deployer_packages"]
    assert "infisical" not in tasks.lower()
    assert "infisical" not in script.lower()
    assert "infisical" not in " ".join(str(v) for v in defaults.values()).lower()
    assert tasks.index("Download pinned PowerShell archive") < tasks.index(
        "Extract verified PowerShell archive"
    )
    assert "checksum: sha256:{{ infra_ansible_deployer_powershell_sha256 }}" in tasks
    assert "latest" not in (defaults.__repr__() + tasks).lower()
    assert "vendor apt" in readme.lower()
    assert "ANSIBLE_EDGE_SSH_PRIVATE_KEY" in readme
    assert "/etc/infra-ansible-deploy/edge-ssh-key" in readme
    assert "/etc/infra-ansible-deploy/vault-pass" in readme


CORE_REQUIREMENTS = """---
collections:
  - name: ansible.posix
    version: 2.2.2
  - name: community.docker
    version: 5.4.1
  - name: community.library_inventory_filtering_v1
    version: 1.1.5
  - name: https://github.com/VINIClUS/infra-ansible-core.git
    type: git
    version: 1.0.0
"""
CORE_COMMIT = "c" * 40
PINS = {
    "ansible.posix": "2.2.2",
    "community.docker": "5.4.1",
    "community.library_inventory_filtering_v1": "1.1.5",
}


def write_requirements(tmp_path, text):
    path = tmp_path / "requirements.yml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_requirements_yield_the_core_tag_and_exact_galaxy_pins(tmp_path):
    assert deploy.read_requirements(write_requirements(tmp_path, CORE_REQUIREMENTS)) == (
        "1.0.0",
        PINS,
    )


def test_repository_requirements_are_an_exact_lock():
    version, pins = deploy.read_requirements(str(ROOT / "requirements.yml"))

    assert deploy.CORE_VERSION_RE.fullmatch(version)
    assert pins
    # community.docker needs its filtering helper; the lock must close over it.
    if "community.docker" in pins:
        assert "community.library_inventory_filtering_v1" in pins


CORE_ENTRY = "    type: git\n    version: 1.0.0\n"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("---\ncollections:\n  - name: ansible.posix\n    version: 2.2.2\n", "exactly once"),
        (CORE_REQUIREMENTS + "  - name: https://github.com/VINIClUS/infra-ansible-core.git\n" + CORE_ENTRY,
         "exactly once"),
        (CORE_REQUIREMENTS.replace(deploy.CORE_REPO_URL, "https://github.com/someone/infra-ansible-core.git"),
         "exactly name: <namespace.collection>"),
        (CORE_REQUIREMENTS.replace(CORE_ENTRY, CORE_ENTRY + "    source: https://evil.invalid/core.git\n"),
         "exactly name, type: git"),
        (CORE_REQUIREMENTS.replace("type: git", "type: galaxy"), "exactly name, type: git"),
        (CORE_REQUIREMENTS.replace("version: 1.0.0", "version: v1.0.0"), "X.Y.Z"),
        (CORE_REQUIREMENTS.replace("version: 1.0.0", "version: main"), "X.Y.Z"),
        (CORE_REQUIREMENTS.replace("version: 1.0.0", "version: " + CORE_COMMIT), "X.Y.Z"),
        (CORE_REQUIREMENTS.replace("version: 1.0.0", "version: 1.0"), "X.Y.Z"),
        ("---\nroles: []\n", "only a collections list"),
        ("---\ncollections: []\nroles: []\n", "only a collections list"),
        ("---\ncollections: ansible.posix\n", "no collections list"),
        ("---\ncollections:\n  - ansible.posix\n", "must be a mapping"),
    ],
)
def test_core_pin_rejects_ambiguous_or_movable_references(tmp_path, text, message):
    with pytest.raises(ValueError, match=message):
        deploy.read_requirements(write_requirements(tmp_path, text))


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ("  - name: community.general\n", "exact X.Y.Z"),
        ("  - name: community.general\n    version: '>=1.0.0'\n", "exact X.Y.Z"),
        ("  - name: community.general\n    version: '*'\n", "exact X.Y.Z"),
        ("  - name: community.general\n    version: 1.0.0\n    source: https://evil.invalid\n",
         "exactly name: <namespace.collection>"),
        ("  - name: community.general\n    version: 1.0.0\n    type: url\n",
         "exactly name: <namespace.collection>"),
        ("  - name: ./local/collection\n    version: 1.0.0\n", "exactly name: <namespace.collection>"),
        ("  - name: ansible.posix\n    version: 2.2.1\n", "more than once"),
        ("  - name: viniclus.infra_core\n    version: 1.0.0\n", "more than once"),
    ],
)
def test_galaxy_pins_must_be_exact_and_unique(tmp_path, entry, message):
    with pytest.raises(ValueError, match=message):
        deploy.read_requirements(write_requirements(tmp_path, CORE_REQUIREMENTS + entry))


def ls_remote_run(stdout, calls):
    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")

    return fake_run


@pytest.mark.parametrize(
    "listing",
    [
        f"{CORE_COMMIT}\trefs/tags/1.0.0\n",
        f"{'a' * 40}\trefs/tags/1.0.0\n{CORE_COMMIT}\trefs/tags/1.0.0^{{}}\n",
    ],
)
def test_core_tag_resolves_to_the_tagged_commit(listing):
    calls = []

    assert deploy.resolve_core_tag("1.0.0", ls_remote_run(listing, calls), {"PATH": "/tmp/x"}) == CORE_COMMIT
    command, kwargs = calls[0]
    assert command == [
        "git", "ls-remote", "--tags", deploy.CORE_REPO_URL, "refs/tags/1.0.0", "refs/tags/1.0.0^{}",
    ]
    assert kwargs["env"]["PATH"] == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"


@pytest.mark.parametrize(
    "listing",
    [
        "",
        f"{CORE_COMMIT}\trefs/tags/1.0.0\n{CORE_COMMIT}\trefs/tags/1.0.0\n",
        f"{CORE_COMMIT}\trefs/tags/1.0.0\n{CORE_COMMIT}\trefs/heads/1.0.0\n",
        "not-a-sha\trefs/tags/1.0.0\n",
    ],
)
def test_core_tag_must_name_exactly_one_commit(listing):
    with pytest.raises(ValueError, match="core tag 1.0.0"):
        deploy.resolve_core_tag("1.0.0", ls_remote_run(listing, []), {})


def test_core_tag_is_recorded_privately_on_first_sight(tmp_path):
    record = tmp_path / "state" / "core-tags.json"

    deploy.pin_core_tag("1.0.0", CORE_COMMIT, str(record))
    deploy.pin_core_tag("1.0.0", CORE_COMMIT, str(record))
    deploy.pin_core_tag("1.0.1", "d" * 40, str(record))

    assert yaml.safe_load(record.read_text()) == {"1.0.0": CORE_COMMIT, "1.0.1": "d" * 40}
    assert stat.S_IMODE(record.stat().st_mode) == 0o600


def test_moved_core_tag_is_refused_and_the_record_kept(tmp_path):
    record = tmp_path / "core-tags.json"
    deploy.pin_core_tag("1.0.0", CORE_COMMIT, str(record))
    before = record.read_text()

    with pytest.raises(ValueError, match="moved"):
        deploy.pin_core_tag("1.0.0", "d" * 40, str(record))
    assert record.read_text() == before


def write_manifest(root, fqcn, version):
    namespace, name = fqcn.split(".")
    manifest = Path(root, "ansible_collections", namespace, name, "MANIFEST.json")
    manifest.parent.mkdir(parents=True, exist_ok=True)
    info = {"namespace": namespace, "name": name, "version": version}
    manifest.write_text(json.dumps({"collection_info": info}), encoding="utf-8")


def galaxy_run(calls, installed):
    """Fake ansible-galaxy that installs ``installed`` into --collections-path."""

    def fake_run(command, **kwargs):
        target = command[command.index("--collections-path") + 1]
        requirements = command[command.index("--requirements-file") + 1]
        calls.append((command, kwargs, yaml.safe_load(Path(requirements).read_text())))
        for fqcn, version in installed.items():
            write_manifest(target, fqcn, version)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    return fake_run


EXPECTED = {**PINS, "viniclus.infra_core": "1.0.0"}


def test_collections_install_into_isolated_staging_then_swap(tmp_path):
    destination = tmp_path / ".ansible" / "collections"
    write_manifest(destination, "ansible.posix", "2.2.1")
    calls = []

    changed = deploy.install_collections(
        "1.0.0", CORE_COMMIT, PINS, galaxy_run(calls, EXPECTED), {},
        collections_path=str(destination),
    )

    assert changed
    command, kwargs, requirements = calls[0]
    staging = command[command.index("--collections-path") + 1]
    assert command[:3] == ["ansible-galaxy", "collection", "install"]
    assert "--no-deps" not in command and "--force" not in command
    assert Path(staging).parent.parent == destination.parent
    assert kwargs["cwd"] == deploy.PUBLIC_REPO_ROOT
    assert kwargs["env"]["ANSIBLE_COLLECTIONS_PATH"] == staging
    assert kwargs["env"]["ANSIBLE_COLLECTIONS_SCAN_SYS_PATH"] == "False"
    assert set(kwargs["env"]) == {
        "HOME", "LANG", "PATH", "ANSIBLE_COLLECTIONS_PATH", "ANSIBLE_COLLECTIONS_SCAN_SYS_PATH",
    }
    assert requirements["collections"] == [
        *({"name": name, "version": version} for name, version in PINS.items()),
        {"name": deploy.CORE_REPO_URL, "type": "git", "version": CORE_COMMIT},
    ]
    assert deploy._installed_collections(destination) == EXPECTED
    assert sorted(path.name for path in destination.parent.iterdir()) == ["collections"]


def test_matching_installed_lock_skips_the_network(tmp_path):
    destination = tmp_path / "collections"
    deploy.install_collections(
        "1.0.0", CORE_COMMIT, PINS, galaxy_run([], EXPECTED), {}, collections_path=str(destination)
    )
    calls = []

    assert not deploy.install_collections(
        "1.0.0", CORE_COMMIT, PINS, galaxy_run(calls, EXPECTED), {}, collections_path=str(destination)
    )
    assert calls == []

    assert deploy.install_collections(
        "1.0.0", "d" * 40, PINS, galaxy_run(calls, EXPECTED), {}, collections_path=str(destination)
    )
    assert len(calls) == 1


@pytest.mark.parametrize(
    "installed",
    [
        {**EXPECTED, "viniclus.infra_core": "1.0.1"},
        {**EXPECTED, "community.docker": "5.4.0"},
        {key: value for key, value in EXPECTED.items() if key != "community.library_inventory_filtering_v1"},
        {**EXPECTED, "community.general": "12.0.0"},
    ],
)
def test_installed_set_must_equal_the_lock_and_keeps_the_old_set(tmp_path, installed):
    destination = tmp_path / "collections"
    write_manifest(destination, "ansible.posix", "2.2.1")

    with pytest.raises(ValueError, match="do not match the pinned"):
        deploy.install_collections(
            "1.0.0", CORE_COMMIT, PINS, galaxy_run([], installed), {}, collections_path=str(destination)
        )

    assert deploy._installed_collections(destination) == {"ansible.posix": "2.2.1"}
    assert sorted(path.name for path in tmp_path.iterdir()) == ["collections"]


def test_failed_galaxy_install_leaves_the_old_set(tmp_path):
    destination = tmp_path / "collections"
    write_manifest(destination, "ansible.posix", "2.2.1")

    def failing(command, **_kwargs):
        raise subprocess.CalledProcessError(1, command)

    with pytest.raises(subprocess.CalledProcessError):
        deploy.install_collections(
            "1.0.0", CORE_COMMIT, PINS, failing, {}, collections_path=str(destination)
        )

    assert deploy._installed_collections(destination) == {"ansible.posix": "2.2.1"}
    assert sorted(path.name for path in tmp_path.iterdir()) == ["collections"]


def test_core_commit_must_be_a_full_sha(tmp_path):
    with pytest.raises(ValueError, match="40 lowercase hex"):
        deploy.install_collections(
            "1.0.0", "main", PINS, galaxy_run([], EXPECTED), {}, collections_path=str(tmp_path)
        )


def test_collections_live_in_the_ignored_checkout_directory():
    assert deploy.COLLECTIONS_PATH == deploy.PUBLIC_REPO_ROOT + "/.ansible/collections"
    assert deploy.REQUIREMENTS_PATH == deploy.PUBLIC_REPO_ROOT + "/requirements.yml"
    assert ".ansible/" in read(".gitignore").splitlines()


def test_ansible_cfg_resolves_only_the_repo_local_lock():
    config = configparser.ConfigParser()
    config.read_string(read("ansible.cfg"))

    assert config["defaults"]["collections_path"] == ".ansible/collections"
    assert config["defaults"]["collections_scan_sys_path"] == "False"


def test_deploy_script_fixes_no_per_release_core_data():
    script = read("tools/deploy/infra_ansible_deploy.py")

    assert not re.search(r'["\']\d+\.\d+\.\d+["\']', script)
    for role in ("common_base", "proxmox_sdn", "network_router"):
        assert role not in script


def deploy_flow(monkeypatch, events, core_error=None):
    @contextmanager
    def unlocked(*_args, **_kwargs):
        yield

    def core(*_args, **_kwargs):
        events.append("core")
        if core_error:
            raise core_error

    monkeypatch.setattr(deploy, "deployment_lock", unlocked)
    monkeypatch.setattr(deploy, "fetch_public_main_sha", lambda *_a, **_k: SHA)
    monkeypatch.setattr(deploy, "prepare_public_checkout", lambda *_a, **_k: (SHA, False))
    def inventory(requested_inventory_sha, *_args, **_kwargs):
        events.append("inventory")
        assert requested_inventory_sha == INVENTORY_SHA
        return requested_inventory_sha

    monkeypatch.setattr(deploy, "prepare_private_inventory", inventory)
    monkeypatch.setattr(deploy, "prepare_collections", core)
    monkeypatch.setattr(deploy, "record_inventory_state", lambda *_a, **_k: events.append("record"))
    monkeypatch.setattr(deploy, "execute_fixed_sequence", lambda *_a, **_k: events.append("playbooks"))


def test_core_is_installed_after_inventory_validation_and_before_any_playbook(monkeypatch):
    events = []
    deploy_flow(monkeypatch, events)

    deploy.deploy_requested_sha(SHA, INVENTORY_SHA, base_env={})

    assert events == ["inventory", "core", "record", "playbooks"]


def test_core_failure_stops_before_state_and_playbooks(monkeypatch):
    events = []
    deploy_flow(monkeypatch, events, core_error=ValueError("core tag 1.0.0 moved"))

    with pytest.raises(ValueError, match="moved"):
        deploy.deploy_requested_sha(SHA, INVENTORY_SHA, base_env={})

    assert events == ["inventory", "core"]
