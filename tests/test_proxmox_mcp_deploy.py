import json
import os
import stat
import subprocess
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools.deploy import proxmox_mcp_deploy as deploy


SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "f" * 40
DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64


def runtime_manifest(required=("PVE_HOST",), optional=("PVE_PORT",)):
    return {
        "pathTemplate": "/",
        "runtimeContract": {
            "version": 1,
            "production": {
                "required": list(required),
                "optional": list(optional),
            },
        },
        "entries": [
            {"target": name, "source": name}
            for name in (*required, *optional)
        ],
    }


def test_mcp_and_infrastructure_deployers_share_one_host_lock():
    from tools.deploy import infra_ansible_deploy

    assert deploy.LOCK_PATH == infra_ansible_deploy.LOCK_PATH


def release(sha=SHA, digest=DIGEST):
    return deploy.Release(app_sha=sha, image_digest=digest)


def test_cli_accepts_only_an_exact_sha_and_digest():
    args = deploy.parse_args([SHA, DIGEST])
    assert args.app_sha == SHA
    assert args.image_digest == DIGEST

    for arguments in (
        ["main", DIGEST],
        [SHA, "sha256:bad"],
        [SHA, DIGEST, "extra"],
        [SHA],
    ):
        with pytest.raises(SystemExit):
            deploy.parse_args(arguments)


def test_request_must_be_the_current_clean_main_checkout():
    deploy.validate_release_request(SHA, DIGEST, SHA, SHA, False)

    for values in (
        (SHA, DIGEST, OTHER_SHA, SHA, False),
        (SHA, DIGEST, SHA, OTHER_SHA, False),
        (SHA, DIGEST, SHA, SHA, True),
        (SHA.upper(), DIGEST, SHA, SHA, False),
        (SHA, "sha256:bad", SHA, SHA, False),
    ):
        with pytest.raises(ValueError):
            deploy.validate_release_request(*values)


def test_image_reference_is_derived_from_the_validated_digest():
    assert deploy.image_ref(DIGEST) == (
        "ghcr.io/viniclus/proxmox-mcp-broker@" + DIGEST
    )
    with pytest.raises(ValueError):
        deploy.image_ref("ghcr.io/attacker/image@" + DIGEST)


def test_runtime_contract_is_parsed_from_the_exact_approved_git_object():
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(
            command, 0, stdout=json.dumps(runtime_manifest()), stderr=""
        )

    contract = deploy.load_runtime_contract(SHA, fake_run, {})

    assert contract == deploy.RuntimeContract(
        secret_path="/", required=("PVE_HOST",), optional=("PVE_PORT",)
    )
    assert calls[0][0] == [
        "git",
        "-C",
        deploy.APP_REPO_ROOT,
        "show",
        f"{SHA}:{deploy.APP_RUNTIME_MANIFEST_PATH}",
    ]
    assert calls[0][1]["cwd"] is None


@pytest.mark.parametrize(
    ("mutate", "message"),
    (
        (lambda manifest: manifest.update(pathTemplate="/prod"), "root path"),
        (
            lambda manifest: manifest["runtimeContract"].update(version=2),
            "schema version",
        ),
        (
            lambda manifest: manifest["runtimeContract"]["production"].update(
                required="PVE_HOST"
            ),
            "name lists",
        ),
        (
            lambda manifest: manifest["runtimeContract"]["production"].update(
                required=["PVE-HOST"]
            ),
            "invalid runtime name",
        ),
        (
            lambda manifest: manifest["runtimeContract"]["production"].update(
                required=["PVE_HOST", "PVE_HOST"]
            ),
            "duplicate runtime name",
        ),
        (
            lambda manifest: manifest["runtimeContract"]["production"].update(
                optional=["PVE_HOST"]
            ),
            "required and optional",
        ),
        (
            lambda manifest: manifest.update(entries=[]),
            "missing manifest entry",
        ),
    ),
)
def test_runtime_contract_rejects_invalid_schema_path_and_names(mutate, message):
    manifest = runtime_manifest()
    mutate(manifest)

    with pytest.raises(ValueError, match=message):
        deploy.parse_runtime_contract(manifest)


def test_playbook_command_is_fixed_and_contains_no_secrets():
    command, child_env = deploy.build_playbook_invocation(
        release(),
        runtime_contract=deploy.RuntimeContract(
            secret_path="/",
            required=("PVE_HOST", "PATH", "ANSIBLE_CONFIG", "GHCR_READ_TOKEN"),
            optional=("PVE_PORT",),
        ),
        infra_sha=OTHER_SHA,
        inventory_sha="e" * 40,
        runtime_secrets={
            "PVE_HOST": "secret-runtime-value",
            "PATH": "/tmp/app-controlled-path",
            "ANSIBLE_CONFIG": "/tmp/app-controlled-ansible.cfg",
            "GHCR_READ_TOKEN": "app-controlled-registry-collision",
        },
        registry_secrets={
            "GHCR_READ_USERNAME": "registry-user",
            "GHCR_READ_TOKEN": "registry-secret-value",
        },
        private_key_path="/run/mcp-key",
        public_key_path="/run/mcp-key.pub",
        base_env={"PATH": "/tmp/untrusted", "ANSIBLE_CONFIG": "/tmp/bad"},
    )

    rendered = " ".join(command)
    assert deploy.FIXED_INVENTORY in command
    assert deploy.FIXED_PLAYBOOK in command
    assert command[command.index("--limit") + 1] == "proxmox-mcp-lxc"
    assert command[command.index("--tags") + 1] == "proxmox_mcp_service"
    assert f"proxmox_mcp_service_repo_ref={SHA}" in command
    assert not any("proxmox_mcp_service_release_source" in item for item in command)
    contract_vars = json.loads(command[command.index("--extra-vars") + 1])
    assert contract_vars == {
        "proxmox_mcp_service_required_env_names": [
            "PVE_HOST",
            "PATH",
            "ANSIBLE_CONFIG",
            "GHCR_READ_TOKEN",
        ],
        "proxmox_mcp_service_optional_env_names": ["PVE_PORT"],
    }
    assert (
        "proxmox_mcp_service_image="
        "ghcr.io/viniclus/proxmox-mcp-broker@" + DIGEST
    ) in command
    assert "secret-runtime-value" not in rendered
    assert "registry-secret-value" not in rendered
    assert "/tmp/app-controlled-path" not in rendered
    assert "/tmp/app-controlled-ansible.cfg" not in rendered
    assert "app-controlled-registry-collision" not in rendered
    assert "PVE_HOST" not in child_env
    assert child_env["GHCR_READ_TOKEN"] == "registry-secret-value"
    assert command[command.index("--private-key") + 1] == "/run/mcp-key"
    assert "proxmox_mcp_service_ssh_public_key_file=/run/mcp-key.pub" in command
    assert "PVE_SSH_PUBLIC_KEY_FILE" not in child_env
    assert child_env["PATH"] == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
    assert "ANSIBLE_CONFIG" not in child_env
    assert set(child_env) == {
        "HOME",
        "LANG",
        "PATH",
        "PROXMOX_MCP_RUNTIME_JSON",
        "GHCR_READ_USERNAME",
        "GHCR_READ_TOKEN",
    }
    assert json.loads(child_env["PROXMOX_MCP_RUNTIME_JSON"]) == {
        "PVE_HOST": "secret-runtime-value",
        "PATH": "/tmp/app-controlled-path",
        "ANSIBLE_CONFIG": "/tmp/app-controlled-ansible.cfg",
        "GHCR_READ_TOKEN": "app-controlled-registry-collision",
    }


def test_secret_allowlists_discard_unrelated_exports():
    infra = deploy.allowlisted_secrets(
        {
            "PROXMOX_MCP_DEPLOY_KEY": "key",
            "GHCR_READ_USERNAME": "user",
            "GHCR_READ_TOKEN": "token",
            "PROXMOX_MCP_SSH_PRIVATE_KEY": "ssh-key",
            "CLOUDFLARE_API_TOKEN": "must-not-pass",
        },
        deploy.INFRA_REQUIRED_KEYS,
    )
    runtime = deploy.allowlisted_runtime_secrets(
        {
            "PVE_HOST": "value-PVE_HOST",
            "OPENAI_API_KEY": "must-not-pass",
            "PVE_PORT": "8006",
        },
        deploy.RuntimeContract("/", ("PVE_HOST",), ("PVE_PORT",)),
    )

    assert "CLOUDFLARE_API_TOKEN" not in infra
    assert "OPENAI_API_KEY" not in runtime
    assert runtime["PVE_PORT"] == "8006"


def test_infrastructure_allowlist_preserves_structured_multiline_ssh_keys():
    private_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nbody\n-----END OPENSSH PRIVATE KEY-----\n"

    assert deploy.allowlisted_secrets(
        {"PROXMOX_MCP_DEPLOY_KEY": private_key}, ("PROXMOX_MCP_DEPLOY_KEY",)
    ) == {"PROXMOX_MCP_DEPLOY_KEY": private_key}


@pytest.mark.parametrize("invalid", ("bad\x00value", "bad\rvalue", "bad\nvalue"))
@pytest.mark.parametrize("name,required,optional", (("REQ", ("REQ",), ()), ("OPT", (), ("OPT",))))
def test_runtime_allowlist_rejects_nul_cr_and_lf_in_required_or_optional_values(
    invalid, name, required, optional
):
    with pytest.raises(RuntimeError, match=name):
        deploy.allowlisted_runtime_secrets(
            {name: invalid}, deploy.RuntimeContract("/", required, optional)
        )


def test_missing_required_secret_fails_closed_without_values_in_error():
    with pytest.raises(RuntimeError, match="GHCR_READ_TOKEN") as error:
        deploy.allowlisted_secrets(
            {
                "PROXMOX_MCP_DEPLOY_KEY": "private-key-value",
                "GHCR_READ_USERNAME": "registry-user-value",
            },
            deploy.INFRA_REQUIRED_KEYS,
        )
    assert "private-key-value" not in str(error.value)
    assert "registry-user-value" not in str(error.value)


def test_dirty_app_checkout_is_rejected_before_fetch():
    calls = []
    outputs = iter((deploy.APP_REPO_URL + "\n", "modified\n"))

    def fake_run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=next(outputs), stderr="")

    with pytest.raises(ValueError, match="dirty before update"):
        deploy.prepare_app_checkout(SHA, "/run/key", fake_run, {})

    assert calls == [
        ["git", "-C", deploy.APP_REPO_ROOT, "remote", "get-url", "origin"],
        ["git", "-C", deploy.APP_REPO_ROOT, "status", "--porcelain"],
    ]


def test_conflicting_app_origin_is_rejected_before_fetching_or_using_the_key():
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command, 0, stdout="git@attacker.invalid:repo.git\n", stderr=""
        )

    with pytest.raises(ValueError, match="fixed private repository"):
        deploy.prepare_app_checkout(SHA, "/run/key", fake_run, {})

    assert calls == [
        ["git", "-C", deploy.APP_REPO_ROOT, "remote", "get-url", "origin"]
    ]


def test_success_rotates_current_release_into_previous(tmp_path):
    path = tmp_path / "state.json"
    deploy.write_state(
        deploy.DeployState(current=release(OTHER_SHA, OTHER_DIGEST)), path
    )
    calls = []

    deploy.execute_with_rollback(
        release(),
        calls.append,
        infra_sha="c" * 40,
        inventory_sha="d" * 40,
        state_path=path,
    )

    state = deploy.read_state(path)
    assert calls == [release()]
    assert state.current == release()
    assert state.previous == release(OTHER_SHA, OTHER_DIGEST)
    assert state.last_failed is None
    assert state.pending is None
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_failed_upgrade_rolls_back_previous_release_in_order(tmp_path):
    path = tmp_path / "state.json"
    old = release(OTHER_SHA, OTHER_DIGEST)
    deploy.write_state(deploy.DeployState(current=old), path)
    calls = []

    def runner(candidate):
        calls.append(candidate)
        if candidate == release():
            raise RuntimeError("health failed")

    with pytest.raises(RuntimeError, match="health failed"):
        deploy.execute_with_rollback(
            release(), runner, infra_sha="c" * 40, inventory_sha="d" * 40,
            state_path=path,
        )

    state = deploy.read_state(path)
    assert calls == [release(), old]
    assert state.current == old
    assert state.last_failed == release()
    assert state.failure == "deployment_failed_rollback_succeeded"
    assert state.pending is None


def test_first_deployment_failure_records_failure_without_rollback(tmp_path):
    path = tmp_path / "state.json"
    calls = []

    def runner(candidate):
        calls.append(candidate)
        raise RuntimeError("health failed")

    with pytest.raises(RuntimeError, match="health failed"):
        deploy.execute_with_rollback(
            release(), runner, infra_sha="c" * 40, inventory_sha="d" * 40,
            state_path=path,
        )

    state = deploy.read_state(path)
    assert calls == [release()]
    assert state.current is None
    assert state.last_failed == release()
    assert state.failure == "initial_deployment_failed"
    assert state.pending == release()


def test_rollback_failure_is_distinct_and_preserves_previous_state(tmp_path):
    path = tmp_path / "state.json"
    old = release(OTHER_SHA, OTHER_DIGEST)
    deploy.write_state(deploy.DeployState(current=old), path)

    def runner(_candidate):
        raise RuntimeError("failed")

    with pytest.raises(deploy.RollbackFailed):
        deploy.execute_with_rollback(
            release(), runner, infra_sha="c" * 40, inventory_sha="d" * 40,
            state_path=path,
        )

    state = deploy.read_state(path)
    assert state.current == old
    assert state.last_failed == release()
    assert state.failure == "deployment_failed_rollback_failed"
    assert state.pending == release()


def test_pending_transaction_is_durable_before_candidate_activation(tmp_path):
    path = tmp_path / "state.json"
    observed = []

    def runner(candidate):
        observed.append(deploy.read_state(path))
        raise KeyboardInterrupt("simulated process crash")

    with pytest.raises(KeyboardInterrupt):
        deploy.execute_with_rollback(
            release(),
            runner,
            infra_sha="c" * 40,
            inventory_sha="d" * 40,
            state_path=path,
        )

    assert observed[0].pending == release()
    assert observed[0].current is None
    assert deploy.read_state(path).pending == release()


def test_existing_pending_transaction_recovers_prior_current_then_requires_rerun(tmp_path):
    path = tmp_path / "state.json"
    old = release(OTHER_SHA, OTHER_DIGEST)
    deploy.write_state(
        deploy.DeployState(current=old, pending=release()),
        path,
    )
    calls = []

    with pytest.raises(deploy.RecoveryRequired, match="recovered"):
        deploy.execute_with_rollback(
            release("1" * 40, "sha256:" + "1" * 64),
            calls.append,
            infra_sha="c" * 40,
            inventory_sha="d" * 40,
            state_path=path,
        )

    state = deploy.read_state(path)
    assert calls == [old]
    assert state.current == old
    assert state.pending is None
    assert state.failure == "pending_deployment_recovered"


def test_first_ever_pending_transaction_fails_closed_without_activation(tmp_path):
    path = tmp_path / "state.json"
    deploy.write_state(deploy.DeployState(pending=release()), path)
    calls = []

    with pytest.raises(deploy.RecoveryRequired, match="no prior current"):
        deploy.execute_with_rollback(
            release(OTHER_SHA, OTHER_DIGEST),
            calls.append,
            infra_sha="c" * 40,
            inventory_sha="d" * 40,
            state_path=path,
        )

    assert calls == []
    assert deploy.read_state(path).pending == release()


def test_state_write_fsyncs_file_and_parent_directory(tmp_path, monkeypatch):
    observed = []
    real_fsync = deploy.os.fsync

    def recording_fsync(descriptor):
        observed.append(descriptor)
        return real_fsync(descriptor)

    monkeypatch.setattr(deploy.os, "fsync", recording_fsync)
    deploy.write_state(deploy.DeployState(current=release()), tmp_path / "state.json")

    assert len(observed) >= 2


def test_state_reader_rejects_symlinks_and_non_private_modes(tmp_path):
    private = tmp_path / "private.json"
    deploy.write_state(deploy.DeployState(current=release()), private)
    private.chmod(0o644)
    with pytest.raises(PermissionError, match="mode 0600"):
        deploy.read_state(private)

    private.chmod(0o600)
    link = tmp_path / "state.json"
    link.symlink_to(private)
    with pytest.raises(OSError):
        deploy.read_state(link)


def test_duplicate_deployment_lock_is_rejected(tmp_path):
    lock = tmp_path / "deploy.lock"
    entered = threading.Event()
    release_first = threading.Event()

    def holder():
        with deploy.deployment_lock(str(lock), expected_uid=os.getuid()):
            entered.set()
            release_first.wait(1)

    thread = threading.Thread(target=holder)
    thread.start()
    assert entered.wait(1)
    try:
        with pytest.raises(RuntimeError, match="already in progress"):
            with deploy.deployment_lock(str(lock), expected_uid=os.getuid()):
                pass
    finally:
        release_first.set()
        thread.join(timeout=1)


def test_config_requires_separate_infra_and_mcp_machine_identities(tmp_path):
    config_path = tmp_path / "deploy.env"
    config_path.write_text(
        "\n".join(
            (
                "INFISICAL_DOMAIN=https://infisical.example.test",
                "INFRA_INFISICAL_PROJECT_ID=infra-project",
                "INFRA_INFISICAL_ENVIRONMENT=prod",
                "INFRA_INFISICAL_CLIENT_ID=infra-client",
                "INFRA_INFISICAL_CLIENT_SECRET=infra-secret",
                "MCP_INFISICAL_PROJECT_ID=mcp-project",
                "MCP_INFISICAL_ENVIRONMENT=prod",
                "MCP_INFISICAL_CLIENT_ID=mcp-client",
                "MCP_INFISICAL_CLIENT_SECRET=mcp-secret",
            )
        )
        + "\n",
        encoding="utf-8",
    )

    config = deploy.load_config(config_path)
    assert config.infra.project_id == "infra-project"
    assert config.mcp.project_id == "mcp-project"
    assert config.infra.client_id != config.mcp.client_id


def test_config_rejects_reusing_the_infra_project_or_machine_identity(tmp_path):
    values = {
        "INFISICAL_DOMAIN": "https://infisical.example.test",
        "INFRA_INFISICAL_PROJECT_ID": "infra-project",
        "INFRA_INFISICAL_ENVIRONMENT": "prod",
        "INFRA_INFISICAL_CLIENT_ID": "infra-client",
        "INFRA_INFISICAL_CLIENT_SECRET": "infra-secret",
        "MCP_INFISICAL_PROJECT_ID": "mcp-project",
        "MCP_INFISICAL_ENVIRONMENT": "prod",
        "MCP_INFISICAL_CLIENT_ID": "mcp-client",
        "MCP_INFISICAL_CLIENT_SECRET": "mcp-secret",
    }
    for collision in ("project", "client"):
        candidate = dict(values)
        if collision == "project":
            candidate["MCP_INFISICAL_PROJECT_ID"] = "infra-project"
        else:
            candidate["MCP_INFISICAL_CLIENT_ID"] = "infra-client"
        path = tmp_path / f"{collision}.env"
        path.write_text(
            "".join(f"{key}={value}\n" for key, value in candidate.items()),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="must be separate"):
            deploy.load_config(path)


@pytest.mark.parametrize(
    "domain",
    (
        "http://infisical.example.test",
        "https://user@infisical.example.test",
        "https://infisical.example.test/api",
        "https://infisical.example.test?query=yes",
        "https://infisical.example.test#fragment",
        "https://infisical.example.test/../api",
    ),
)
def test_config_rejects_non_origin_infisical_domains(tmp_path, domain):
    path = tmp_path / "deploy.env"
    path.write_text(
        "\n".join(
            (
                f"INFISICAL_DOMAIN={domain}",
                "INFRA_INFISICAL_PROJECT_ID=infra-project",
                "INFRA_INFISICAL_ENVIRONMENT=prod",
                "INFRA_INFISICAL_CLIENT_ID=infra-client",
                "INFRA_INFISICAL_CLIENT_SECRET=infra-secret",
                "MCP_INFISICAL_PROJECT_ID=mcp-project",
                "MCP_INFISICAL_ENVIRONMENT=prod",
                "MCP_INFISICAL_CLIENT_ID=mcp-client",
                "MCP_INFISICAL_CLIENT_SECRET=mcp-secret",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="HTTPS origin"):
        deploy.load_config(path)


def test_infisical_exports_use_only_the_selected_identity_and_path():
    identity = deploy.InfisicalIdentity(
        project_id="project", environment="prod", client_id="client", client_secret="secret"
    )
    calls = []
    results = iter(
        (
            subprocess.CompletedProcess([], 0, stdout="short-token\n", stderr=""),
            subprocess.CompletedProcess(
                [], 0, stdout='{"GHCR_READ_USERNAME":"reader"}', stderr=""
            ),
        )
    )

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return next(results)

    exported = deploy.export_infisical_path(
        "https://infisical.example.test", identity, "/proxmox-mcp-deploy", fake_run, {}
    )

    assert exported == {"GHCR_READ_USERNAME": "reader"}
    assert calls[0][1]["env"]["INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"] == "client"
    assert calls[0][1]["env"]["INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"] == "secret"
    assert "secret" not in " ".join(calls[0][0])
    assert "short-token" not in " ".join(calls[1][0])
    assert calls[1][0][calls[1][0].index("--path") + 1] == "/proxmox-mcp-deploy"
    assert calls[1][0][calls[1][0].index("--projectId") + 1] == "project"


def test_app_checkout_uses_one_explicit_main_refspec_and_compares_fetch_head():
    calls = []
    outputs = iter((deploy.APP_REPO_URL, "", "", SHA, SHA, "", SHA, ""))

    def fake_run(command, **kwargs):
        calls.append((command, kwargs["env"]))
        return subprocess.CompletedProcess(command, 0, stdout=next(outputs), stderr="")

    assert deploy.prepare_app_checkout(SHA, "/run/deploy-key", fake_run, {}) == (
        SHA,
        SHA,
        False,
    )
    commands = [command for command, _env in calls]
    fetch = next(command for command in commands if "fetch" in command)
    assert fetch == [
        "git",
        "-C",
        deploy.APP_REPO_ROOT,
        "fetch",
        "--force",
        "--prune",
        "origin",
        "+refs/heads/main:refs/remotes/origin/main",
    ]
    assert ["git", "-C", deploy.APP_REPO_ROOT, "rev-parse", "FETCH_HEAD"] in commands
    checkout_index = commands.index(
        ["git", "-C", deploy.APP_REPO_ROOT, "checkout", "--detach", SHA]
    )
    fetch_head_index = commands.index(
        ["git", "-C", deploy.APP_REPO_ROOT, "rev-parse", "FETCH_HEAD"]
    )
    assert fetch_head_index < checkout_index
    assert "StrictHostKeyChecking=yes" in calls[0][1]["GIT_SSH_COMMAND"]


def test_app_checkout_rejects_changed_main_before_checkout():
    calls = []
    outputs = iter((deploy.APP_REPO_URL, "", "", OTHER_SHA, OTHER_SHA))

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=next(outputs), stderr="")

    with pytest.raises(ValueError, match="fetched main"):
        deploy.prepare_app_checkout(SHA, "/run/deploy-key", fake_run, {})

    assert not any("checkout" in command for command in calls)


def test_temporary_deploy_key_is_private_and_removed(tmp_path):
    observed = {}
    runtime_dir = tmp_path / "runtime"
    runtime_dir.mkdir(mode=0o700)

    with deploy.temporary_deploy_key("private-key-material", runtime_dir) as key_path:
        key = Path(key_path)
        observed["path"] = key
        assert key.read_text(encoding="utf-8") == "private-key-material\n"
        assert stat.S_IMODE(key.stat().st_mode) == 0o600

    assert not observed["path"].exists()


def test_temporary_mcp_ssh_key_pair_is_derived_and_removed(tmp_path):
    runtime_dir = tmp_path / "runtime"
    runtime_dir.mkdir(mode=0o700)
    observed = {}

    def fake_run(command, **kwargs):
        observed["command"] = command
        assert stat.S_IMODE(Path(command[-1]).stat().st_mode) == 0o600
        return subprocess.CompletedProcess(
            command,
            0,
            stdout="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest deploy\n",
            stderr="",
        )

    with deploy.temporary_mcp_ssh_key_pair(
        "private-ssh-key", fake_run, {}, runtime_dir
    ) as (private_path, public_path):
        private = Path(private_path)
        public = Path(public_path)
        assert private.exists()
        assert public.exists()
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
        assert stat.S_IMODE(public.stat().st_mode) == 0o644
        assert observed["command"] == ["ssh-keygen", "-y", "-f", private_path]

    assert not private.exists()
    assert not public.exists()


def test_stale_runtime_keys_are_removed_without_touching_unrelated_files(tmp_path):
    tmp_path.chmod(0o700)
    stale_private = tmp_path / "app-deploy-key.stale"
    stale_public = tmp_path / "app-deploy-key.stale.pub"
    unrelated = tmp_path / "keep-me"
    stale_private.write_text("private", encoding="utf-8")
    stale_private.chmod(0o600)
    stale_public.write_text("public", encoding="utf-8")
    stale_public.chmod(0o644)
    unrelated.write_text("keep", encoding="utf-8")

    deploy.cleanup_stale_runtime_keys(tmp_path, expected_uid=os.getuid())

    assert not stale_private.exists()
    assert not stale_public.exists()
    assert unrelated.read_text(encoding="utf-8") == "keep"


def test_stale_key_cleanup_recreates_volatile_runtime_directory(tmp_path):
    runtime_dir = tmp_path / "proxmox-mcp-deploy"

    deploy.cleanup_stale_runtime_keys(runtime_dir, expected_uid=os.getuid())

    metadata = runtime_dir.stat()
    assert stat.S_ISDIR(metadata.st_mode)
    assert metadata.st_uid == os.getuid()
    assert stat.S_IMODE(metadata.st_mode) == 0o700


def test_stale_runtime_key_cleanup_rejects_symlinks(tmp_path):
    tmp_path.chmod(0o700)
    target = tmp_path / "target"
    target.write_text("do not remove", encoding="utf-8")
    stale = tmp_path / "app-deploy-key.stale"
    stale.symlink_to(target)

    with pytest.raises(deploy.RecoveryRequired):
        deploy.cleanup_stale_runtime_keys(tmp_path, expected_uid=os.getuid())

    assert target.read_text(encoding="utf-8") == "do not remove"


def test_main_orchestration_uses_separate_secret_projects_and_cleans_key(monkeypatch):
    config = deploy.DeployConfig(
        domain="https://infisical.example.test",
        infra=deploy.InfisicalIdentity("infra", "prod", "infra-id", "infra-secret"),
        mcp=deploy.InfisicalIdentity("mcp", "prod", "mcp-id", "mcp-secret"),
    )
    calls = []
    key_active = {"value": False}

    @contextmanager
    def fake_lock(*_args, **_kwargs):
        yield

    @contextmanager
    def fake_key(value, _runtime_dir):
        assert value == "deploy-key"
        key_active["value"] = True
        try:
            yield "/run/key"
        finally:
            key_active["value"] = False

    @contextmanager
    def fake_ssh_key(value, *_args):
        assert value == "mcp-ssh-key"
        yield "/run/mcp-key", "/run/mcp-key.pub"

    def fake_export(_domain, identity, path, *_args):
        calls.append((identity.project_id, path))
        if identity == config.infra:
            return {
                "PROXMOX_MCP_DEPLOY_KEY": "deploy-key",
                "GHCR_READ_USERNAME": "reader",
                "GHCR_READ_TOKEN": "registry-and-api-token",
                "PROXMOX_MCP_SSH_PRIVATE_KEY": "mcp-ssh-key",
            }
        return {"PVE_HOST": "value-PVE_HOST"}

    monkeypatch.setattr(deploy, "deployment_lock", fake_lock)
    monkeypatch.setattr(deploy, "cleanup_stale_runtime_keys", lambda *_args: None)
    monkeypatch.setattr(deploy, "load_config", lambda: config)
    monkeypatch.setattr(deploy, "export_infisical_path", fake_export)
    monkeypatch.setattr(
        deploy,
        "load_runtime_contract",
        lambda *_args: deploy.RuntimeContract("/", ("PVE_HOST",), ()),
    )
    monkeypatch.setattr(deploy, "temporary_deploy_key", fake_key)
    monkeypatch.setattr(deploy, "temporary_mcp_ssh_key_pair", fake_ssh_key)
    monkeypatch.setattr(
        deploy, "prepare_app_checkout", lambda *args: (SHA, SHA, False)
    )
    monkeypatch.setattr(
        deploy, "prepare_controller_context", lambda *_args: ("c" * 40, "d" * 40)
    )
    monkeypatch.setattr(
        deploy,
        "execute_with_rollback",
        lambda candidate, runner, **_kwargs: runner(candidate),
    )

    def fake_run(command, **kwargs):
        assert key_active["value"]
        assert kwargs["env"]["GHCR_READ_TOKEN"] == "registry-and-api-token"
        assert "PVE_HOST" not in kwargs["env"]
        assert json.loads(kwargs["env"]["PROXMOX_MCP_RUNTIME_JSON"]) == {
            "PVE_HOST": "value-PVE_HOST"
        }
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    deploy.deploy_release(SHA, DIGEST, run=fake_run, base_env={"UNTRUSTED": "x"})

    assert calls == [("infra", "/proxmox-mcp-deploy"), ("mcp", "/")]
    assert not key_active["value"]
