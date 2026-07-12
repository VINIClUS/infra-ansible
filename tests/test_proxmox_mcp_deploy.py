import json
import os
import stat
import subprocess
import threading
from pathlib import Path

import pytest

from tools.deploy import proxmox_mcp_deploy as deploy


SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "f" * 40
DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64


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


def test_playbook_command_is_fixed_and_contains_no_secrets():
    command, child_env = deploy.build_playbook_invocation(
        release(),
        infra_sha=OTHER_SHA,
        inventory_sha="e" * 40,
        runtime_secrets={"PVE_HOST": "secret-runtime-value"},
        registry_secrets={
            "GHCR_READ_USERNAME": "registry-user",
            "GHCR_READ_TOKEN": "registry-secret-value",
        },
        base_env={"PATH": "/tmp/untrusted", "ANSIBLE_CONFIG": "/tmp/bad"},
    )

    rendered = " ".join(command)
    assert deploy.FIXED_INVENTORY in command
    assert deploy.FIXED_PLAYBOOK in command
    assert command[command.index("--limit") + 1] == "proxmox-mcp-lxc"
    assert command[command.index("--tags") + 1] == "proxmox_mcp_service"
    assert f"proxmox_mcp_service_repo_ref={SHA}" in command
    assert (
        "proxmox_mcp_service_image="
        "ghcr.io/viniclus/proxmox-mcp-broker@" + DIGEST
    ) in command
    assert "secret-runtime-value" not in rendered
    assert "registry-secret-value" not in rendered
    assert child_env["PVE_HOST"] == "secret-runtime-value"
    assert child_env["GHCR_READ_TOKEN"] == "registry-secret-value"
    assert child_env["PATH"] == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
    assert "ANSIBLE_CONFIG" not in child_env


def test_secret_allowlists_discard_unrelated_exports():
    infra = deploy.allowlisted_secrets(
        {
            "PROXMOX_MCP_DEPLOY_KEY": "key",
            "GHCR_READ_USERNAME": "user",
            "GHCR_READ_TOKEN": "token",
            "CLOUDFLARE_API_TOKEN": "must-not-pass",
        },
        deploy.INFRA_REQUIRED_KEYS,
    )
    runtime = deploy.allowlisted_secrets(
        {
            **{name: f"value-{name}" for name in deploy.MCP_RUNTIME_REQUIRED_KEYS},
            "OPENAI_API_KEY": "must-not-pass",
            "PVE_PORT": "8006",
        },
        deploy.MCP_RUNTIME_REQUIRED_KEYS,
        deploy.MCP_RUNTIME_OPTIONAL_KEYS,
    )

    assert "CLOUDFLARE_API_TOKEN" not in infra
    assert "OPENAI_API_KEY" not in runtime
    assert runtime["PVE_PORT"] == "8006"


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

    def fake_run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="modified\n", stderr="")

    with pytest.raises(ValueError, match="dirty before update"):
        deploy.prepare_app_checkout(SHA, "/run/key", fake_run, {})

    assert calls == [["git", "-C", deploy.APP_REPO_ROOT, "status", "--porcelain"]]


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
