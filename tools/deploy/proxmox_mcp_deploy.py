#!/usr/bin/python3 -I
"""Deploy one current-main Proxmox MCP image through a fixed Ansible boundary."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Mapping, MutableMapping, Sequence


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_REPOSITORY = "ghcr.io/viniclus/proxmox-mcp-broker"
APP_REPO_ROOT = "/srv/proxmox-mcp-source"
INFRA_REPO_ROOT = "/srv/infra-ansible"
INVENTORY_REPO_ROOT = "/srv/infra-ansible-inventory"
FIXED_INVENTORY = "/srv/infra-ansible-inventory/inventories/prod/hosts.yml"
FIXED_PLAYBOOK = "playbooks/proxmox-mcp-service.yml"
FIXED_LIMIT = "proxmox-mcp-lxc"
FIXED_TAG = "proxmox_mcp_service"
LOCK_PATH = "/run/proxmox-mcp-deploy/deploy.lock"
STATE_PATH = Path("/var/lib/proxmox-mcp-deploy/state.json")

INFRA_REQUIRED_KEYS = (
    "PROXMOX_MCP_DEPLOY_KEY",
    "GHCR_READ_USERNAME",
    "GHCR_READ_TOKEN",
)
MCP_RUNTIME_REQUIRED_KEYS = (
    "PVE_HOST",
    "PVE_TOKEN_ID",
    "PVE_TOKEN_SECRET",
    "PVE_VERIFY_TLS",
    "PVE_DEFAULT_NODE",
    "PVE_SOURCE_NODE",
    "PVE_TARGET_NODE",
    "PVE_TEMPLATE_VMID",
    "PVE_TEMPLATE_KIND",
    "PVE_STORAGE",
    "PVE_BRIDGE",
    "APPROVAL_SIGNING_SECRET",
    "IAC_ENV",
    "MCP_PUBLIC_URL",
    "MCP_OAUTH_ISSUER",
    "MCP_OAUTH_AUDIENCE",
    "MCP_OAUTH_JWKS_URL",
)
MCP_RUNTIME_OPTIONAL_KEYS = (
    "PVE_PORT",
    "PVE_API_URL",
    "PVE_TIMEOUT_MS",
    "PVE_CA_FILE",
    "PVE_POOL",
    "PVE_VLAN",
    "PVE_VMID_MIN",
    "PVE_VMID_MAX",
    "PVE_AGENT_READY_TIMEOUT_MS",
    "MCP_HTTP_BODY_LIMIT_BYTES",
)


class RollbackFailed(RuntimeError):
    """The candidate deployment and its rollback both failed."""


@dataclass(frozen=True)
class Release:
    app_sha: str
    image_digest: str


@dataclass(frozen=True)
class DeployState:
    current: Release | None = None
    previous: Release | None = None
    infra_sha: str | None = None
    inventory_sha: str | None = None
    last_failed: Release | None = None
    failure: str | None = None


def _sha_argument(value: str) -> str:
    if not SHA_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("app SHA must be 40 lowercase hex characters")
    return value


def _digest_argument(value: str) -> str:
    if not DIGEST_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("image digest must be an exact sha256 digest")
    return value


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Deploy one approved MCP release.")
    parser.add_argument("app_sha", type=_sha_argument)
    parser.add_argument("image_digest", type=_digest_argument)
    return parser.parse_args(argv)


def image_ref(digest: str) -> str:
    if not DIGEST_RE.fullmatch(digest):
        raise ValueError("image digest must be an exact sha256 digest")
    return f"{IMAGE_REPOSITORY}@{digest}"


def validate_release_request(
    app_sha: str,
    image_digest: str,
    main_sha: str,
    checkout_sha: str,
    dirty: bool,
) -> None:
    if not SHA_RE.fullmatch(app_sha):
        raise ValueError("app SHA must be 40 lowercase hex characters")
    image_ref(image_digest)
    if not SHA_RE.fullmatch(main_sha) or app_sha != main_sha:
        raise ValueError("app SHA is not the current ProxmoxMCP main SHA")
    if not SHA_RE.fullmatch(checkout_sha) or app_sha != checkout_sha:
        raise ValueError("app checkout does not match the requested SHA")
    if dirty:
        raise ValueError("app checkout is dirty")


def _base_child_env(_base_env: Mapping[str, str]) -> dict[str, str]:
    return {
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
    }


def sanitize_root_environment(
    environment: MutableMapping[str, str],
) -> dict[str, str]:
    sanitized = _base_child_env(environment)
    environment.clear()
    environment.update(sanitized)
    return dict(sanitized)


def allowlisted_secrets(
    exported: Mapping[str, object],
    required: Sequence[str],
    optional: Sequence[str] = (),
) -> dict[str, str]:
    missing = [name for name in required if not isinstance(exported.get(name), str) or not exported[name]]
    if missing:
        raise RuntimeError("missing required secret names: " + ", ".join(missing))
    allowed = {}
    for name in (*required, *optional):
        value = exported.get(name)
        if isinstance(value, str) and value:
            if "\x00" in value:
                raise RuntimeError(f"secret contains an invalid NUL byte: {name}")
            allowed[name] = value
    return allowed


def _run_checked(
    run: Callable[..., subprocess.CompletedProcess[str]],
    command: list[str],
    env: Mapping[str, str],
    *,
    cwd: str | None = None,
) -> str:
    result = run(
        command,
        env=dict(env),
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def prepare_app_checkout(
    requested_sha: str,
    deploy_key_path: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
) -> tuple[str, bool]:
    if not SHA_RE.fullmatch(requested_sha):
        raise ValueError("app SHA must be 40 lowercase hex characters")
    env = _base_child_env(base_env)
    env["GIT_SSH_COMMAND"] = (
        f"ssh -i {deploy_key_path} -o IdentitiesOnly=yes -o BatchMode=yes"
    )
    dirty_before = _run_checked(
        run, ["git", "-C", APP_REPO_ROOT, "status", "--porcelain"], env
    )
    if dirty_before:
        raise ValueError("app checkout is dirty before update")
    _run_checked(
        run,
        ["git", "-C", APP_REPO_ROOT, "fetch", "--force", "--prune", "origin", "main"],
        env,
    )
    _run_checked(
        run, ["git", "-C", APP_REPO_ROOT, "checkout", "--detach", requested_sha], env
    )
    checkout_sha = _run_checked(
        run, ["git", "-C", APP_REPO_ROOT, "rev-parse", "HEAD"], env
    )
    dirty = bool(
        _run_checked(
            run, ["git", "-C", APP_REPO_ROOT, "status", "--porcelain"], env
        )
    )
    return checkout_sha, dirty


def build_playbook_invocation(
    release: Release,
    *,
    infra_sha: str,
    inventory_sha: str,
    runtime_secrets: Mapping[str, str],
    registry_secrets: Mapping[str, str],
    base_env: Mapping[str, str],
) -> tuple[list[str], dict[str, str]]:
    validate_release_request(
        release.app_sha, release.image_digest, release.app_sha, release.app_sha, False
    )
    if not SHA_RE.fullmatch(infra_sha) or not SHA_RE.fullmatch(inventory_sha):
        raise ValueError("infra and inventory SHAs must be exact lowercase SHAs")
    command = [
        "ansible-playbook",
        "-i",
        FIXED_INVENTORY,
        FIXED_PLAYBOOK,
        "--limit",
        FIXED_LIMIT,
        "--tags",
        FIXED_TAG,
        "--extra-vars",
        f"proxmox_mcp_service_repo_ref={release.app_sha}",
        "--extra-vars",
        "proxmox_mcp_service_release_source=controller_archive",
        "--extra-vars",
        f"proxmox_mcp_service_controller_repo_path={APP_REPO_ROOT}",
        "--extra-vars",
        "proxmox_mcp_service_environment=production",
        "--extra-vars",
        f"proxmox_mcp_service_image={image_ref(release.image_digest)}",
        "--extra-vars",
        f"infra_ansible_deploy_sha={infra_sha}",
        "--extra-vars",
        f"infra_ansible_inventory_sha={inventory_sha}",
    ]
    child_env = _base_child_env(base_env)
    child_env.update(runtime_secrets)
    child_env.update(registry_secrets)
    return command, child_env


def _release_from_json(value: object) -> Release | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"app_sha", "image_digest"}:
        raise ValueError("invalid release state")
    release = Release(str(value["app_sha"]), str(value["image_digest"]))
    validate_release_request(
        release.app_sha, release.image_digest, release.app_sha, release.app_sha, False
    )
    return release


def read_state(path: Path = STATE_PATH) -> DeployState:
    if not path.exists():
        return DeployState()
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ValueError("unsupported deployment state")
    return DeployState(
        current=_release_from_json(payload.get("current")),
        previous=_release_from_json(payload.get("previous")),
        infra_sha=payload.get("infra_sha"),
        inventory_sha=payload.get("inventory_sha"),
        last_failed=_release_from_json(payload.get("last_failed")),
        failure=payload.get("failure"),
    )


def write_state(state: DeployState, path: Path = STATE_PATH) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {
        "version": 1,
        **asdict(state),
    }
    file_descriptor, temporary_path = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}."
    )
    try:
        os.fchmod(file_descriptor, 0o600)
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as state_file:
            json.dump(payload, state_file, sort_keys=True)
            state_file.write("\n")
            state_file.flush()
            os.fsync(state_file.fileno())
        os.replace(temporary_path, path)
    except BaseException:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise


def execute_with_rollback(
    candidate: Release,
    deploy_runner: Callable[[Release], object],
    *,
    infra_sha: str,
    inventory_sha: str,
    state_path: Path = STATE_PATH,
) -> None:
    state = read_state(state_path)
    try:
        deploy_runner(candidate)
    except Exception as deployment_error:
        if state.current is None:
            write_state(
                DeployState(
                    current=None,
                    previous=state.previous,
                    infra_sha=infra_sha,
                    inventory_sha=inventory_sha,
                    last_failed=candidate,
                    failure="initial_deployment_failed",
                ),
                state_path,
            )
            raise
        try:
            deploy_runner(state.current)
        except Exception as rollback_error:
            write_state(
                DeployState(
                    current=state.current,
                    previous=state.previous,
                    infra_sha=infra_sha,
                    inventory_sha=inventory_sha,
                    last_failed=candidate,
                    failure="deployment_failed_rollback_failed",
                ),
                state_path,
            )
            raise RollbackFailed(
                "MCP deployment failed and previous release rollback also failed"
            ) from rollback_error
        write_state(
            DeployState(
                current=state.current,
                previous=state.previous,
                infra_sha=infra_sha,
                inventory_sha=inventory_sha,
                last_failed=candidate,
                failure="deployment_failed_rollback_succeeded",
            ),
            state_path,
        )
        raise deployment_error
    write_state(
        DeployState(
            current=candidate,
            previous=state.current if state.current != candidate else state.previous,
            infra_sha=infra_sha,
            inventory_sha=inventory_sha,
        ),
        state_path,
    )


def _validate_lock_metadata(metadata: os.stat_result, expected_uid: int) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise PermissionError("deployment lock must be a regular file")
    if metadata.st_uid != expected_uid:
        raise PermissionError("deployment lock has an unexpected owner")
    if stat.S_IMODE(metadata.st_mode) != 0o600:
        raise PermissionError("deployment lock must have mode 0600")


@contextmanager
def deployment_lock(path: str = LOCK_PATH, *, expected_uid: int = 0):
    runtime_path = os.path.dirname(path)
    lock_name = os.path.basename(path)
    try:
        os.mkdir(runtime_path, 0o700)
    except FileExistsError:
        pass
    runtime_fd = os.open(
        runtime_path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
    )
    lock_fd = None
    try:
        metadata = os.fstat(runtime_fd)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise PermissionError("deployment runtime directory is unsafe")
        lock_fd = os.open(
            lock_name,
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=runtime_fd,
        )
        _validate_lock_metadata(os.fstat(lock_fd), expected_uid)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("MCP deployment is already in progress") from error
        yield
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(runtime_fd)


def main(argv: Sequence[str] | None = None) -> int:
    # The orchestration boundary is installed only after its controller-side
    # identities and repository contracts have been configured by Ansible.
    arguments = parse_args(argv)
    raise RuntimeError(
        f"deployer bootstrap is incomplete for {arguments.app_sha}; refusing deployment"
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (
        json.JSONDecodeError,
        OSError,
        RollbackFailed,
        RuntimeError,
        subprocess.CalledProcessError,
        ValueError,
    ) as error:
        print(f"proxmox-mcp-deploy: {error}", file=sys.stderr)
        raise SystemExit(1)
