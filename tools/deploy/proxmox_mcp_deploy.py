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
import urllib.parse
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Mapping, MutableMapping, Sequence


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_REPOSITORY = "ghcr.io/viniclus/proxmox-mcp-broker"
APP_REPO_ROOT = "/srv/proxmox-mcp-source"
APP_RUNTIME_MANIFEST_PATH = "config/infisical/proxmox-secrets.json"
INFRA_REPO_ROOT = "/srv/infra-ansible"
INVENTORY_REPO_ROOT = "/srv/infra-ansible-inventory"
FIXED_INVENTORY = "/srv/infra-ansible-inventory/inventories/prod/hosts.yml"
FIXED_PLAYBOOK = "playbooks/proxmox-mcp-service.yml"
FIXED_LIMIT = "proxmox-mcp-lxc"
FIXED_TAG = "proxmox_mcp_service"
LOCK_PATH = "/run/infra-ansible/deploy.lock"
STATE_PATH = Path("/var/lib/proxmox-mcp-deploy/state.json")
CONFIG_PATH = Path("/etc/proxmox-mcp-deploy.env")
RUNTIME_DIR = Path("/run/proxmox-mcp-deploy")
APP_REPO_URL = "git@github.com:VINIClUS/ProxmoxMCP.git"
INVENTORY_VALIDATOR = (
    "/srv/infra-ansible-inventory/tests/Validate-InventoryScaffold.ps1"
)

INFRA_REQUIRED_KEYS = (
    "PROXMOX_MCP_DEPLOY_KEY",
    "PROXMOX_MCP_SSH_PRIVATE_KEY",
    "GHCR_READ_USERNAME",
    "GHCR_READ_TOKEN",
)
class RollbackFailed(RuntimeError):
    """The candidate deployment and its rollback both failed."""


class RecoveryRequired(RuntimeError):
    """A durable pending transaction requires a recovery-only invocation."""


@dataclass(frozen=True)
class Release:
    app_sha: str
    image_digest: str


@dataclass(frozen=True)
class RuntimeContract:
    secret_path: str
    required: tuple[str, ...]
    optional: tuple[str, ...]


@dataclass(frozen=True)
class InfisicalIdentity:
    project_id: str
    environment: str
    client_id: str
    client_secret: str


@dataclass(frozen=True)
class DeployConfig:
    domain: str
    infra: InfisicalIdentity
    mcp: InfisicalIdentity


@dataclass(frozen=True)
class DeployState:
    current: Release | None = None
    previous: Release | None = None
    infra_sha: str | None = None
    inventory_sha: str | None = None
    last_failed: Release | None = None
    failure: str | None = None
    pending: Release | None = None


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


_CONFIG_KEYS = (
    "INFISICAL_DOMAIN",
    "INFRA_INFISICAL_PROJECT_ID",
    "INFRA_INFISICAL_ENVIRONMENT",
    "INFRA_INFISICAL_CLIENT_ID",
    "INFRA_INFISICAL_CLIENT_SECRET",
    "MCP_INFISICAL_PROJECT_ID",
    "MCP_INFISICAL_ENVIRONMENT",
    "MCP_INFISICAL_CLIENT_ID",
    "MCP_INFISICAL_CLIENT_SECRET",
)


def load_config(path: Path = CONFIG_PATH) -> DeployConfig:
    values: dict[str, str] = {}
    for line_number, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not raw_line or raw_line.startswith("#"):
            continue
        if "=" not in raw_line:
            raise ValueError(f"invalid deployment config line {line_number}")
        key, value = raw_line.split("=", 1)
        if key not in _CONFIG_KEYS:
            raise ValueError(f"unexpected deployment config key: {key}")
        if key in values:
            raise ValueError(f"duplicate deployment config key: {key}")
        if not value or "\x00" in value or "\n" in value or "\r" in value:
            raise ValueError(f"invalid deployment config value: {key}")
        values[key] = value
    missing = [key for key in _CONFIG_KEYS if key not in values]
    if missing:
        raise ValueError("missing deployment config keys: " + ", ".join(missing))
    parsed_domain = urllib.parse.urlsplit(values["INFISICAL_DOMAIN"])
    try:
        parsed_port = parsed_domain.port
    except ValueError as error:
        raise ValueError("INFISICAL_DOMAIN must be a clean HTTPS origin") from error
    canonical_origin = urllib.parse.urlunsplit(
        ("https", parsed_domain.netloc, "", "", "")
    )
    if (
        parsed_domain.scheme != "https"
        or not parsed_domain.hostname
        or parsed_domain.username is not None
        or parsed_domain.password is not None
        or parsed_domain.path
        or parsed_domain.query
        or parsed_domain.fragment
        or parsed_port is not None and not 1 <= parsed_port <= 65535
        or values["INFISICAL_DOMAIN"] != canonical_origin
    ):
        raise ValueError("INFISICAL_DOMAIN must be a clean HTTPS origin")
    if (
        values["INFRA_INFISICAL_PROJECT_ID"]
        == values["MCP_INFISICAL_PROJECT_ID"]
        or values["INFRA_INFISICAL_CLIENT_ID"]
        == values["MCP_INFISICAL_CLIENT_ID"]
    ):
        raise ValueError("infra and MCP Infisical identities must be separate")
    return DeployConfig(
        domain=values["INFISICAL_DOMAIN"],
        infra=InfisicalIdentity(
            values["INFRA_INFISICAL_PROJECT_ID"],
            values["INFRA_INFISICAL_ENVIRONMENT"],
            values["INFRA_INFISICAL_CLIENT_ID"],
            values["INFRA_INFISICAL_CLIENT_SECRET"],
        ),
        mcp=InfisicalIdentity(
            values["MCP_INFISICAL_PROJECT_ID"],
            values["MCP_INFISICAL_ENVIRONMENT"],
            values["MCP_INFISICAL_CLIENT_ID"],
            values["MCP_INFISICAL_CLIENT_SECRET"],
        ),
    )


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


def allowlisted_runtime_secrets(
    exported: Mapping[str, object], contract: RuntimeContract
) -> dict[str, str]:
    allowed = allowlisted_secrets(exported, contract.required, contract.optional)
    for name, value in allowed.items():
        if "\r" in value or "\n" in value:
            raise RuntimeError(f"application runtime value contains CR or LF: {name}")
    return allowed


def _normalize_infisical_export(exported: object) -> dict[str, str]:
    if isinstance(exported, dict):
        return {str(key): str(value) for key, value in exported.items()}
    if not isinstance(exported, list):
        raise RuntimeError("Infisical export did not return an object or list")
    normalized = {}
    for item in exported:
        if not isinstance(item, dict):
            raise RuntimeError("Infisical export contains an invalid record")
        key, value = item.get("key"), item.get("value")
        if not isinstance(key, str) or not key or not isinstance(value, str):
            raise RuntimeError("Infisical export contains an invalid record")
        if key in normalized:
            raise RuntimeError(f"Infisical export contains duplicate key: {key}")
        normalized[key] = value
    return normalized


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


def parse_runtime_contract(manifest: object) -> RuntimeContract:
    if not isinstance(manifest, dict):
        raise ValueError("application runtime manifest must be an object")
    if manifest.get("pathTemplate") != "/":
        raise ValueError("application runtime manifest must use the root path")

    runtime_contract = manifest.get("runtimeContract")
    if not isinstance(runtime_contract, dict) or set(runtime_contract) != {
        "version",
        "production",
    }:
        raise ValueError("application runtime contract schema is invalid")
    if (
        isinstance(runtime_contract["version"], bool)
        or runtime_contract["version"] != 1
    ):
        raise ValueError("unsupported application runtime contract schema version")

    production = runtime_contract["production"]
    if not isinstance(production, dict) or set(production) != {
        "required",
        "optional",
    }:
        raise ValueError("production runtime contract schema is invalid")
    required = production["required"]
    optional = production["optional"]
    if (
        not isinstance(required, list)
        or not required
        or not isinstance(optional, list)
    ):
        raise ValueError("production runtime name lists are invalid")

    names = (*required, *optional)
    if any(
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Z][A-Z0-9_]*", name)
        for name in names
    ):
        raise ValueError("application contract contains an invalid runtime name")
    if len(set(required)) != len(required) or len(set(optional)) != len(optional):
        raise ValueError("application contract contains a duplicate runtime name")
    if set(required) & set(optional):
        raise ValueError("runtime name cannot be both required and optional")

    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise ValueError("application runtime manifest entries are invalid")
    entry_targets: set[str] = set()
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("target"), str)
            or not isinstance(entry.get("source"), str)
        ):
            raise ValueError("application runtime manifest entries are invalid")
        entry_targets.add(entry["target"])
    missing_entries = set(names) - entry_targets
    if missing_entries:
        raise ValueError(
            "runtime name is missing manifest entry: "
            + ", ".join(sorted(missing_entries))
        )
    return RuntimeContract("/", tuple(required), tuple(optional))


def load_runtime_contract(
    app_sha: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
) -> RuntimeContract:
    if not SHA_RE.fullmatch(app_sha):
        raise ValueError("app SHA must be 40 lowercase hex characters")
    raw_manifest = _run_checked(
        run,
        [
            "git",
            "-C",
            APP_REPO_ROOT,
            "show",
            f"{app_sha}:{APP_RUNTIME_MANIFEST_PATH}",
        ],
        _base_child_env(base_env),
    )
    return parse_runtime_contract(json.loads(raw_manifest))


def export_infisical_path(
    domain: str,
    identity: InfisicalIdentity,
    secret_path: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
) -> dict[str, str]:
    if not re.fullmatch(r"/[A-Za-z0-9_/-]*", secret_path):
        raise ValueError("Infisical path is invalid")
    auth_env = _base_child_env(base_env)
    auth_env.update(
        {
            "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID": identity.client_id,
            "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET": identity.client_secret,
        }
    )
    token = _run_checked(
        run,
        [
            "infisical",
            "login",
            "--method=universal-auth",
            "--silent",
            "--plain",
            "--domain",
            domain,
        ],
        auth_env,
    )
    if not token:
        raise RuntimeError("Infisical Universal Auth returned an empty token")
    export_env = dict(auth_env)
    export_env["INFISICAL_TOKEN"] = token
    raw = _run_checked(
        run,
        [
            "infisical",
            "export",
            "--silent",
            "--domain",
            domain,
            "--projectId",
            identity.project_id,
            "--env",
            identity.environment,
            "--path",
            secret_path,
            "--format=json",
        ],
        export_env,
    )
    return _normalize_infisical_export(json.loads(raw))


@contextmanager
def temporary_deploy_key(value: str, runtime_dir: Path = RUNTIME_DIR):
    if not value or "\x00" in value:
        raise ValueError("deploy key is empty or invalid")
    runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix="app-deploy-key.", dir=runtime_dir)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as key_file:
            key_file.write(value.rstrip("\n") + "\n")
            key_file.flush()
            os.fsync(key_file.fileno())
        yield path
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def cleanup_stale_runtime_keys(
    runtime_dir: Path = RUNTIME_DIR,
    *,
    expected_uid: int = 0,
) -> None:
    try:
        runtime_dir.mkdir(mode=0o700)
    except FileExistsError:
        pass
    metadata = runtime_dir.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != expected_uid
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise RecoveryRequired("MCP runtime directory is unsafe for key cleanup")
    stale_entries = []
    for entry in runtime_dir.iterdir():
        if not entry.name.startswith("app-deploy-key."):
            continue
        entry_metadata = entry.lstat()
        expected_mode = 0o644 if entry.name.endswith(".pub") else 0o600
        if (
            not stat.S_ISREG(entry_metadata.st_mode)
            or entry_metadata.st_uid != expected_uid
            or stat.S_IMODE(entry_metadata.st_mode) != expected_mode
        ):
            raise RecoveryRequired("stale runtime key has unsafe metadata")
        stale_entries.append(entry)
    for entry in stale_entries:
        entry.unlink()


@contextmanager
def temporary_mcp_ssh_key_pair(
    value: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
    runtime_dir: Path = RUNTIME_DIR,
):
    with temporary_deploy_key(value, runtime_dir) as private_path:
        public_path = private_path + ".pub"
        try:
            public_key = _run_checked(
                run,
                ["ssh-keygen", "-y", "-f", private_path],
                _base_child_env(base_env),
            )
            if not re.fullmatch(
                r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) "
                r"[A-Za-z0-9+/]+=*(?: [^\r\n]*)?",
                public_key,
            ):
                raise ValueError("derived MCP SSH public key is invalid")
            fd = os.open(
                public_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC,
                0o644,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as public_file:
                public_file.write(public_key + "\n")
                public_file.flush()
                os.fsync(public_file.fileno())
            yield private_path, public_path
        finally:
            try:
                os.unlink(public_path)
            except FileNotFoundError:
                pass


def prepare_app_checkout(
    requested_sha: str,
    deploy_key_path: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
) -> tuple[str, str, bool]:
    if not SHA_RE.fullmatch(requested_sha):
        raise ValueError("app SHA must be 40 lowercase hex characters")
    env = _base_child_env(base_env)
    env["GIT_SSH_COMMAND"] = (
        f"ssh -i {deploy_key_path} -o IdentitiesOnly=yes -o BatchMode=yes "
        "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/root/.ssh/known_hosts"
    )
    origin = _run_checked(
        run,
        ["git", "-C", APP_REPO_ROOT, "remote", "get-url", "origin"],
        env,
    )
    if origin != APP_REPO_URL:
        raise ValueError("app origin is not the fixed private repository")
    dirty_before = _run_checked(
        run, ["git", "-C", APP_REPO_ROOT, "status", "--porcelain"], env
    )
    if dirty_before:
        raise ValueError("app checkout is dirty before update")
    _run_checked(
        run,
        [
            "git",
            "-C",
            APP_REPO_ROOT,
            "fetch",
            "--force",
            "--prune",
            "origin",
            "+refs/heads/main:refs/remotes/origin/main",
        ],
        env,
    )
    fetched_main = _run_checked(
        run,
        ["git", "-C", APP_REPO_ROOT, "rev-parse", "refs/remotes/origin/main"],
        env,
    )
    fetch_head = _run_checked(
        run, ["git", "-C", APP_REPO_ROOT, "rev-parse", "FETCH_HEAD"], env
    )
    if (
        not SHA_RE.fullmatch(fetched_main)
        or fetched_main != fetch_head
        or requested_sha != fetched_main
    ):
        raise ValueError("requested SHA does not match the single fetched main ref")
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
    return fetched_main, checkout_sha, dirty


def prepare_controller_context(
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
) -> tuple[str, str]:
    env = _base_child_env(base_env)
    if _run_checked(
        run, ["git", "-C", INFRA_REPO_ROOT, "status", "--porcelain"], env
    ):
        raise ValueError("infra checkout is dirty")
    _run_checked(
        run,
        ["git", "-C", INFRA_REPO_ROOT, "fetch", "--force", "--prune", "origin", "main"],
        env,
    )
    infra_sha = _run_checked(
        run, ["git", "-C", INFRA_REPO_ROOT, "rev-parse", "HEAD"], env
    )
    infra_main_sha = _run_checked(
        run, ["git", "-C", INFRA_REPO_ROOT, "rev-parse", "origin/main"], env
    )
    if not SHA_RE.fullmatch(infra_sha) or infra_sha != infra_main_sha:
        raise ValueError("installed infra checkout is not current main")

    inventory_env = dict(env)
    inventory_env["GIT_SSH_COMMAND"] = (
        "ssh -i /etc/infra-ansible-deploy/inventory-deploy-key "
        "-o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes "
        "-o UserKnownHostsFile=/root/.ssh/known_hosts"
    )
    if _run_checked(
        run,
        ["git", "-C", INVENTORY_REPO_ROOT, "status", "--porcelain"],
        inventory_env,
    ):
        raise ValueError("inventory checkout is dirty")
    _run_checked(
        run,
        [
            "git",
            "-C",
            INVENTORY_REPO_ROOT,
            "fetch",
            "--force",
            "--prune",
            "origin",
            "main",
        ],
        inventory_env,
    )
    _run_checked(
        run,
        [
            "git",
            "-C",
            INVENTORY_REPO_ROOT,
            "checkout",
            "--detach",
            "origin/main",
        ],
        inventory_env,
    )
    inventory_sha = _run_checked(
        run, ["git", "-C", INVENTORY_REPO_ROOT, "rev-parse", "HEAD"], inventory_env
    )
    if not SHA_RE.fullmatch(inventory_sha):
        raise ValueError("inventory checkout did not resolve to an exact SHA")
    if _run_checked(
        run,
        ["git", "-C", INVENTORY_REPO_ROOT, "status", "--porcelain"],
        inventory_env,
    ):
        raise ValueError("inventory checkout is dirty after update")
    _run_checked(
        run,
        ["pwsh", "-NoProfile", "-File", INVENTORY_VALIDATOR],
        inventory_env,
        cwd=INVENTORY_REPO_ROOT,
    )
    _run_checked(
        run,
        ["ansible-inventory", "-i", FIXED_INVENTORY, "--list"],
        inventory_env,
        cwd=INFRA_REPO_ROOT,
    )
    return infra_sha, inventory_sha


def build_playbook_invocation(
    release: Release,
    *,
    runtime_contract: RuntimeContract,
    infra_sha: str,
    inventory_sha: str,
    runtime_secrets: Mapping[str, str],
    registry_secrets: Mapping[str, str],
    private_key_path: str,
    public_key_path: str,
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
        "--private-key",
        private_key_path,
        "--extra-vars",
        json.dumps(
            {
                "proxmox_mcp_service_required_env_names": list(
                    runtime_contract.required
                ),
                "proxmox_mcp_service_optional_env_names": list(
                    runtime_contract.optional
                ),
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        "--extra-vars",
        f"proxmox_mcp_service_repo_ref={release.app_sha}",
        "--extra-vars",
        f"proxmox_mcp_service_ssh_public_key_file={public_key_path}",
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
    child_env["PROXMOX_MCP_RUNTIME_JSON"] = json.dumps(
        dict(runtime_secrets), separators=(",", ":"), sort_keys=True
    )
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
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise PermissionError("deployment state must be a regular file")
        if metadata.st_uid != os.geteuid():
            raise PermissionError("deployment state has an unexpected owner")
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise PermissionError("deployment state must have mode 0600")
        with os.fdopen(descriptor, "r", encoding="utf-8") as state_file:
            descriptor = -1
            payload = json.load(state_file)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ValueError("unsupported deployment state")
    return DeployState(
        current=_release_from_json(payload.get("current")),
        previous=_release_from_json(payload.get("previous")),
        infra_sha=payload.get("infra_sha"),
        inventory_sha=payload.get("inventory_sha"),
        last_failed=_release_from_json(payload.get("last_failed")),
        failure=payload.get("failure"),
        pending=_release_from_json(payload.get("pending")),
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
        directory_fd = os.open(
            path.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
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
    if state.pending is not None:
        if state.current is None:
            raise RecoveryRequired(
                "pending first deployment has no prior current release"
            )
        try:
            deploy_runner(state.current)
        except Exception as recovery_error:
            write_state(
                DeployState(
                    current=state.current,
                    previous=state.previous,
                    infra_sha=infra_sha,
                    inventory_sha=inventory_sha,
                    last_failed=state.pending,
                    failure="pending_deployment_recovery_failed",
                    pending=state.pending,
                ),
                state_path,
            )
            raise RecoveryRequired("pending deployment recovery failed") from recovery_error
        write_state(
            DeployState(
                current=state.current,
                previous=state.previous,
                infra_sha=infra_sha,
                inventory_sha=inventory_sha,
                last_failed=state.pending,
                failure="pending_deployment_recovered",
                pending=None,
            ),
            state_path,
        )
        raise RecoveryRequired("pending deployment recovered; rerun the release")

    write_state(
        DeployState(
            current=state.current,
            previous=state.previous,
            infra_sha=infra_sha,
            inventory_sha=inventory_sha,
            last_failed=state.last_failed,
            failure=None,
            pending=candidate,
        ),
        state_path,
    )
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
                    pending=candidate,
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
                    pending=candidate,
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
                pending=None,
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
            pending=None,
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


def deploy_release(
    app_sha: str,
    image_digest: str,
    *,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    base_env: MutableMapping[str, str] | None = None,
) -> None:
    validate_release_request(app_sha, image_digest, app_sha, app_sha, False)
    root_environment = os.environ if base_env is None else base_env
    environment = sanitize_root_environment(root_environment)
    with deployment_lock():
        cleanup_stale_runtime_keys(RUNTIME_DIR)
        config = load_config()
        infra_export = export_infisical_path(
            config.domain,
            config.infra,
            "/proxmox-mcp-deploy",
            run,
            environment,
        )
        infra_secrets = allowlisted_secrets(infra_export, INFRA_REQUIRED_KEYS)
        with temporary_deploy_key(
            infra_secrets["PROXMOX_MCP_DEPLOY_KEY"], RUNTIME_DIR
        ) as key_path:
            main_sha, checkout_sha, dirty = prepare_app_checkout(
                app_sha, key_path, run, environment
            )
            validate_release_request(
                app_sha, image_digest, main_sha, checkout_sha, dirty
            )
            infra_sha, inventory_sha = prepare_controller_context(run, environment)
            registry_secrets = {
                key: infra_secrets[key]
                for key in ("GHCR_READ_USERNAME", "GHCR_READ_TOKEN")
            }
            with temporary_mcp_ssh_key_pair(
                infra_secrets["PROXMOX_MCP_SSH_PRIVATE_KEY"],
                run,
                environment,
                RUNTIME_DIR,
            ) as (private_key_path, public_key_path):

                def deploy_runner(candidate: Release) -> None:
                    runtime_contract = load_runtime_contract(
                        candidate.app_sha, run, environment
                    )
                    mcp_export = export_infisical_path(
                        config.domain,
                        config.mcp,
                        runtime_contract.secret_path,
                        run,
                        environment,
                    )
                    runtime_secrets = allowlisted_runtime_secrets(
                        mcp_export,
                        runtime_contract,
                    )
                    command, child_env = build_playbook_invocation(
                        candidate,
                        runtime_contract=runtime_contract,
                        infra_sha=infra_sha,
                        inventory_sha=inventory_sha,
                        runtime_secrets=runtime_secrets,
                        registry_secrets=registry_secrets,
                        private_key_path=private_key_path,
                        public_key_path=public_key_path,
                        base_env=environment,
                    )
                    _run_checked(run, command, child_env, cwd=INFRA_REPO_ROOT)

                execute_with_rollback(
                    Release(app_sha, image_digest),
                    deploy_runner,
                    infra_sha=infra_sha,
                    inventory_sha=inventory_sha,
                )


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    deploy_release(arguments.app_sha, arguments.image_digest)
    return 0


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
