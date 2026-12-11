#!/usr/bin/python3 -I
"""Run the one fixed production deployment accepted from GitHub Actions.

The runner names two exact commits: the public infra-ansible main SHA and the
private inventory main SHA. Each must be the current tip of its main branch and
is checked out by SHA, never by branch name.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Mapping, MutableMapping, NamedTuple, Sequence

import yaml


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PUBLIC_REPO_ROOT = "/srv/infra-ansible"
INVENTORY_REPO_ROOT = "/srv/infra-ansible-inventory"
FIXED_INVENTORY = "/srv/infra-ansible-inventory/inventories/prod/hosts.yml"
INVENTORY_VALIDATOR = (
    "/srv/infra-ansible-inventory/tests/Validate-InventoryScaffold.ps1"
)
VAULT_PASSWORD_FILE = "/etc/infra-ansible-deploy/vault-pass"
HEALTH_VAULT_FILE = (
    "/srv/infra-ansible-inventory/inventories/prod/group_vars/"
    "local_validation/vault.yml"
)
RUNTIME_DIR = "/run/infra-ansible"
LOCK_PATH = "/run/infra-ansible/deploy.lock"
STATE_PATH = "/var/lib/infra-ansible-deploy/inventory-state.json"
SYSTEM_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
GITHUB_MAIN_URL = (
    "https://api.github.com/repos/VINIClUS/infra-ansible/git/ref/heads/main"
)
EXTERNAL_HEALTH_URL = "https://ansible.vinisantana.com/api/ping"
# The shared core collection. Only this URL may be installed by root, and only
# at the X.Y.Z tag pinned by the checked-out requirements.yml. Nothing here may
# change per release: the installed copy of this script is refreshed by hand.
CORE_REPO_URL = "https://github.com/VINIClUS/infra-ansible-core.git"
CORE_NAMESPACE = "viniclus"
CORE_NAME = "infra_core"
CORE_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
REQUIREMENTS_PATH = "/srv/infra-ansible/requirements.yml"
COLLECTIONS_PATH = "/srv/infra-ansible/.ansible/collections"
COLLECTION_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_]*\.[a-z0-9][a-z0-9_]*$")
COLLECTIONS_LOCK_RECORD = ".infra-ansible-lock.json"
CORE_TAGS_PATH = "/var/lib/infra-ansible-deploy/core-tags.json"


class RunSpec(NamedTuple):
    playbook: str
    limit: str
    tags: str


FIXED_RUNS = (
    RunSpec(
        "playbooks/deploy-ansible-controller.yml",
        "ansible",
        "semaphore_controller,monitoring_agent",
    ),
    RunSpec("playbooks/edge-proxy-route.yml", "nginx", "edge_proxy_route"),
    RunSpec(
        "playbooks/cloudflare-access.yml",
        "localhost",
        "cloudflare_access_application",
    ),
)
FIXED_ROLLBACK = RunSpec(
    "playbooks/rollback-ansible-controller.yml",
    "ansible",
    "semaphore_controller_rollback",
)

# The fixed set of playbook runs this boundary will ever execute. Ansible
# itself scopes which secrets each run can see (via inventory group
# membership); this allowlist only fixes *which playbook/limit/tags* may
# run, matching the narrow contract the sudoers rule grants the runner.
_ALLOWED_RUNS = frozenset((*FIXED_RUNS, FIXED_ROLLBACK))
_HEALTH_VAULT_KEYS = (
    "vault_cloudflare_access_client_id",
    "vault_cloudflare_access_client_secret",
)
_HEALTH_PROGRAM = """
import os
import sys
import urllib.request

request = urllib.request.Request(
    "https://ansible.vinisantana.com/api/ping",
    headers={
        "CF-Access-Client-Id": os.environ["CLOUDFLARE_ACCESS_CLIENT_ID"],
        "CF-Access-Client-Secret": os.environ["CLOUDFLARE_ACCESS_CLIENT_SECRET"],
        "User-Agent": "infra-ansible-deploy/1",
    },
)
with urllib.request.urlopen(request, timeout=15) as response:
    body = response.read().decode("utf-8").strip()
    if response.status != 200 or body != "pong":
        raise SystemExit("external Semaphore health check failed")
""".strip()


class RollbackFailed(RuntimeError):
    """The post-switch operation and the required rollback both failed."""


def _exact_sha_argument(value: str) -> str:
    if not SHA_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "SHA must be exactly 40 lowercase hex characters"
        )
    return value


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Deploy exactly one validated infra-ansible main SHA with the "
            "current private inventory main SHA."
        )
    )
    parser.add_argument("requested_sha", type=_exact_sha_argument)
    parser.add_argument("inventory_sha", type=_exact_sha_argument)
    return parser.parse_args(argv)


def validate_request(
    requested_sha: str,
    main_sha: str,
    checkout_sha: str,
    dirty: bool,
) -> None:
    """Reject everything except one clean checkout of the current main SHA."""

    if not SHA_RE.fullmatch(requested_sha):
        raise ValueError("requested SHA must be exactly 40 lowercase hex characters")
    if not SHA_RE.fullmatch(main_sha):
        raise ValueError("GitHub main did not resolve to an exact SHA")
    if not SHA_RE.fullmatch(checkout_sha):
        raise ValueError("public checkout did not resolve to an exact SHA")
    if requested_sha != main_sha:
        raise ValueError("requested SHA is not the current public main SHA")
    if requested_sha != checkout_sha:
        raise ValueError("public checkout does not match the requested SHA")
    if dirty:
        raise ValueError("public checkout is dirty")


def validate_inventory_request(
    requested_inventory_sha: str,
    inventory_main_sha: str,
    checkout_sha: str,
    dirty: bool,
) -> None:
    """Reject everything except one clean checkout of the current inventory main SHA."""

    if not SHA_RE.fullmatch(requested_inventory_sha):
        raise ValueError(
            "requested inventory SHA must be exactly 40 lowercase hex characters"
        )
    if not SHA_RE.fullmatch(inventory_main_sha):
        raise ValueError("private inventory main did not resolve to an exact SHA")
    if not SHA_RE.fullmatch(checkout_sha):
        raise ValueError("private inventory did not resolve to an exact SHA")
    if requested_inventory_sha != inventory_main_sha:
        raise ValueError("requested inventory SHA is not the current inventory main SHA")
    if requested_inventory_sha != checkout_sha:
        raise ValueError("private inventory checkout does not match the requested SHA")
    if dirty:
        raise ValueError("private inventory checkout is dirty")


def _base_child_env(_base_env: Mapping[str, str]) -> dict[str, str]:
    return {
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
    }


def sanitize_root_environment(
    environment: MutableMapping[str, str],
) -> dict[str, str]:
    """Discard all caller-controlled process environment values."""

    sanitized = _base_child_env(environment)
    environment.clear()
    environment.update(sanitized)
    return dict(sanitized)


def build_github_opener():
    tls_context = ssl.create_default_context(cafile=SYSTEM_CA_BUNDLE)
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls_context),
    )


def fetch_public_main_sha(
    open_url: Callable[..., object] | None = None,
) -> str:
    request = urllib.request.Request(
        GITHUB_MAIN_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "infra-ansible-deploy/1",
        },
    )
    transport = build_github_opener().open if open_url is None else open_url
    with transport(request, timeout=15) as response:
        payload = json.loads(response.read().decode("utf-8"))
    try:
        main_sha = payload["object"]["sha"]
    except (KeyError, TypeError) as error:
        raise ValueError("GitHub main response did not contain object.sha") from error
    if not isinstance(main_sha, str) or not SHA_RE.fullmatch(main_sha):
        raise ValueError("GitHub main response contained an invalid SHA")
    return main_sha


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


def prepare_public_checkout(
    requested_sha: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
) -> tuple[str, bool]:
    if not SHA_RE.fullmatch(requested_sha):
        raise ValueError("requested SHA must be exactly 40 lowercase hex characters")
    env = _base_child_env(base_env)
    preexisting_changes = _run_checked(
        run, ["git", "-C", PUBLIC_REPO_ROOT, "status", "--porcelain"], env
    )
    if preexisting_changes:
        raise ValueError("public checkout is dirty before update")
    _run_checked(
        run,
        ["git", "-C", PUBLIC_REPO_ROOT, "fetch", "--force", "--prune", "origin", "main"],
        env,
    )
    _run_checked(
        run,
        ["git", "-C", PUBLIC_REPO_ROOT, "checkout", "--detach", requested_sha],
        env,
    )
    checkout_sha = _run_checked(
        run, ["git", "-C", PUBLIC_REPO_ROOT, "rev-parse", "HEAD"], env
    )
    dirty = bool(
        _run_checked(
            run, ["git", "-C", PUBLIC_REPO_ROOT, "status", "--porcelain"], env
        )
    )
    return checkout_sha, dirty


def prepare_private_inventory(
    requested_inventory_sha: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
    *,
    vault_password_file: str = VAULT_PASSWORD_FILE,
) -> str:
    if not SHA_RE.fullmatch(requested_inventory_sha):
        raise ValueError(
            "requested inventory SHA must be exactly 40 lowercase hex characters"
        )
    env = _base_child_env(base_env)
    env["GIT_SSH_COMMAND"] = (
        "ssh -i /etc/infra-ansible-deploy/inventory-deploy-key "
        "-o IdentitiesOnly=yes -o BatchMode=yes"
    )
    _run_checked(
        run,
        ["git", "-C", INVENTORY_REPO_ROOT, "fetch", "--force", "--prune", "origin", "main"],
        env,
    )
    inventory_main_sha = _run_checked(
        run,
        [
            "git", "-C", INVENTORY_REPO_ROOT,
            "rev-parse", "--verify", "refs/remotes/origin/main^{commit}",
        ],
        env,
    )
    # Refuse an older (or unpublished) inventory before touching the checkout,
    # exactly like the public SHA: the runner may only name the current tip.
    validate_inventory_request(
        requested_inventory_sha, inventory_main_sha, requested_inventory_sha, False
    )
    _run_checked(
        run,
        ["git", "-C", INVENTORY_REPO_ROOT, "checkout", "--detach", requested_inventory_sha],
        env,
    )
    inventory_sha = _run_checked(
        run, ["git", "-C", INVENTORY_REPO_ROOT, "rev-parse", "HEAD"], env
    )
    dirty = bool(
        _run_checked(
            run, ["git", "-C", INVENTORY_REPO_ROOT, "status", "--porcelain"], env
        )
    )
    validate_inventory_request(
        requested_inventory_sha, inventory_main_sha, inventory_sha, dirty
    )
    # The validator shells out to ansible-inventory internally and resolves
    # the vault password through the inventory repo's own ansible.cfg
    # (tools/vault/get-vault-pass.sh); point it at the controller's password
    # file by path, never by value, to keep it out of this subprocess's env.
    validator_env = dict(env)
    validator_env["ANSIBLE_VAULT_PASSWORD_FILE"] = vault_password_file
    _run_checked(
        run,
        ["pwsh", "-NoProfile", "-File", INVENTORY_VALIDATOR],
        validator_env,
        cwd=INVENTORY_REPO_ROOT,
    )
    _run_checked(
        run,
        [
            "ansible-inventory",
            "-i",
            FIXED_INVENTORY,
            "--list",
            "--vault-password-file",
            vault_password_file,
        ],
        env,
        cwd=PUBLIC_REPO_ROOT,
    )
    return inventory_sha


def read_requirements(path: str = REQUIREMENTS_PATH) -> tuple[str, dict[str, str]]:
    """Return the core tag and the exact Galaxy pins of the checked-out requirements.yml.

    Every entry must be exact: either ``{name: <namespace.collection>, version: X.Y.Z}``
    or the core git entry ``{name: CORE_REPO_URL, type: git, version: X.Y.Z}``.
    """

    document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {"collections"}:
        raise ValueError("requirements.yml must hold only a collections list")
    collections = document["collections"]
    if not isinstance(collections, list):
        raise ValueError("requirements.yml has no collections list")
    core_versions: list[str] = []
    pins: dict[str, str] = {}
    for entry in collections:
        if not isinstance(entry, dict):
            raise ValueError("every requirements.yml entry must be a mapping")
        name, version = entry.get("name"), entry.get("version")
        if not isinstance(version, str) or not CORE_VERSION_RE.fullmatch(version):
            raise ValueError(f"{name}: version must be an exact X.Y.Z")
        if name == CORE_REPO_URL:
            if set(entry) != {"name", "type", "version"} or entry["type"] != "git":
                raise ValueError(
                    "core collection pin must be exactly name, type: git and version"
                )
            core_versions.append(version)
            continue
        if (
            set(entry) != {"name", "version"}
            or not isinstance(name, str)
            or not COLLECTION_NAME_RE.fullmatch(name)
        ):
            raise ValueError(
                f"{name}: entry must be exactly name: <namespace.collection> and version"
            )
        if name in pins or name == f"{CORE_NAMESPACE}.{CORE_NAME}":
            raise ValueError(f"{name} is pinned more than once")
        pins[name] = version
    if len(core_versions) != 1:
        raise ValueError("requirements.yml must pin the core collection exactly once")
    return core_versions[0], pins


def resolve_core_tag(
    version: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
) -> str:
    """Resolve the pinned tag to the one commit it names on the core remote."""

    if not CORE_VERSION_RE.fullmatch(version):
        raise ValueError("core collection version must be an exact X.Y.Z tag")
    tag_ref = f"refs/tags/{version}"
    peeled_ref = f"{tag_ref}^{{}}"
    output = _run_checked(
        run,
        ["git", "ls-remote", "--tags", CORE_REPO_URL, tag_ref, peeled_ref],
        _base_child_env(base_env),
    )
    refs: dict[str, str] = {}
    for line in output.splitlines():
        sha, _, ref = line.partition("\t")
        if ref in refs:
            raise ValueError(f"core tag {version} was listed twice")
        refs[ref] = sha
    commit = refs.get(peeled_ref, refs.get(tag_ref))
    if set(refs) - {tag_ref, peeled_ref} or commit is None or not SHA_RE.fullmatch(commit):
        raise ValueError(f"core tag {version} did not resolve to exactly one commit")
    return commit


def pin_core_tag(version: str, commit: str, path: str = CORE_TAGS_PATH) -> None:
    """Refuse a tag that moved since this controller first saw it."""

    try:
        seen = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        seen = {}
    if not isinstance(seen, dict):
        raise ValueError("core tag record is not a mapping")
    if version in seen:
        if seen[version] != commit:
            raise ValueError(
                f"core tag {version} moved from {seen[version]} to {commit}"
            )
        return
    _write_private_json(path, {**seen, version: commit})


def _installed_collections(collections_path: str | Path) -> dict[str, str]:
    installed: dict[str, str] = {}
    for manifest in sorted(Path(collections_path).glob("ansible_collections/*/*/MANIFEST.json")):
        info = json.loads(manifest.read_text(encoding="utf-8")).get("collection_info")
        if not isinstance(info, dict):
            raise ValueError(f"{manifest} has no collection_info")
        installed[f"{info.get('namespace')}.{info.get('name')}"] = info.get("version")
    return installed


def _installed_lock_matches(collections_path: str, record: Mapping[str, object]) -> bool:
    try:
        recorded = json.loads(
            Path(collections_path, COLLECTIONS_LOCK_RECORD).read_text(encoding="utf-8")
        )
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return False
    return recorded == record and _installed_collections(collections_path) == record["collections"]


def install_collections(
    core_version: str,
    core_commit: str,
    pins: Mapping[str, str],
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
    *,
    collections_path: str = COLLECTIONS_PATH,
) -> bool:
    """Install exactly the pinned set into a fresh directory and swap it in.

    Returns False when the installed set already matches the pins and core commit.
    """

    if not SHA_RE.fullmatch(core_commit):
        raise ValueError("core commit must be exactly 40 lowercase hex characters")
    expected = {**pins, f"{CORE_NAMESPACE}.{CORE_NAME}": core_version}
    record = {"collections": expected, "core_commit": core_commit}
    if _installed_lock_matches(collections_path, record):
        return False

    destination = Path(collections_path)
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=destination.parent, prefix=".collections-staging-"))
    retired = None
    try:
        requirements = staging / "requirements.yml"
        requirements.write_text(
            yaml.safe_dump(
                {
                    "collections": [
                        *({"name": name, "version": version} for name, version in pins.items()),
                        {"name": CORE_REPO_URL, "type": "git", "version": core_commit},
                    ]
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        collections = staging / "collections"
        child_env = _base_child_env(base_env)
        # Only the staging directory: otherwise galaxy skips any pin it finds
        # already installed elsewhere and the new set comes out incomplete.
        child_env["ANSIBLE_COLLECTIONS_PATH"] = str(collections)
        child_env["ANSIBLE_COLLECTIONS_SCAN_SYS_PATH"] = "False"
        _run_checked(
            run,
            [
                "ansible-galaxy",
                "collection",
                "install",
                "--requirements-file",
                str(requirements),
                "--collections-path",
                str(collections),
            ],
            child_env,
            cwd=PUBLIC_REPO_ROOT,
        )
        installed = _installed_collections(collections)
        if installed != expected:
            raise ValueError(
                f"installed collections {installed} do not match the pinned {expected}"
            )
        Path(collections, COLLECTIONS_LOCK_RECORD).write_text(
            json.dumps(record, sort_keys=True) + "\n", encoding="utf-8"
        )
        if destination.exists() or destination.is_symlink():
            retired = destination.parent / f".collections-retired-{staging.name}"
            os.rename(destination, retired)
        try:
            os.rename(collections, destination)
        except BaseException:
            if retired is not None:
                os.rename(retired, destination)
                retired = None
            raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        if retired is not None:
            shutil.rmtree(retired, ignore_errors=True)
    return True


def prepare_collections(
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
    *,
    requirements_path: str = REQUIREMENTS_PATH,
    tags_path: str = CORE_TAGS_PATH,
    collections_path: str = COLLECTIONS_PATH,
) -> str:
    version, pins = read_requirements(requirements_path)
    commit = resolve_core_tag(version, run, base_env)
    pin_core_tag(version, commit, tags_path)
    install_collections(version, commit, pins, run, base_env, collections_path=collections_path)
    return version


def _write_private_json(path: str, document: Mapping[str, str]) -> None:
    destination = Path(path)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = json.dumps(document, sort_keys=True)
    file_descriptor, temporary_path = tempfile.mkstemp(
        dir=destination.parent, prefix=f".{destination.name}."
    )
    try:
        os.fchmod(file_descriptor, 0o600)
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as state_file:
            state_file.write(payload + "\n")
            state_file.flush()
            os.fsync(state_file.fileno())
        os.replace(temporary_path, destination)
    except BaseException:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise


def record_inventory_state(
    requested_sha: str, inventory_sha: str, path: str = STATE_PATH
) -> None:
    _write_private_json(
        path, {"infra_sha": requested_sha, "inventory_sha": inventory_sha}
    )


def build_playbook_invocation(
    run_spec: RunSpec,
    requested_sha: str,
    inventory_sha: str,
    *,
    base_env: Mapping[str, str],
    vault_password_file: str = VAULT_PASSWORD_FILE,
) -> tuple[list[str], dict[str, str]]:
    if run_spec not in _ALLOWED_RUNS:
        raise ValueError("run is not in the fixed deployment allowlist")
    validate_request(requested_sha, requested_sha, requested_sha, False)
    if not SHA_RE.fullmatch(inventory_sha):
        raise ValueError("inventory SHA must be exactly 40 lowercase hex characters")

    command = [
        "ansible-playbook",
        "--vault-password-file",
        vault_password_file,
        "-i",
        FIXED_INVENTORY,
        run_spec.playbook,
        "--limit",
        run_spec.limit,
        "--tags",
        run_spec.tags,
        "--extra-vars",
        f"infra_ansible_deploy_sha={requested_sha}",
        "--extra-vars",
        f"infra_ansible_inventory_sha={inventory_sha}",
    ]
    child_env = _base_child_env(base_env)
    return command, child_env


def run_external_health_check(
    run: Callable[..., subprocess.CompletedProcess[str]],
    base_env: Mapping[str, str],
    *,
    vault_password_file: str = VAULT_PASSWORD_FILE,
    health_vault_file: str = HEALTH_VAULT_FILE,
) -> None:
    read_env = _base_child_env(base_env)
    raw_decrypted = _run_checked(
        run,
        ["ansible-vault", "view", "--vault-password-file", vault_password_file,
         health_vault_file],
        read_env,
    )
    decrypted = yaml.safe_load(raw_decrypted)
    if not isinstance(decrypted, dict):
        raise RuntimeError("vault-decrypted health secrets were not a mapping")
    missing = [key for key in _HEALTH_VAULT_KEYS if not decrypted.get(key)]
    if missing:
        raise RuntimeError("missing external health keys: " + ", ".join(missing))

    health_env = _base_child_env(base_env)
    health_env.update(
        {
            "CLOUDFLARE_ACCESS_CLIENT_ID": str(
                decrypted["vault_cloudflare_access_client_id"]
            ),
            "CLOUDFLARE_ACCESS_CLIENT_SECRET": str(
                decrypted["vault_cloudflare_access_client_secret"]
            ),
        }
    )
    _run_checked(
        run,
        ["/usr/bin/python3", "-c", _HEALTH_PROGRAM],
        health_env,
        cwd=PUBLIC_REPO_ROOT,
    )


def execute_fixed_sequence(
    playbook_runner: Callable[[RunSpec], object],
    health_checker: Callable[[], object],
) -> None:
    playbook_runner(FIXED_RUNS[0])
    try:
        for run_spec in FIXED_RUNS[1:]:
            playbook_runner(run_spec)
        health_checker()
    except Exception as deployment_error:
        try:
            playbook_runner(FIXED_ROLLBACK)
        except Exception as rollback_error:
            raise RollbackFailed(
                "post-switch deployment failed and fixed rollback also failed"
            ) from rollback_error
        raise deployment_error


def validate_lock_metadata(metadata, expected_uid: int = 0) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise PermissionError("deployment lock must be a regular file")
    if metadata.st_uid != expected_uid:
        raise PermissionError("deployment lock must be owned by root")
    if stat.S_IMODE(metadata.st_mode) != 0o600:
        raise PermissionError("deployment lock must have mode 0600")


def _validate_runtime_directory(metadata, expected_uid: int) -> None:
    if not stat.S_ISDIR(metadata.st_mode):
        raise PermissionError("deployment runtime path must be a directory")
    if metadata.st_uid != expected_uid:
        raise PermissionError("deployment runtime directory must be owned by root")
    if stat.S_IMODE(metadata.st_mode) != 0o700:
        raise PermissionError("deployment runtime directory must have mode 0700")


@contextmanager
def deployment_lock(path: str = LOCK_PATH, *, expected_uid: int = 0):
    runtime_path = os.path.dirname(path)
    lock_name = os.path.basename(path)
    try:
        os.mkdir(runtime_path, 0o700)
    except FileExistsError:
        pass
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    runtime_fd = os.open(runtime_path, directory_flags)
    lock_fd = None
    try:
        _validate_runtime_directory(os.fstat(runtime_fd), expected_uid)
        lock_flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
        lock_fd = os.open(lock_name, lock_flags, 0o600, dir_fd=runtime_fd)
        validate_lock_metadata(os.fstat(lock_fd), expected_uid)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(runtime_fd)


def deploy_requested_sha(
    requested_sha: str,
    inventory_sha: str,
    *,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    open_url: Callable[..., object] | None = None,
    base_env: MutableMapping[str, str] | None = None,
) -> None:
    if not SHA_RE.fullmatch(requested_sha):
        raise ValueError("requested SHA must be exactly 40 lowercase hex characters")
    if not SHA_RE.fullmatch(inventory_sha):
        raise ValueError(
            "requested inventory SHA must be exactly 40 lowercase hex characters"
        )
    root_environment = os.environ if base_env is None else base_env
    environment = sanitize_root_environment(root_environment)
    with deployment_lock():
        main_sha = fetch_public_main_sha(open_url)
        checkout_sha, dirty = prepare_public_checkout(requested_sha, run, environment)
        validate_request(requested_sha, main_sha, checkout_sha, dirty)

        inventory_sha = prepare_private_inventory(
            inventory_sha, run, environment, vault_password_file=VAULT_PASSWORD_FILE
        )
        prepare_collections(run, environment)
        record_inventory_state(requested_sha, inventory_sha)

        def playbook_runner(run_spec: RunSpec) -> None:
            command, child_env = build_playbook_invocation(
                run_spec,
                requested_sha,
                inventory_sha,
                base_env=environment,
            )
            _run_checked(run, command, child_env, cwd=PUBLIC_REPO_ROOT)

        execute_fixed_sequence(
            playbook_runner,
            lambda: run_external_health_check(run, environment),
        )


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_args(argv)
    deploy_requested_sha(arguments.requested_sha, arguments.inventory_sha)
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
        print(f"infra-ansible-deploy: {error}", file=sys.stderr)
        raise SystemExit(1)
