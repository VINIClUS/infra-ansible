import shlex
import subprocess
from enum import Enum, auto
from pathlib import Path

import jinja2
import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
ROLE = "roles/semaphore_controller"


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def load_yaml(path: str):
    return yaml.safe_load(read(path))


def tasks_in(path: str) -> list[dict]:
    return load_yaml(f"{ROLE}/tasks/{path}")


def task_named(path: str, name: str) -> dict:
    return next(task for task in tasks_in(path) if task["name"] == name)


def nested_tasks(path: str):
    def walk(tasks):
        for task in tasks:
            yield task
            for section in ("block", "rescue", "always"):
                yield from walk(task.get(section, []))

    return list(walk(tasks_in(path)))


def nested_task_named(path: str, name: str) -> dict:
    return next(task for task in nested_tasks(path) if task["name"] == name)


class RolloutState(Enum):
    PREFLIGHT = auto()
    BACKED_UP = auto()
    MIGRATED = auto()
    SWITCHED = auto()
    HEALTHY = auto()
    ROLLED_BACK = auto()


class RolloutFixture:
    def __init__(self) -> None:
        self.state = RolloutState.PREFLIGHT
        self.backup_id: str | None = None
        self.rollback_count = 0

    def store_backup(self, backup_id: str, succeeds: bool = True) -> None:
        if not succeeds:
            raise RuntimeError("encrypted backup write failed")
        self.backup_id = backup_id
        self.state = RolloutState.BACKED_UP

    def migrate(self) -> None:
        if self.state is not RolloutState.BACKED_UP:
            raise RuntimeError("migration requires a stored backup")
        self.state = RolloutState.MIGRATED

    def switch(self) -> None:
        if self.state is not RolloutState.MIGRATED:
            raise RuntimeError("switch requires migration")
        self.state = RolloutState.SWITCHED

    def mark_healthy(self) -> None:
        if self.state is not RolloutState.SWITCHED:
            raise RuntimeError("health requires switch")
        self.state = RolloutState.HEALTHY

    def rollback(self, backup_id: str) -> None:
        if backup_id != self.backup_id:
            raise RuntimeError("rollback backup is not the preceding backup")
        self.rollback_count += 1
        self.state = RolloutState.ROLLED_BACK

    def publish_evidence(self, succeeds: bool = True) -> None:
        if not succeeds:
            raise RuntimeError("evidence write failed")


def test_fixture_refuses_migration_before_successful_encrypted_backup():
    rollout = RolloutFixture()

    with pytest.raises(RuntimeError, match="stored backup"):
        rollout.migrate()
    with pytest.raises(RuntimeError, match="encrypted backup write failed"):
        rollout.store_backup("20260711T120000000000000Z", succeeds=False)

    assert rollout.state is RolloutState.PREFLIGHT


def test_fixture_uses_exact_preceding_backup_for_rollback():
    rollout = RolloutFixture()
    rollout.store_backup("20260711T120000000000000Z")
    rollout.migrate()

    with pytest.raises(RuntimeError, match="preceding backup"):
        rollout.rollback("20260710T120000000000000Z")

    rollout.rollback("20260711T120000000000000Z")
    assert rollout.state is RolloutState.ROLLED_BACK


def test_fixture_does_not_roll_back_healthy_service_for_evidence_failure():
    rollout = RolloutFixture()
    rollout.store_backup("20260711T120000000000000Z")
    rollout.migrate()
    rollout.switch()
    rollout.mark_healthy()

    with pytest.raises(RuntimeError, match="evidence write failed"):
        rollout.publish_evidence(succeeds=False)

    assert rollout.state is RolloutState.HEALTHY
    assert rollout.rollback_count == 0


def test_transaction_order_is_fail_closed_and_evidence_is_outside_rescue():
    deploy = read(f"{ROLE}/tasks/deploy.yml")
    transaction_end = deploy.index("always:")

    assert deploy.index("include_tasks: backup.yml") < deploy.index("migrate")
    assert deploy.index("migrate") < deploy.index("state: link")
    assert deploy.index("state: link") < deploy.index("state: restarted")
    assert deploy.index("state: restarted") < deploy.index("/api/ping")
    assert "include_tasks: rollback.yml" in deploy
    assert deploy.index("deployment evidence") > transaction_end
    assert deploy.index("semaphore-backup.timer") > transaction_end


def test_backup_is_encrypted_and_stored_locally_before_state_allows_migration():
    backup = read(f"{ROLE}/tasks/backup.yml")
    publish = nested_task_named(
        "backup.yml", "Atomically publish encrypted Semaphore backup"
    )["ansible.builtin.command"]["argv"]
    restrict = nested_task_named(
        "backup.yml", "Restrict partial encrypted Semaphore backup to root"
    )["ansible.builtin.file"]

    assert backup.index("pg_dump") < backup.index("age")
    assert backup.index("age") < backup.index("Atomically publish")
    assert backup.index("Atomically publish") < backup.index("Prune old local")
    assert backup.index("Prune old local") < backup.index("BACKED_UP")
    assert "--format=custom" in backup
    assert "always:" in backup
    assert "state: absent" in backup
    assert restrict["mode"] == "0600"
    assert restrict["owner"] == "root"
    assert publish[0] == "mv"
    assert publish[-2] == "{{ semaphore_controller_encrypted_backup_partial_path }}"
    assert publish[-1] == "{{ semaphore_controller_encrypted_backup_path }}"
    assert "backup_object" not in backup
    prune = nested_task_named(
        "backup.yml", "Prune old local Semaphore backups keeping the new one"
    )["ansible.builtin.command"]["argv"]
    assert prune[-1] == "{{ semaphore_controller_backup_id }}"


def test_local_backup_directory_is_root_only_and_defaults_are_safe():
    defaults = load_yaml(f"{ROLE}/defaults/main.yml")
    directories = task_named("backup.yml", "Create protected Semaphore backup directories")
    local = next(
        item
        for item in directories["loop"]
        if item["path"] == "{{ semaphore_controller_backup_dir }}"
    )

    assert defaults["semaphore_controller_backup_dir"] == "/var/backups/semaphore"
    assert defaults["semaphore_controller_backup_keep_last"] == 5
    assert local == {
        "path": "{{ semaphore_controller_backup_dir }}",
        "owner": "root",
        "group": "root",
        "mode": "0700",
    }
    validation = task_named(
        "main.yml", "Validate local Semaphore backup retention contract"
    )
    conditions = "\n".join(validation["ansible.builtin.assert"]["that"])
    assert "semaphore_controller_backup_keep_last | int >= 2" in conditions
    assert "semaphore_controller_backup_keep_last is integer" in conditions


def test_deployment_evidence_stays_local_and_redacted():
    deploy = read(f"{ROLE}/tasks/deploy.yml")

    assert "Upload redacted Semaphore deployment evidence" not in deploy
    assert "semaphore_controller_deployment_evidence_path" in deploy
    assert "amazon" not in deploy


def test_role_has_no_object_storage_dependency_left():
    forbidden = ("minio", "amazon.aws", "s3_object", "boto", "object_storage")
    for path in sorted((ROOT / ROLE).rglob("*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8").lower()
            for word in forbidden:
                assert word not in text, f"{word} found in {path.relative_to(ROOT)}"


def test_rollback_reads_only_the_exact_local_backup_and_refuses_when_missing():
    rollback = read(f"{ROLE}/tasks/rollback.yml")
    require = task_named("rollback.yml", "Require exact local encrypted Semaphore backup")
    conditions = "\n".join(require["ansible.builtin.assert"]["that"])
    validation = task_named(
        "rollback.yml", "Validate exact immediately preceding Semaphore backup"
    )
    validation_text = "\n".join(validation["ansible.builtin.assert"]["that"])

    assert "match('^[0-9]{8}T[0-9]{15}Z$')" in validation_text
    assert "semaphore_controller_backup_dir ~ '/'" in validation_text
    assert ".tar.age" in validation_text
    assert "local_encrypted_backup.stat.exists" in conditions
    assert "stat.mode == '0600'" in conditions
    assert "stat.pw_name == 'root'" in conditions
    assert "refusing to roll back" in require["ansible.builtin.assert"]["fail_msg"]
    assert rollback.index("Validate exact immediately preceding") < rollback.index(
        "Require exact local encrypted"
    )
    assert rollback.index("Require exact local encrypted") < rollback.index("--decrypt")


def test_backup_and_rollback_keep_secrets_out_of_argv_and_restore_everything():
    backup = read(f"{ROLE}/tasks/backup.yml")
    rollback = read(f"{ROLE}/tasks/rollback.yml")

    assert "ANSIBLE_BACKUP_AGE_IDENTITY" not in backup
    assert "ANSIBLE_BACKUP_AGE_IDENTITY" not in rollback
    assert "semaphore_controller_transaction_environment.age_identity" in rollback
    assert "no_log: true" in rollback
    assert "pg_restore" in rollback
    assert "semaphore_controller_config_dir" in rollback
    assert "semaphore_controller_current_path" in rollback
    assert "state: link" in rollback
    assert "state: restarted" in rollback
    assert "http://127.0.0.1:3000/api/ping" in rollback
    assert "always:" in rollback
    assert "state: absent" in rollback


def test_backup_staging_allows_postgres_traversal_without_exposing_secrets():
    directories = task_named("backup.yml", "Create protected Semaphore backup directories")
    assert all(isinstance(item, dict) for item in directories["loop"])
    staging = next(
        item
        for item in directories["loop"]
        if item["path"] == "{{ semaphore_controller_backup_staging_root }}"
    )
    transaction = nested_task_named(
        "backup.yml", "Create Semaphore transaction staging directory"
    )["ansible.builtin.file"]
    database = nested_task_named(
        "backup.yml", "Create postgres-only Semaphore database dump directory"
    )["ansible.builtin.file"]
    secrets = nested_task_named(
        "backup.yml", "Create root-only Semaphore secret staging directory"
    )["ansible.builtin.file"]

    assert staging == {
        "path": "{{ semaphore_controller_backup_staging_root }}",
        "owner": "root",
        "group": "postgres",
        "mode": "0710",
    }
    assert transaction["owner"] == "root"
    assert transaction["group"] == "postgres"
    assert transaction["mode"] == "0710"
    assert database["owner"] == "postgres"
    assert database["group"] == "postgres"
    assert database["mode"] == "0700"
    assert secrets["owner"] == "root"
    assert secrets["group"] == "root"
    assert secrets["mode"] == "0700"
    assert "semaphore_controller_backup_database_path" in read(
        f"{ROLE}/tasks/backup.yml"
    )
    assert "semaphore_controller_backup_secret_path" in read(
        f"{ROLE}/tasks/backup.yml"
    )


def test_rollback_staging_separates_postgres_restore_from_root_only_plaintext():
    staging = nested_task_named(
        "rollback.yml", "Create protected Semaphore rollback staging directory"
    )["ansible.builtin.file"]
    database = nested_task_named(
        "rollback.yml", "Create postgres-only Semaphore restore directory"
    )["ansible.builtin.file"]
    secrets = nested_task_named(
        "rollback.yml", "Create root-only Semaphore decrypt directory"
    )["ansible.builtin.file"]
    rollback = read(f"{ROLE}/tasks/rollback.yml")

    assert staging["owner"] == "root"
    assert staging["group"] == "postgres"
    assert staging["mode"] == "0710"
    assert database["owner"] == "postgres"
    assert database["group"] == "postgres"
    assert database["mode"] == "0700"
    assert secrets["owner"] == "root"
    assert secrets["group"] == "root"
    assert secrets["mode"] == "0700"
    assert "semaphore_controller_rollback_database_path" in rollback
    assert "semaphore_controller_rollback_secret_path" in rollback
    assert rollback.index("always:") < rollback.index(
        "Delete Semaphore rollback plaintext and age identity"
    )


def test_database_restore_terminates_connections_then_recreates_exact_database():
    rollback = read(f"{ROLE}/tasks/rollback.yml")
    terminate = nested_task_named(
        "rollback.yml", "Terminate active Semaphore database connections"
    )["ansible.builtin.command"]["argv"]
    drop = nested_task_named("rollback.yml", "Drop changed Semaphore database")
    create = nested_task_named("rollback.yml", "Recreate exact Semaphore database")
    restore = nested_task_named(
        "rollback.yml", "Restore exact Semaphore PostgreSQL backup"
    )

    assert rollback.index("Stop Semaphore before rollback restore") < rollback.index(
        "Terminate active Semaphore database connections"
    )
    assert rollback.index("Terminate active Semaphore database connections") < (
        rollback.index("Drop changed Semaphore database")
    )
    assert rollback.index("Drop changed Semaphore database") < rollback.index(
        "Recreate exact Semaphore database"
    )
    assert rollback.index("Recreate exact Semaphore database") < rollback.index(
        "Restore exact Semaphore PostgreSQL backup"
    )
    assert terminate[0] == "psql"
    assert "pg_terminate_backend" in str(terminate)
    assert drop["ansible.builtin.command"]["argv"] == [
        "dropdb",
        "--if-exists",
        "{{ semaphore_controller_database_name }}",
    ]
    assert create["ansible.builtin.command"]["argv"] == [
        "createdb",
        "--owner",
        "{{ semaphore_controller_database_user }}",
        "--encoding",
        "UTF8",
        "--template",
        "template0",
        "{{ semaphore_controller_database_name }}",
    ]
    restore_argv = restore["ansible.builtin.command"]["argv"]
    assert restore_argv[:6] == [
        "pg_restore",
        "--exit-on-error",
        "--no-owner",
        "--role",
        "{{ semaphore_controller_database_user }}",
        "--dbname",
    ]
    assert "--clean" not in restore_argv
    assert "ansible.builtin.shell" not in rollback


def test_explicit_rollback_is_one_shot_and_exact():
    defaults = load_yaml(f"{ROLE}/defaults/main.yml")
    main = read(f"{ROLE}/tasks/main.yml")
    rollback = read(f"{ROLE}/tasks/rollback.yml")

    assert defaults["semaphore_controller_rollback_mode"] is False
    assert defaults["semaphore_controller_rollback_backup_id"] == ""
    assert "semaphore_controller_rollback_mode" in main
    assert "semaphore_controller_deployment_state_path" in rollback
    assert "semaphore_controller_rollback_marker_path" in rollback
    assert "semaphore_controller_rollback_backup_id" in rollback
    assert "include_tasks: rollback.yml" in main
    assert "Clear consumed Semaphore rollback marker" in main


def test_daily_timer_is_verified_and_backup_script_never_migrates():
    deploy = read(f"{ROLE}/tasks/deploy.yml")
    service = read(f"{ROLE}/templates/semaphore-backup.service.j2")
    timer = read(f"{ROLE}/templates/semaphore-backup.timer.j2")
    script = read(f"{ROLE}/templates/semaphore-backup.sh.j2")

    assert "systemd-analyze" in deploy
    assert "verify" in deploy
    assert "NextElapseUSecRealtime" in deploy
    assert "semaphore-backup.timer" in deploy
    assert "OnCalendar=" in timer
    assert "Persistent=true" in timer
    assert "ExecStart={{ semaphore_controller_backup_script_path }}" in service
    assert "pg_dump" in script
    assert "age" in script
    assert "semaphore_controller_backup_dir" in script
    assert "semaphore_controller_backup_prune_script_path" in script
    assert "mv --no-clobber" in script
    for network_word in ("boto3", "curl", "wget", "http", "s3", "python3", "ssh"):
        assert network_word not in script.lower()
    assert "network-online" not in service
    assert "{{ semaphore_controller_backup_dir }}" in service
    assert "trap cleanup EXIT" in script
    assert "migrate" not in script.lower()


def test_deployment_record_is_redacted_and_written_locally_after_health():
    deploy = read(f"{ROLE}/tasks/deploy.yml")
    evidence = task_named("deploy.yml", "Write redacted Semaphore deployment evidence")
    content = evidence["ansible.builtin.copy"]["content"]

    assert deploy.index("/api/ping") < deploy.index("deployment evidence")
    assert evidence["ansible.builtin.copy"]["mode"] == "0600"
    for forbidden in ("SEMAPHORE_DB_PASSWORD", "ANSIBLE_BACKUP_AGE_IDENTITY", "secret_key"):
        assert forbidden not in content
        assert forbidden not in deploy


def render_prune_script(tmp_path: Path, keep_last: int = 3) -> Path:
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(exist_ok=True)
    variables = {
        "semaphore_controller_backup_dir": str(backup_dir),
        "semaphore_controller_backup_keep_last": keep_last,
        "semaphore_controller_rollback_marker_path": str(tmp_path / "rollback-request"),
        "semaphore_controller_deployment_state_path": str(tmp_path / "deployment-state.json"),
    }
    environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
    environment.filters["quote"] = shlex.quote
    template = environment.from_string(
        read(f"{ROLE}/templates/semaphore-backup-prune.sh.j2")
    )
    script = tmp_path / "prune.sh"
    script.write_text(template.render(**variables), encoding="utf-8")
    return script


def backup_ids(count: int) -> list[str]:
    return [f"2026071{day}T120000000000000Z" for day in range(count)]


def make_backups(tmp_path: Path, ids: list[str]) -> Path:
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(exist_ok=True)
    for backup_id in ids:
        (backup_dir / f"{backup_id}.tar.age").write_text("x", encoding="utf-8")
    return backup_dir


def run_prune(script: Path, *protected: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(script), *protected],
        capture_output=True,
        text=True,
        check=False,
    )


def remaining(backup_dir: Path) -> list[str]:
    return sorted(path.name.removesuffix(".tar.age") for path in backup_dir.iterdir())


def test_prune_keeps_newest_keep_last_and_deletes_older(tmp_path):
    ids = backup_ids(6)
    backup_dir = make_backups(tmp_path, ids)
    script = render_prune_script(tmp_path, keep_last=3)

    result = run_prune(script, ids[-1])

    assert result.returncode == 0, result.stderr
    assert remaining(backup_dir) == ids[-3:]


def test_prune_never_deletes_the_current_backup_even_when_it_is_old(tmp_path):
    ids = backup_ids(6)
    backup_dir = make_backups(tmp_path, ids)
    script = render_prune_script(tmp_path, keep_last=2)

    result = run_prune(script, ids[0])

    assert result.returncode == 0, result.stderr
    assert remaining(backup_dir) == [ids[0], *ids[-2:]]


def test_prune_never_deletes_the_armed_rollback_or_recorded_state_backup(tmp_path):
    ids = backup_ids(7)
    backup_dir = make_backups(tmp_path, ids)
    (tmp_path / "rollback-request").write_text(f"{ids[1]}\n", encoding="utf-8")
    (tmp_path / "deployment-state.json").write_text(
        '{\n  "schema": 1,\n  "backup_id": "%s"\n}\n' % ids[2], encoding="utf-8"
    )
    script = render_prune_script(tmp_path, keep_last=2)

    result = run_prune(script, ids[-1])

    assert result.returncode == 0, result.stderr
    assert remaining(backup_dir) == [ids[1], ids[2], *ids[-2:]]


def test_prune_ignores_foreign_files_and_rejects_bad_protected_ids(tmp_path):
    ids = backup_ids(4)
    backup_dir = make_backups(tmp_path, ids)
    (backup_dir / "notes.tar.age").write_text("x", encoding="utf-8")
    (backup_dir / f".{ids[0]}.tar.age.partial").write_text("x", encoding="utf-8")
    script = render_prune_script(tmp_path, keep_last=2)

    assert run_prune(script, "../etc").returncode == 1
    assert run_prune(script, ids[-1]).returncode == 0
    names = sorted(path.name for path in backup_dir.iterdir())
    assert names == sorted(
        [
            "notes.tar.age",
            f".{ids[0]}.tar.age.partial",
            *(f"{backup_id}.tar.age" for backup_id in ids[-2:]),
        ]
    )


def test_prune_refuses_keep_last_below_two(tmp_path):
    make_backups(tmp_path, backup_ids(3))
    script = render_prune_script(tmp_path, keep_last=1)

    result = run_prune(script)

    assert result.returncode == 1
    assert len(list((tmp_path / "backups").iterdir())) == 3
