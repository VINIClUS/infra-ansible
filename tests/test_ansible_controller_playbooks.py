from pathlib import Path

import yaml

from tools.deploy import infra_ansible_deploy as deploy


ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def load_playbook(path: str) -> list[dict]:
    return yaml.safe_load(read(path))


def role_contract(play: dict) -> list[tuple[str, list[str]]]:
    return [(item["role"], item["tags"]) for item in play["roles"]]


def test_bootstrap_orchestrates_controller_edge_and_access_as_separate_plays():
    plays = load_playbook("playbooks/bootstrap-ansible-controller.yml")

    assert [play["hosts"] for play in plays] == [
        "ansible_controllers",
        "edge_proxy_hosts",
        "localhost",
    ]
    assert plays[0]["serial"] == 1
    assert role_contract(plays[0]) == [
        ("viniclus.infra_core.common_base", ["common_base"]),
        ("viniclus.infra_core.ssh_hardening", ["ssh_hardening"]),
        ("viniclus.infra_core.github_actions_runner", ["github_actions_runner"]),
        ("infra_ansible_deployer", ["infra_ansible_deployer"]),
        ("semaphore_controller", ["semaphore_controller"]),
        ("viniclus.infra_core.monitoring_agent", ["monitoring_agent"]),
    ]
    assert plays[1]["serial"] == 1
    assert role_contract(plays[1]) == [
        ("edge_proxy_route", ["edge_proxy_route"]),
    ]
    assert plays[2]["connection"] == "local"
    assert role_contract(plays[2]) == [
        ("viniclus.infra_core.cloudflare_access_application", ["cloudflare_access_application"]),
    ]
    assert "proxmox_lxc_guest" not in read(
        "playbooks/bootstrap-ansible-controller.yml"
    )


CONTROLLER_RUNNER_LABELS = [
    "ansible-prod",
    "linux",
    "{{ github_actions_runner_architecture }}",
]


def controller_runner_vars() -> dict:
    controller = load_playbook("playbooks/bootstrap-ansible-controller.yml")[0]
    runner = next(
        item
        for item in controller["roles"]
        if item["role"] == "viniclus.infra_core.github_actions_runner"
    )
    return runner["vars"]


def test_controller_declares_its_own_runner_identity():
    # The core role has no default registration target since infra_core 3.0.0:
    # this repository owns where its controller runner registers and its labels.
    runner_vars = controller_runner_vars()

    assert runner_vars == {
        "github_actions_runner_repository_url": "https://github.com/VINIClUS/infra-ansible",
        "github_actions_runner_labels": CONTROLLER_RUNNER_LABELS,
    }


def test_self_hosted_jobs_select_only_labels_the_controller_runner_registers():
    # The deployer asserts an x86_64 controller, so the architecture label is x64.
    registered = {
        "self-hosted",
        *(
            label.replace("{{ github_actions_runner_architecture }}", "x64")
            for label in controller_runner_vars()["github_actions_runner_labels"]
        ),
    }
    self_hosted = []
    for workflow in sorted((ROOT / ".github/workflows").glob("*.yml")):
        for name, job in (yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]).items():
            labels = job.get("runs-on")
            if isinstance(labels, list) and "self-hosted" in labels:
                self_hosted.append((workflow.name, name))
                assert set(labels) <= registered, (workflow.name, name, labels)

    assert ("pipeline.yml", "deploy") in self_hosted


def test_deploy_is_one_controller_play_with_only_reconciliation_roles():
    plays = load_playbook("playbooks/deploy-ansible-controller.yml")

    assert len(plays) == 1
    assert plays[0]["hosts"] == "ansible_controllers"
    assert plays[0]["serial"] == 1
    assert role_contract(plays[0]) == [
        ("semaphore_controller", ["semaphore_controller"]),
        ("viniclus.infra_core.monitoring_agent", ["monitoring_agent"]),
    ]
    playbook = read("playbooks/deploy-ansible-controller.yml")
    assert "proxmox_lxc_guest" not in playbook
    assert "github_actions_runner" not in playbook
    assert "edge_proxy_route" not in playbook
    assert "cloudflare_access_application" not in playbook


def test_fixed_deploy_tags_match_the_semaphore_role_exact_allowlist():
    defaults = yaml.safe_load(read("roles/semaphore_controller/defaults/main.yml"))
    role_tasks = yaml.safe_load(read("roles/semaphore_controller/tasks/main.yml"))
    wrapper_tags = sorted(deploy.FIXED_RUNS[0].tags.split(","))

    assert wrapper_tags == ["monitoring_agent", "semaphore_controller"]
    assert defaults["semaphore_controller_expected_run_tags"] == wrapper_tags
    validation = next(
        task
        for task in role_tasks
        if task["name"] == "Validate narrow Semaphore controller contract"
    )
    assert (
        "(ansible_run_tags | list | sort) == "
        "(semaphore_controller_expected_run_tags | list | sort)"
    ) in validation["ansible.builtin.assert"]["that"]


def test_bootstrap_declares_its_exact_controller_tag_contract():
    controller_play = load_playbook("playbooks/bootstrap-ansible-controller.yml")[0]
    # Core roles are addressed by FQCN; their tags keep the short role name.
    expected_tags = [tag for role in controller_play["roles"] for tag in role["tags"]]

    assert controller_play["vars"]["semaphore_controller_expected_run_tags"] == (
        expected_tags
    )


def test_privileged_edge_and_access_runs_remain_separate():
    edge = load_playbook("playbooks/edge-proxy-route.yml")
    access = load_playbook("playbooks/cloudflare-access.yml")

    assert len(edge) == 1
    assert edge[0]["hosts"] == "edge_proxy_hosts"
    assert edge[0]["serial"] == 1
    assert role_contract(edge[0]) == [
        ("edge_proxy_route", ["edge_proxy_route"]),
        (
            "protocolos_edge_route",
            ["edge_proxy_route", "protocolos_edge_route"],
        ),
        (
            "esusdata_edge_route",
            ["edge_proxy_route", "esusdata_edge_route"],
        ),
    ]
    assert len(access) == 1
    assert access[0]["hosts"] == "localhost"
    assert access[0]["connection"] == "local"
    assert role_contract(access[0]) == [
        ("viniclus.infra_core.cloudflare_access_application", ["cloudflare_access_application"]),
    ]


def test_rollback_reads_the_armed_backup_id_and_runs_only_the_controller_role():
    plays = load_playbook("playbooks/rollback-ansible-controller.yml")

    assert len(plays) == 1
    play = plays[0]
    assert play["hosts"] == "ansible_controllers"
    assert play["serial"] == 1
    assert play["vars"]["semaphore_controller_rollback_mode"] is True
    assert play["pre_tasks"][0]["ansible.builtin.slurp"]["src"] == (
        "{{ semaphore_controller_rollback_marker_path }}"
    )
    assert play["pre_tasks"][0]["no_log"] is True
    assert "b64decode" in play["pre_tasks"][1]["ansible.builtin.set_fact"][
        "semaphore_controller_rollback_backup_id"
    ]
    assert role_contract(play) == [
        ("semaphore_controller", ["semaphore_controller_rollback"]),
    ]
    assert all(
        task["tags"] == ["semaphore_controller_rollback"]
        for task in play["pre_tasks"]
    )
    playbook = read("playbooks/rollback-ansible-controller.yml")
    assert "proxmox_lxc_guest" not in playbook
    assert "github_actions_runner" not in playbook
