"""Criações do ciclo de vida com os desconhecidos nativos do provider AWS 6.54.0."""
import copy
import json
from pathlib import Path

import pytest

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import lifecycle_contract as lc

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE = FIXTURES / "cnesdata_delivery_observer_bootstrap_plan.json"
SOURCES = FIXTURES / "cnesdata_delivery_sources"
STATIC = "infra/opentofu/modules/runtime-iam/static-promotion.tf"
MODE = "infra/opentofu/modules/runtime-iam/mode-canary.tf"
DYNAMIC = """  dynamic "inline_policy" {
    for_each = [aws_iam_role.mode_seed[0].unique_id]
    content {
      name   = "extra"
      policy = jsonencode({ Version = "2012-10-17", Statement = [] })
    }
  }
"""
BLOCKS = {"dynamic": DYNAMIC, "static": "  inline_policy {}\n"}
OPERATIONAL = sorted(lc.MODE_ADDRESSES | {f"module.runtime_iam.{kind}.static_{name}[0]"
                                          for kind in ("aws_iam_role", "aws_iam_role_policy")
                                          for name in ("normal", "recovery")})
ROLE = "module.runtime_iam.aws_iam_role.static_observer[0]"
POLICY = "module.runtime_iam.aws_iam_role_policy.static_observer[0]"
NATIVE = {
    "aws_sfn_state_machine": (
        {"arn", "creation_date", "description", "encryption_configuration", "id", "logging_configuration", "name_prefix",
         "revision_id", "state_machine_version_arn", "status", "tags_all", "tracing_configuration", "version_description"},
        {"definition", "name", "role_arn", "type"}),
    "aws_scheduler_schedule": (
        {"action_after_completion", "arn", "id", "name_prefix"},
        {"flexible_time_window", "group_name", "name", "schedule_expression", "state", "target"}),
    "aws_scheduler_schedule_group": (
        {"arn", "creation_date", "id", "last_modification_date", "name_prefix", "state", "tags_all"}, {"name"}),
    "aws_cloudwatch_event_rule": ({"arn", "id", "name_prefix", "tags_all"}, {"event_pattern", "name"}),
    "aws_cloudwatch_metric_alarm": (
        {"arn", "evaluate_low_sample_count_percentiles", "id", "tags_all"},
        {"alarm_actions", "alarm_description", "alarm_name", "comparison_operator", "datapoints_to_alarm", "dimensions",
         "evaluation_periods", "metric_name", "namespace", "period", "statistic", "threshold", "treat_missing_data"}),
    "aws_iam_role": (
        {"arn", "create_date", "id", "inline_policy", "managed_policy_arns", "name_prefix", "tags_all", "unique_id"},
        {"assume_role_policy", "max_session_duration", "name"}),
    "aws_iam_role_policy": ({"id", "name_prefix"}, {"name", "policy", "role"}),
}


def _plan():
    return json.loads(FIXTURE.read_text())


def _sources(role=None, block=None):
    sources = {str(path.relative_to(SOURCES)): path.read_bytes() for path in sorted(SOURCES.rglob("*.tf"))}
    sources[STATIC] = (FIXTURES / "cnesdata_delivery_s18_static_promotion.tf").read_bytes()
    sources[MODE] = (FIXTURES / "cnesdata_delivery_s18_mode_canary.tf").read_bytes()
    if role:
        path = MODE if role.startswith("mode_") else STATIC
        head = f'resource "aws_iam_role" "{role}" {{\n'.encode()
        assert sources[path].count(head) == 1
        sources[path] = sources[path].replace(head, head + BLOCKS[block].encode())
    return sources


def _delta(plan, purpose, mode, before=None):
    changes = [row for row in plan["resource_changes"] if row["mode"] == "managed"
               and row["change"]["actions"] not in (["no-op"], ["read"])]
    return {"purpose": purpose, "direction": "advance", "mode": mode, "before": before or {}, "original": {},
            "created": {}, "expected_changes_sha256": c.sha(c.canonical(changes))}


def _row(plan, address):
    return next(row for row in plan["resource_changes"] if row["address"] == address)


def _expressions(plan, address):
    local = address.removeprefix("module.runtime_iam.").split("[", 1)[0]
    module = plan["configuration"]["root_module"]["module_calls"]["runtime_iam"]["module"]
    return next(item for item in module["resources"] if item["address"] == local)["expressions"]


def _native_plan(addresses):
    rows, calls = [], {}
    for address in addresses:
        _, module, kind, rest = address.split(".", 3)
        name = rest.split("[", 1)[0]
        unknown, configured = NATIVE[kind]
        rows.append({"address": address, "module_address": "module." + module, "mode": "managed", "type": kind,
                     "name": name, "change": {"actions": ["create"], "before": None, "after": {},
                                              "after_unknown": {key: True for key in sorted(unknown)}}})
        resources = calls.setdefault(module, {"source": "../../modules/" + module.replace("_", "-"),
                                              "module": {"resources": []}})
        local = kind + "." + name
        if all(item["address"] != local for item in resources["module"]["resources"]):
            resources["module"]["resources"].append({"address": local, "mode": "managed", "type": kind, "name": name,
                                                     "expressions": {key: {} for key in sorted(configured)}})
    return {"resource_changes": rows, "configuration": {"root_module": {"module_calls": calls}}}


def test_observer_bootstrap_aceita_desconhecidos_de_criacao_do_plano_real():
    plan = _plan()
    changes = lc.validate_delta(plan, _delta(plan, "application-prepare", "observer-bootstrap"), sources=_sources())
    assert {row["address"] for row in changes} == {ROLE, POLICY}


def test_bloco_computado_desconhecido_sem_prova_da_fonte_e_recusado():
    plan = _plan()
    with pytest.raises(ValueError, match="unknown initial authority"):
        lc.validate_delta(plan, _delta(plan, "application-prepare", "observer-bootstrap"))


@pytest.mark.parametrize("block", sorted(BLOCKS))
def test_criacao_do_observer_recusa_inline_policy_declarado_na_fonte(block):
    plan = _plan()
    with pytest.raises(ValueError, match="unknown initial authority"):
        lc.validate_delta(plan, _delta(plan, "application-prepare", "observer-bootstrap"),
                          sources=_sources("static_observer", block))


@pytest.mark.parametrize("block", sorted(BLOCKS))
def test_criacao_inicial_de_modo_recusa_inline_policy_declarado_na_fonte(block):
    plan = _native_plan(sorted(lc.MODE_ADDRESSES))
    with pytest.raises(ValueError, match="mode unknown authority"):
        lc.validate_delta(plan, _delta(plan, "application-prepare", "mode-canary"),
                          sources=_sources("mode_observe", block))
    with pytest.raises(ValueError, match="mode unknown authority"):
        lc.validate_mode_canary_delta(plan, {}, stage="initial", sources=_sources("mode_observe", block))


@pytest.mark.parametrize("role,error", [("mode_observe", "mode unknown authority"),
                                        ("static_normal", "unknown initial authority")])
@pytest.mark.parametrize("block", sorted(BLOCKS))
def test_operational_recusa_inline_policy_declarado_na_fonte(role, error, block):
    plan = _native_plan(OPERATIONAL)
    with pytest.raises(ValueError, match=error):
        lc.validate_delta(plan, _delta(plan, "application-prepare", "operational"), sources=_sources(role, block))


def test_operational_inicial_aceita_desconhecidos_nativos_com_a_fonte_s18():
    plan = _native_plan(OPERATIONAL)
    changes = lc.validate_delta(plan, _delta(plan, "application-prepare", "operational"), sources=_sources())
    assert {row["address"] for row in changes} == set(OPERATIONAL)


@pytest.mark.parametrize("address,key", [(ROLE, "assume_role_policy"), (POLICY, "policy"), (ROLE, "name"), (POLICY, "name")])
def test_criacao_recusa_autoridade_configurada_desconhecida(address, key):
    plan = _plan()
    _expressions(plan, address)[key] = {"references": ["aws_iam_role.static_normal[0].unique_id"]}
    _row(plan, address)["change"]["after_unknown"][key] = True
    with pytest.raises(ValueError, match="unknown initial authority"):
        lc.validate_delta(plan, _delta(plan, "application-prepare", "observer-bootstrap"))


@pytest.mark.parametrize("mutation", ["configured-block", "partial-block", "missing-configuration", "unpinned-type"])
def test_criacao_recusa_padrao_computado_fora_do_contrato(mutation):
    plan = _plan()
    role = _row(plan, ROLE)
    if mutation == "configured-block":
        _expressions(plan, ROLE)["inline_policy"] = [{"name": {}, "policy": {}}]
    if mutation == "partial-block":
        role["change"]["after_unknown"]["inline_policy"] = [{"policy": True}]
    if mutation == "missing-configuration":
        plan["configuration"]["root_module"]["module_calls"]["runtime_iam"]["module"]["resources"].pop(0)
    if mutation == "unpinned-type":
        role["change"]["after_unknown"]["permissions_boundary"] = True
    with pytest.raises(ValueError, match="unknown initial authority|configured create resource"):
        lc.validate_delta(plan, _delta(plan, "application-prepare", "observer-bootstrap"), sources=_sources())


def test_atualizacao_recusa_desconhecido_opcional_computado():
    plan = _plan()
    plan["resource_changes"] = [_row(plan, ROLE)]
    role = plan["resource_changes"][0]["change"]
    before = dict(role["after"], assume_role_policy="{}")
    role.update(actions=["update"], before=before, after_unknown={"name_prefix": True})
    with pytest.raises(ValueError, match="updated authority cannot be unknown"):
        lc.validate_delta(plan, _delta(plan, "application-prepare", "observer-bootstrap", {ROLE: before}))


@pytest.mark.parametrize("purpose,addresses", [
    ("phase-b", {lc.STATE_MACHINE}),
    ("phase-c-recovery", lc.scheduler_closure("recovery")),
    ("phase-c-audit", lc.scheduler_closure("audit")),
])
def test_criacao_inicial_de_b_e_c_aceita_desconhecidos_nativos(purpose, addresses):
    plan = _native_plan(sorted(addresses))
    assert {row["address"] for row in lc.validate_delta(plan, _delta(plan, purpose, "initial"),
                                                        sources=_sources())} == addresses


def test_criacao_inicial_de_modo_aceita_desconhecidos_nativos():
    plan = _native_plan(sorted(lc.MODE_ADDRESSES))
    assert lc.validate_mode_canary_delta(plan, {}, stage="initial", sources=_sources()) == set(lc.MODE_ADDRESSES)
    plan["resource_changes"][0]["change"]["after_unknown"]["assume_role_policy"] = True
    with pytest.raises(ValueError, match="mode unknown authority"):
        lc.validate_mode_canary_delta(plan, {}, stage="initial", sources=_sources())


def test_modo_estabelecido_recusa_desconhecido_opcional_computado():
    plan = _native_plan(sorted(lc.MODE_ADDRESSES))
    before = {}
    for row in plan["resource_changes"]:
        before[row["address"]] = {"name": row["name"]}
        row["change"].update(actions=["update"], before=copy.deepcopy(before[row["address"]]),
                             after={"name": row["name"]}, after_unknown={"name_prefix": True})
    with pytest.raises(ValueError, match="mode unknown authority"):
        lc.validate_mode_canary_delta(plan, before, stage="established")
