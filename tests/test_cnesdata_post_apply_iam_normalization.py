"""Post-apply IAM normalization: provider null->"" on role create and IAM single-element arrays."""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.cnesdata_delivery import contract  # noqa: E402

ROLE = "module.runtime_iam.aws_iam_role.static_observer[0]"
POLICY = "module.runtime_iam.aws_iam_role_policy.static_observer[0]"
SOURCE = "a" * 40
APPLICATION = "arn:aws:iam::111122223333:role/example-application"
SESSION = "sp-i-????????????????????????????????????????"
TAGS = {"Environment": "prod", "ManagedBy": "opentofu", "Owner": "owner@example.invalid", "Project": "cnesdata"}


def _compact(value):
    return json.dumps(value, separators=(",", ":"))


TRUST_PLANNED = _compact({"Statement": [{"Action": "sts:AssumeRole",
                                         "Condition": {"StringLike": {"sts:RoleSessionName": [SESSION]}},
                                         "Effect": "Allow", "Principal": {"AWS": APPLICATION}}],
                          "Version": "2012-10-17"})
TRUST_LIVE = {"Statement": [{"Action": "sts:AssumeRole", "Condition": {"StringLike": {"sts:RoleSessionName": SESSION}},
                             "Effect": "Allow", "Principal": {"AWS": APPLICATION}}], "Version": "2012-10-17"}
RUNTIME_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts"], "Effect": "Allow",
     "Resource": ["arn:aws:s3:::example-static-web/assets/*", "arn:aws:s3:::example-static-web/index.html"]},
    {"Action": ["s3:ListBucketVersions", "s3:ListBucketMultipartUploads"], "Effect": "Allow",
     "Resource": "arn:aws:s3:::example-static-web"},
    {"Action": "cloudfront:GetInvalidation", "Effect": "Allow",
     "Resource": "arn:aws:cloudfront::111122223333:distribution/EXAMPLEDIST01"}]}


def role_after():
    return {"assume_role_policy": TRUST_PLANNED, "description": None, "force_detach_policies": False,
            "max_session_duration": 3600, "name": "example-static-observer", "path": "/",
            "permissions_boundary": None, "tags": dict(TAGS), "tags_all": dict(TAGS)}


ROLE_UNKNOWN = {"arn": True, "create_date": True, "id": True, "inline_policy": True, "managed_policy_arns": True,
                "name_prefix": True, "tags": {}, "tags_all": {}, "unique_id": True}


def role_applied():
    return role_after() | {"arn": "arn:aws:iam::111122223333:role/example-static-observer",
                           "create_date": "2026-12-04T03:19:01Z", "description": "", "id": "example-static-observer",
                           "inline_policy": [], "managed_policy_arns": [], "name_prefix": "",
                           "permissions_boundary": "", "unique_id": "AROAEXAMPLEROLEID0000"}


def policy_after():
    return {"name": "example-static-observer-runtime", "policy": _compact(RUNTIME_POLICY),
            "role": "example-static-observer"}


def change(address, after, unknown, actions=("create",), before=None):
    module, kind, name = address.rsplit(".", 2)
    return {"address": address, "module_address": module, "mode": "managed", "type": kind,
            "name": name.split("[")[0],
            "change": {"actions": list(actions), "before": before, "after": after, "after_unknown": unknown}}


def instance(address, attributes):
    module, kind, name = address.rsplit(".", 2)
    return {"mode": "managed", "module": module, "type": kind, "name": name.split("[")[0],
            "instances": [{"index_key": 0, "attributes": attributes}]}


def configuration(*resources):
    calls = {}
    for address, names in resources:
        module, kind, name = address.rsplit(".", 2)
        call = calls.setdefault(module.removeprefix("module."), {"module": {"resources": []}})
        call["module"]["resources"].append({
            "address": kind + "." + name.split("[")[0], "mode": "managed", "type": kind, "name": name.split("[")[0],
            "expressions": {key: {"constant_value": None} for key in sorted(names)}})
    return {"root_module": {"module_calls": calls}}


ROLE_CONFIGURED = {"assume_role_policy", "max_session_duration", "name", "tags"}
POLICY_CONFIGURED = {"name", "policy", "role"}


def vector(after=None, applied=None, actions=("create",), before=None, configured=ROLE_CONFIGURED):
    plan = {"resource_changes": [
        change(ROLE, role_after() if after is None else after, ROLE_UNKNOWN, actions, before),
        change(POLICY, policy_after(), {"id": True, "name_prefix": True})],
        "configuration": configuration((ROLE, configured), (POLICY, POLICY_CONFIGURED))}
    state = {"resources": [
        instance(ROLE, role_applied() if applied is None else applied),
        instance(POLICY, policy_after() | {"id": "example-static-observer:example-static-observer-runtime",
                                           "name_prefix": ""})]}
    return plan, state


def test_applied_state_aceita_description_e_permissions_boundary_nulos_que_o_provider_cria_vazios():
    plan, state = vector()
    pristine = copy.deepcopy(plan)
    contract.applied_state(plan, state)
    assert plan == pristine


@pytest.mark.parametrize("attribute", ["description", "permissions_boundary"])
def test_applied_state_aceita_cada_atributo_normalizado_sozinho(attribute):
    other = "permissions_boundary" if attribute == "description" else "description"
    after = role_after() | {other: "fixed"}
    contract.applied_state(*vector(after, role_applied() | {other: "fixed"}, configured=ROLE_CONFIGURED | {other}))


def _refusing(mutation):
    after, applied = role_after(), role_applied()
    if mutation == "description-planejada-mudou":
        after["description"] = "fixed"
    if mutation == "boundary-planejado-mudou":
        after["permissions_boundary"] = "arn:aws:iam::111122223333:policy/example-boundary"
    if mutation == "nulo-aplicado-com-valor":
        applied["description"] = "outro"
    if mutation == "nulo-aplicado-como-false":
        applied["permissions_boundary"] = False
    return after, applied


@pytest.mark.parametrize("mutation", ["description-planejada-mudou", "boundary-planejado-mudou",
                                      "nulo-aplicado-com-valor", "nulo-aplicado-como-false"])
def test_applied_state_continua_recusando_o_que_nao_e_a_normalizacao_do_create_do_role(mutation):
    with pytest.raises(ValueError, match="saved-plan known value changed"):
        contract.applied_state(*vector(*_refusing(mutation)))


def test_applied_state_recusa_a_mesma_normalizacao_num_update_do_role():
    before = role_applied() | {"description": "antiga"}
    with pytest.raises(ValueError, match="saved-plan known value changed"):
        contract.applied_state(*vector(actions=("update",), before=before))


@pytest.mark.parametrize("kind", ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user"])
def test_applied_state_recusa_nulo_criado_vazio_em_tipo_fora_da_tabela_do_schema(kind):
    address = f"module.runtime_iam.{kind}.example[0]"
    plan = {"resource_changes": [change(address, {"name": "example", "description": None}, {})],
            "configuration": configuration((address, {"name"}))}
    state = {"resources": [instance(address, {"name": "example", "description": ""})]}
    with pytest.raises(ValueError, match="saved-plan known value changed"):
        contract.applied_state(plan, state)


EVIDENCE = {
    "aws_iam_role": ({"name": "example-mode-seed", "assume_role_policy": TRUST_PLANNED, "max_session_duration": 3600,
                      "path": "/"}, {"description": "", "permissions_boundary": "", "tags": {}}),
    "aws_cloudwatch_metric_alarm": ({"alarm_name": "example-repeated-failure", "evaluation_periods": 1,
                                     "threshold": 1}, {
        "dimensions": {}, "extended_statistic": "", "insufficient_data_actions": [], "metric_name": "",
        "namespace": "", "ok_actions": [], "statistic": "", "tags": {}, "threshold_metric_id": "", "unit": ""}),
    "aws_cloudwatch_event_rule": ({"name": "example-task-outcome", "event_pattern": "{}"},
                                  {"description": "", "role_arn": "", "schedule_expression": "", "tags": {}}),
    "aws_sfn_state_machine": ({"name": "example-processor", "definition": "{}",
                               "role_arn": "arn:aws:iam::111122223333:role/example-sfn"}, {"tags": {}}),
    "aws_lambda_permission": ({"action": "lambda:InvokeFunction", "function_name": "example",
                               "principal": "events.amazonaws.com"}, {"qualifier": ""}),
}
CREATES = [("create",), ("delete", "create"), ("create", "delete")]


def create_case(kind, actions=("create",), configured=None, after_extra=None, applied_extra=None):
    address = f"module.example.{kind}.example[0]"
    fixed, zeros = EVIDENCE[kind]
    after = fixed | {key: None for key in zeros} | (after_extra or {})
    applied = fixed | zeros | (applied_extra or {})
    before = None if actions == ("create",) else dict(applied)
    plan = {"resource_changes": [change(address, after, {}, actions, before)],
            "configuration": configuration((address, set(fixed) if configured is None else configured))}
    return plan, {"resources": [instance(address, applied)]}


@pytest.mark.parametrize("actions", CREATES, ids=["create", "delete-create", "create-delete"])
@pytest.mark.parametrize("kind", sorted(EVIDENCE))
def test_applied_state_aceita_o_valor_zero_do_schema_em_atributo_opcional_nao_configurado_na_criacao(kind, actions):
    plan, state = create_case(kind, actions)
    pristine = copy.deepcopy(plan)
    contract.applied_state(plan, state)
    assert plan == pristine


@pytest.mark.parametrize("actions", CREATES[1:], ids=["delete-create", "create-delete"])
def test_applied_state_aceita_o_vetor_do_static_observer_na_metade_create_de_um_replace(actions):
    contract.applied_state(*vector(actions=actions, before=role_applied()))


@pytest.mark.parametrize("kind,arguments", [
    ("aws_iam_role", {"configured": {"name", "assume_role_policy", "max_session_duration", "path", "description"}}),
    ("aws_cloudwatch_metric_alarm", {"configured": {"alarm_name", "evaluation_periods", "threshold", "dimensions"}}),
    ("aws_iam_role", {"after_extra": {"name_prefix": None}, "applied_extra": {"name_prefix": ""}}),
    ("aws_cloudwatch_event_rule", {"after_extra": {"region": None}, "applied_extra": {"region": ""}}),
    ("aws_iam_role", {"after_extra": {"inexistente": None}, "applied_extra": {"inexistente": ""}}),
    ("aws_iam_role", {"applied_extra": {"description": "x"}}),
    ("aws_cloudwatch_metric_alarm", {"applied_extra": {"dimensions": {"ClusterName": "example"}}}),
    ("aws_cloudwatch_metric_alarm", {"applied_extra": {"ok_actions": ["arn:aws:sns:us-east-2:111122223333:x"]}}),
    ("aws_iam_role", {"applied_extra": {"tags": ""}}),
    ("aws_cloudwatch_metric_alarm", {"applied_extra": {"unit": []}}),
    ("aws_iam_role", {"actions": ("update",)}),
    ("aws_cloudwatch_event_rule", {"actions": ("no-op",)}),
], ids=["configurado", "configurado-mapa", "computado", "computado-region", "fora-do-schema", "valor-nao-zero",
        "mapa-nao-vazio", "lista-nao-vazia", "zero-de-outro-tipo", "zero-de-outro-tipo-lista", "update", "no-op"])
def test_applied_state_continua_recusando_o_que_nao_e_o_valor_zero_do_schema_na_criacao(kind, arguments):
    with pytest.raises(ValueError, match="saved-plan known value changed"):
        contract.applied_state(*create_case(kind, **arguments))


def test_applied_state_sem_configuration_recusa_o_valor_zero():
    plan, state = create_case("aws_iam_role")
    del plan["configuration"]
    with pytest.raises(ValueError, match="configured create resource"):
        contract.applied_state(plan, state)


def drift(planned, live):
    before = {"name": "example-static-observer", "assume_role_policy": _compact(planned) if type(planned) is dict
              else planned}
    plan = {"resource_changes": [change(ROLE, before, {}, ("update",), before)]}
    rows = [{"address": ROLE, "attribute": "name", "readback": 0, "path": ["Role", "RoleName"], "encoding": "identity"},
            {"address": ROLE, "attribute": "assume_role_policy", "readback": 0,
             "path": ["Role", "AssumeRolePolicyDocument"], "encoding": "json"}]
    report = {"service": "iam", "operation": "get_role", "sha256": "0" * 64,
              "observed": {"Role": {"RoleName": "example-static-observer", "AssumeRolePolicyDocument": live}}}
    matrix = {"matrix_version": 1, "source_sha": SOURCE, "purpose": "phase-a", "before": rows, "after": []}
    return contract.drift_coverage(plan, [report], matrix, SOURCE, "phase-a", "before")


def statement(**fields):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow"} | fields]}


SINGLE = {
    "Condition": ({"StringLike": {"sts:RoleSessionName": [SESSION]}}, {"StringLike": {"sts:RoleSessionName": SESSION}}),
    "Action": (["sts:AssumeRole"], "sts:AssumeRole"),
    "NotAction": (["iam:*"], "iam:*"),
    "Resource": (["arn:aws:s3:::example-bucket/*"], "arn:aws:s3:::example-bucket/*"),
    "NotResource": (["arn:aws:s3:::example-bucket/private/*"], "arn:aws:s3:::example-bucket/private/*"),
    "Principal": ({"AWS": [APPLICATION]}, {"AWS": APPLICATION}),
}


def test_drift_aceita_o_trust_do_static_observer_com_a_condicao_que_o_iam_devolve_como_escalar():
    assert drift(TRUST_PLANNED, copy.deepcopy(TRUST_LIVE)) is None


@pytest.mark.parametrize("field", sorted(SINGLE))
def test_drift_aceita_array_de_um_elemento_devolvido_como_escalar_pelo_iam(field):
    planned, live = SINGLE[field]
    assert drift(statement(**{field: planned}), statement(**{field: live})) is None
    assert drift(statement(**{field: live}), statement(**{field: planned})) is None


def test_drift_aceita_a_policy_inline_identica_ao_get_role_policy():
    assert drift(RUNTIME_POLICY, copy.deepcopy(RUNTIME_POLICY)) is None


@pytest.mark.parametrize("planned,live", [
    (statement(Condition={"StringLike": {"sts:RoleSessionName": [SESSION]}}),
     statement(Condition={"StringLike": {"sts:RoleSessionName": "sp-x-*"}})),
    (statement(Action=["sts:AssumeRole"]), statement(Action="sts:TagSession")),
    (statement(Principal={"AWS": [APPLICATION]}), statement(Principal={"AWS": APPLICATION.replace("example", "other")})),
    (statement(Action=["sts:AssumeRole", "sts:TagSession"]), statement(Action="sts:AssumeRole")),
    (statement(Resource=["arn:aws:s3:::a", "arn:aws:s3:::b"]), statement(Resource="arn:aws:s3:::a")),
    (statement(Condition={"StringLike": {"sts:RoleSessionName": [SESSION, "sp-x-*"]}}),
     statement(Condition={"StringLike": {"sts:RoleSessionName": SESSION}})),
    (statement(Sid=["s1"]), statement(Sid="s1")),
    (statement(Effect=["Allow"]), statement(Effect="Allow")),
    ({"Items": ["a"]}, {"Items": "a"}),
    ({"Version": "2012-10-17", "Action": ["sts:AssumeRole"]}, {"Version": "2012-10-17", "Action": "sts:AssumeRole"}),
], ids=["escalar-diferente", "acao-diferente", "principal-diferente", "acao-com-dois", "resource-com-dois",
        "condicao-com-dois", "sid-fora-dos-campos", "effect-fora-dos-campos", "json-nao-iam", "json-sem-statement"])
def test_drift_continua_recusando_o_que_nao_e_o_colapso_de_array_do_iam(planned, live):
    with pytest.raises(ValueError, match="saved-plan live functional drift"):
        drift(planned, live)


def const(value):
    return {"constant_value": value}


def ref(name):
    return {"references": [name]}


def nested_case(kind, after, applied, expressions, actions=("create",)):
    address = f"module.example.{kind}.example[0]"
    before = None if actions == ("create",) else applied
    plan = {"resource_changes": [change(address, after, {}, actions, before)],
            "configuration": {"root_module": {"module_calls": {"example": {"module": {"resources": [
                {"address": kind + ".example", "mode": "managed", "type": kind, "name": "example",
                 "expressions": expressions}]}}}}}}
    state = {"resources": [instance(address, applied)]}
    return (contract.loads(json.dumps(plan).encode(), state=True),
            contract.loads(json.dumps(state).encode(), state=True))


ALARM_TOP = {"alarm_name": "example-lost-invocation", "alarm_description": "lost", "evaluation_periods": 1,
             "threshold": 1, "comparison_operator": "GreaterThanOrEqualToThreshold",
             "treat_missing_data": "notBreaching", "alarm_actions": []}
ALARM_TOP_ZERO = {"period": 0, "datapoints_to_alarm": 0, "evaluation_interval": 0, "dimensions": {},
                  "extended_statistic": "", "insufficient_data_actions": [], "metric_name": "", "namespace": "",
                  "ok_actions": [], "statistic": "", "tags": {}, "threshold_metric_id": "", "unit": ""}
QUERY_ZERO = {"account_id": "", "expression": "", "label": "", "period": 0, "return_data": False}


def _metric(name, unit):
    return [{"namespace": "AWS/Scheduler", "metric_name": name, "dimensions": {"ScheduleGroup": "example-audit"},
             "period": 1800, "stat": "Sum", "unit": unit}]


def lost_invocation(after_mutation=None, applied_mutation=None, actions=("create",)):
    lost = {"id": "lost", "expression": "target_errors + dropped", "label": "lost invocations", "return_data": True,
            "account_id": None, "period": None, "metric": []}
    dynamic = [{"id": key, **{name: None for name in QUERY_ZERO}, "metric": _metric(name, None)}
               for key, name in (("dropped", "InvocationDroppedCount"), ("target_errors", "TargetErrorCount"))]
    after = ALARM_TOP | {key: None for key in ALARM_TOP_ZERO} | {"metric_query": [dynamic[0], lost, dynamic[1]]}
    applied = copy.deepcopy(after) | ALARM_TOP_ZERO
    applied["metric_query"][1] |= {"account_id": "", "period": 0}
    for index in (0, 2):
        applied["metric_query"][index] |= QUERY_ZERO
        applied["metric_query"][index]["metric"][0]["unit"] = ""
    for mutation, target in ((after_mutation, after), (applied_mutation, applied)):
        if mutation:
            mutation(target)
    expressions = {key: const(value) for key, value in ALARM_TOP.items()} | {"metric_query": [
        {"id": const("lost"), "expression": const("target_errors + dropped"), "label": const("lost invocations"),
         "return_data": const(True)}]}
    return nested_case("aws_cloudwatch_metric_alarm", after, applied, expressions, actions)


@pytest.mark.parametrize("actions", CREATES, ids=["create", "delete-create", "create-delete"])
def test_applied_state_aceita_zeros_do_metric_query_dinamico_e_numeros_zero_do_alarme_lost_invocation(actions):
    contract.applied_state(*lost_invocation(actions=actions))


def test_applied_state_aceita_volume_host_path_vazio_na_nova_revisao_da_task_definition():
    after = {"family": "example-unit", "container_definitions": "[]", "volume": [{"name": "data", "host_path": None}]}
    applied = copy.deepcopy(after)
    applied["volume"][0]["host_path"] = ""
    expressions = {"family": const("example-unit"), "container_definitions": const("[]"),
                   "volume": [{"name": const("data")}]}
    contract.applied_state(*nested_case("aws_ecs_task_definition", after, applied, expressions, ("delete", "create")))


def sfn_case(applied_mutation=None):
    after = {"name": "example-processor", "definition": "{}", "role_arn": "arn:aws:iam::111122223333:role/example-sfn",
             "publish": None, "tags": None,
             "logging_configuration": [{"level": "ALL", "include_execution_data": True, "log_destination": None}],
             "tracing_configuration": [{"enabled": None}],
             "encryption_configuration": [{"type": "AWS_OWNED_KEY", "kms_key_id": None,
                                           "kms_data_key_reuse_period_seconds": None}]}
    applied = copy.deepcopy(after) | {"publish": False, "tags": {}}
    applied["logging_configuration"][0]["log_destination"] = ""
    applied["tracing_configuration"][0]["enabled"] = False
    applied["encryption_configuration"][0] |= {"kms_key_id": "", "kms_data_key_reuse_period_seconds": 0}
    if applied_mutation:
        applied_mutation(applied)
    expressions = {"name": const("example-processor"), "definition": const("{}"), "role_arn": ref("aws_iam_role.sfn"),
                   "logging_configuration": [{"level": const("ALL"), "include_execution_data": const(True)}],
                   "tracing_configuration": [{}], "encryption_configuration": [{"type": const("AWS_OWNED_KEY")}]}
    return nested_case("aws_sfn_state_machine", after, applied, expressions)


def test_applied_state_aceita_zeros_de_encryption_logging_tracing_e_publish_da_state_machine():
    contract.applied_state(*sfn_case())


def test_applied_state_aceita_zeros_de_target_ecs_parameters_e_flexible_time_window_do_schedule():
    ecs = {"task_definition_arn": "arn:aws:ecs:us-east-2:111122223333:task-definition/example-audit:3",
           "launch_type": "FARGATE", "task_count": 1, "enable_ecs_managed_tags": False, "enable_execute_command": False,
           "group": None, "platform_version": None, "propagate_tags": None, "reference_id": None,
           "network_configuration": [{"assign_public_ip": True, "security_groups": ["sg-example"],
                                      "subnets": ["subnet-example"]}]}
    after = {"name": "example-audit", "group_name": "example-audit", "schedule_expression": "rate(30 minutes)",
             "state": "ENABLED", "description": None, "end_date": None, "kms_key_arn": None,
             "schedule_expression_timezone": None, "start_date": None,
             "flexible_time_window": [{"mode": "OFF", "maximum_window_in_minutes": None}],
             "target": [{"arn": "arn:aws:ecs:us-east-2:111122223333:cluster/example", "input": None,
                         "role_arn": "arn:aws:iam::111122223333:role/example-run",
                         "retry_policy": [{"maximum_retry_attempts": 0, "maximum_event_age_in_seconds": 900}],
                         "ecs_parameters": [ecs]}]}
    applied = copy.deepcopy(after) | {"description": "", "end_date": "", "kms_key_arn": "",
                                      "schedule_expression_timezone": "", "start_date": ""}
    applied["flexible_time_window"][0]["maximum_window_in_minutes"] = 0
    applied["target"][0]["input"] = ""
    applied["target"][0]["ecs_parameters"][0] |= {"group": "", "platform_version": "", "propagate_tags": "",
                                                  "reference_id": ""}
    expressions = {"name": const("example-audit"), "group_name": ref("aws_scheduler_schedule_group.mode"),
                   "schedule_expression": const("rate(30 minutes)"), "state": const("ENABLED"),
                   "flexible_time_window": [{"mode": const("OFF")}],
                   "target": [{"arn": ref("var.cluster_arn"), "role_arn": ref("local.role_arns_by_mode"),
                               "retry_policy": [{"maximum_retry_attempts": const(0),
                                                 "maximum_event_age_in_seconds": const(900)}],
                               "ecs_parameters": [{"task_definition_arn": ref("each.value.revision"),
                                                   "launch_type": const("FARGATE"), "task_count": const(1),
                                                   "enable_ecs_managed_tags": const(False),
                                                   "enable_execute_command": const(False),
                                                   "network_configuration": [{"assign_public_ip": const(True),
                                                                              "security_groups": ref("var.sg"),
                                                                              "subnets": ref("var.subnets")}]}]}]}
    contract.applied_state(*nested_case("aws_scheduler_schedule", after, applied, expressions))


def _query(index, **values):
    return lambda target: target["metric_query"][index].update(values)


@pytest.mark.parametrize("arguments", [
    {"after_mutation": _query(1, expression=None), "applied_mutation": _query(1, expression="")},
    {"after_mutation": _query(0, inexistente=None), "applied_mutation": _query(0, inexistente="")},
    {"applied_mutation": _query(0, label="x")},
    {"applied_mutation": _query(0, period=60)},
    {"applied_mutation": _query(0, period="0")},
    {"applied_mutation": _query(0, return_data=0)},
    {"applied_mutation": _query(0, account_id=False)},
    {"applied_mutation": lambda target: target["metric_query"][0]["metric"][0].update(unit="Count")},
    {"applied_mutation": lambda target: target.update(datapoints_to_alarm=1)},
    {"applied_mutation": lambda target: target.update(evaluation_interval=False)},
    {"actions": ("update",)},
], ids=["aninhado-configurado-nulo", "aninhado-fora-do-schema", "aninhado-nao-zero", "numero-nao-zero",
        "numero-como-string", "bool-como-numero", "string-como-bool", "metric-unit-nao-vazio",
        "numero-topo-nao-zero", "numero-topo-como-bool", "aninhado-no-update"])
def test_applied_state_continua_recusando_o_que_nao_e_zero_do_schema_nos_blocos_aninhados(arguments):
    with pytest.raises(ValueError, match="saved-plan known value changed"):
        contract.applied_state(*lost_invocation(**arguments))


def test_applied_state_recusa_atributo_aninhado_computado_mesmo_com_zero():
    after = {"family": "example-unit", "container_definitions": "[]",
             "volume": [{"name": "data", "host_path": None, "configure_at_launch": None}]}
    applied = copy.deepcopy(after)
    applied["volume"][0] |= {"host_path": "", "configure_at_launch": False}
    expressions = {"family": const("example-unit"), "container_definitions": const("[]"),
                   "volume": [{"name": const("data")}]}
    with pytest.raises(ValueError, match="saved-plan known value changed"):
        contract.applied_state(*nested_case("aws_ecs_task_definition", after, applied, expressions))


def test_applied_state_recusa_zero_aninhado_quando_o_bloco_estatico_configura_o_atributo():
    with pytest.raises(ValueError, match="saved-plan known value changed"):
        contract.applied_state(*sfn_case(lambda applied: applied["logging_configuration"][0].update(level="")))
