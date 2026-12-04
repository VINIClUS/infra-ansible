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
