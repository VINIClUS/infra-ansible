"""Cadeia IAM da fonte S18 static-promotion.tf no prepare e no pós-apply do observer-bootstrap."""
import copy
import json
from pathlib import Path

import pytest

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import iam_boundary as ib
from tools.cnesdata_delivery.iam_expression import Budget, DynamicError, Evaluator, Pending, parse

FIXTURES = Path(__file__).parent / "fixtures"
SOURCES = FIXTURES / "cnesdata_delivery_sources"
S18 = FIXTURES / "cnesdata_delivery_s18_static_promotion.tf"
S18_SHA256 = "d0bc3a89e5238016b290ca202de9344911ca5270ebce7626e96addbb020e502a"
STATIC = "infra/opentofu/modules/runtime-iam/static-promotion.tf"
MAIN = "infra/opentofu/env/prod/main.tf"
ACCOUNT = "111122223333"
ROLE = "module.runtime_iam.aws_iam_role.static_observer[0]"
POLICY = "module.runtime_iam.aws_iam_role_policy.static_observer[0]"
BUCKET = "module.static_web.aws_s3_bucket.this"
DISTRIBUTION = "module.static_web.aws_cloudfront_distribution.this"
BUCKET_NAME = "cnesdata-prod-static-web"
DISTRIBUTION_ID = "EEXAMPLE000000"
WEB = {"references": ["module.static_web.bucket_arn", "module.static_web", "module.static_web.distribution_arn"]}
STATIC_PROMOTION = {
    "mode": "observer-bootstrap",
    "application_promotion": {"enabled_until": "2027-02-12T00:00:00Z", "evidence": {
        "bucket_arn": "arn:aws:s3:::cnesdata-prod-evidence", "prefix": "lifecycle/",
        "kms_key_arn": f"arn:aws:kms:us-east-2:{ACCOUNT}:key/fixture"}},
    "binding": {"release_id": "r1", "run_id": 42, "run_attempt": 1, "generation": 1,
                "product_source_sha": "a" * 40, "shared_source_sha": "b" * 40, "static_plan_sha256": None},
    "candidate_keys": [], "rollback_versions": [], "retire_versions": [], "multipart_keys": [],
    "inventory_sha256": None, "enabled_until": "2027-02-12T00:00:00Z",
}


def _sources():
    raw = S18.read_bytes()
    assert c.sha(raw) == S18_SHA256
    sources = {str(path.relative_to(SOURCES)): path.read_bytes() for path in sorted(SOURCES.rglob("*.tf"))}
    return sources | {STATIC: raw}


def _row(plan, address):
    return next(row for row in plan["resource_changes"] if row["address"] == address)


def _producer(address, after):
    kind, name = address.split(".")[2:]
    return {"address": address, "module_address": "module.static_web", "mode": "managed", "type": kind, "name": name,
            "change": {"actions": ["no-op"], "before": after, "after": after, "after_unknown": {}}}


def _plan(distribution_id=DISTRIBUTION_ID):
    plan = json.loads((FIXTURES / "cnesdata_delivery_observer_bootstrap_plan.json").read_text())
    distribution = f"arn:aws:cloudfront::{ACCOUNT}:distribution/{distribution_id}"
    policy = _row(plan, POLICY)["change"]["after"]
    policy["policy"] = policy["policy"].replace(DISTRIBUTION_ID, distribution_id)
    plan["resource_changes"] += [
        _producer(BUCKET, {"bucket": BUCKET_NAME, "arn": "arn:aws:s3:::" + BUCKET_NAME, "id": BUCKET_NAME}),
        _producer(DISTRIBUTION, {"id": distribution_id, "arn": distribution})]
    calls = plan["configuration"]["root_module"]["module_calls"]
    calls["runtime_iam"]["expressions"] = {"static_promotion": {"references": ["var.static_promotion"]},
                                           "static_web": copy.deepcopy(WEB),
                                           "name_prefix": {"references": ["local.name_prefix"]}}
    resources = [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
                  "expressions": {"bucket": {"references": ["var.bucket_name"]}}},
                 {"address": "aws_cloudfront_distribution.this", "mode": "managed",
                  "type": "aws_cloudfront_distribution", "name": "this", "expressions": {}}]
    outputs = {name: {"expression": {"references": [f"{kind}.this.arn", f"{kind}.this"]}}
               for name, kind in (("bucket_arn", "aws_s3_bucket"), ("distribution_arn", "aws_cloudfront_distribution"))}
    calls["static_web"] = {"source": "../../modules/static-web",
                           "expressions": {"bucket_name": {"references": ["local.name_prefix"]}},
                           "module": {"resources": resources, "outputs": outputs}}
    plan["variables"] = {"shared_outputs": {"value": {"account_id": ACCOUNT}},
                         "static_promotion": {"value": copy.deepcopy(STATIC_PROMOTION)}}
    return plan


def _prepare(plan, sources=None):
    return ib.prepare(plan, {"static_promotion": STATIC_PROMOTION}, ACCOUNT, "application-prepare",
                      sources or _sources(), mode="observer-bootstrap")


def _local(resolver, name):
    return resolver.evaluate("runtime_iam", ("ref", ("local", name)))


def test_prepare_do_observer_bootstrap_resolve_a_politica_da_fonte_s18():
    plan = _plan()
    resolver = _prepare(plan)
    assert resolver.traces == {POLICY: {ROLE}}
    assert resolver.policy(POLICY) == json.loads(_row(plan, POLICY)["change"]["after"]["policy"])
    assert resolver.role_producer(POLICY) == ROLE


def test_observer_avaliado_iguala_a_renderizacao_do_tofu():
    from fixtures.cnesdata_delivery_lifecycle import STATIC_POLICY_VECTOR
    resolver = _prepare(_plan("E2SYNTHETIC0"))
    text = resolver.evaluate("runtime_iam", ("ref", ("local", "static_policies", "observer")))
    assert {"sha256": c.sha(text.encode()), "length": len(text)} == STATIC_POLICY_VECTOR["observer"]


def test_observer_verifica_state_e_api_apos_o_apply():
    from fixtures.cnesdata_iam_sources import symbolic_state
    plan = _plan()
    resolver = _prepare(plan)
    resources = {address: copy.deepcopy(_row(plan, address)["change"]["after"])
                 for address in (ROLE, POLICY, BUCKET, DISTRIBUTION)}
    resources[ROLE] |= {"arn": f"arn:aws:iam::{ACCOUNT}:role/cnesdata-prod-static-observer",
                        "id": "cnesdata-prod-static-observer", "unique_id": "AROAFIXTURE"}
    bound = ib.bind_state(resolver, symbolic_state(resources))
    inline = bound[POLICY]
    parameters = {"PolicyName": inline["name"], "RoleName": inline["role"]}
    observed = {"RoleName": inline["role"], "PolicyName": inline["name"], "PolicyDocument": json.loads(inline["policy"])}
    assert ib.verify_api(resolver, bound, parameters, observed) == POLICY
    with pytest.raises(ValueError, match="iam=source_policy_api_document"):
        ib.verify_api(resolver, bound, parameters, observed | {"PolicyDocument": {"Version": "2012-10-17"}})


@pytest.mark.parametrize("mutation,error", [
    ("account", "iam=identity_arn"),
    ("service", "iam=identity_arn"),
    ("id-unknown", "iam=identity_name_unknown"),
    ("id-shape", "iam=identity_name"),
    ("inventory", "iam=instance_inventory|iam=selector"),
])
def test_distribuicao_cloudfront_recusa_identidade_fora_do_contrato(mutation, error):
    plan = _plan()
    row = _row(plan, DISTRIBUTION)["change"]
    if mutation == "account":
        row["after"]["arn"] = row["after"]["arn"].replace(ACCOUNT, ACCOUNT[:-1] + "4")
    if mutation == "service":
        row["after"]["arn"] = row["after"]["arn"].replace(":distribution/", ":streaming-distribution/")
    if mutation == "id-unknown":
        row["after_unknown"]["id"] = True
    if mutation == "id-shape":
        row["after"]["id"] = "eexample000000"
    if mutation == "inventory":
        _row(plan, DISTRIBUTION)["address"] += "[0]"
    with pytest.raises(ValueError, match=error):
        _prepare(plan)


def test_politica_planejada_divergente_da_fonte_e_recusada():
    plan = _plan()
    _row(plan, POLICY)["change"]["after"]["policy"] = '{"Version":"2012-10-17","Statement":[]}'
    with pytest.raises(ValueError, match="iam=known_source_policy"):
        _prepare(plan)


@pytest.mark.parametrize("web", ["missing", "null"])
def test_try_estreito_cai_no_padrao_so_por_atributo_ausente_ou_nulo(web):
    from tools.cnesdata_delivery.iam_source import SourceResolver
    plan, sources = _plan(), _sources()
    original = (b"static_web = {\n    bucket_arn       = module.static_web.bucket_arn\n"
                b"    distribution_arn = module.static_web.distribution_arn\n  }")
    replacement, expression = (
        (b"static_web = {\n    bucket_arn       = module.static_web.bucket_arn\n  }",
         {"references": ["module.static_web.bucket_arn", "module.static_web"]}) if web == "missing"
        else (b"static_web = null", {"constant_value": None}))
    assert original in sources[MAIN]
    sources[MAIN] = sources[MAIN].replace(original, replacement)
    plan["configuration"]["root_module"]["module_calls"]["runtime_iam"]["expressions"]["static_web"] = expression
    resolver = SourceResolver(plan, sources, {"generated_inputs": {"static_promotion": STATIC_PROMOTION},
                                              "account_id": ACCOUNT, "region": "us-east-2",
                                              "purpose": "application-prepare", "mode": "observer-bootstrap"})
    assert _local(resolver, "static_distribution") == ""
    if web == "missing":
        assert _local(resolver, "static_bucket") == "arn:aws:s3:::" + BUCKET_NAME


def test_try_estreito_propaga_falha_de_produtor_referenciado():
    plan, sources = _plan(), _sources()
    original = b'bucket_name = "${local.name_prefix}-static-web"'
    assert original in sources[MAIN]
    sources[MAIN] = sources[MAIN].replace(original, b"bucket_name = var.static_promotion.absent_name")
    plan["configuration"]["root_module"]["module_calls"]["static_web"]["expressions"]["bucket_name"] = {
        "references": ["var.static_promotion.absent_name", "var.static_promotion"]}
    with pytest.raises(ValueError, match="iam=selector"):
        _prepare(plan, sources)


def _evaluate(source, lookup):
    return Evaluator(lookup, Budget()).value(parse(source, Budget()))


def _raise(error):
    def lookup(path, scope):
        raise error
    return lookup


@pytest.mark.parametrize("source,lookup,error", [
    ('try(var.web.arn == "x", false)', lambda path, scope: "x", "iam=try_scope"),
    ('try([for key in var.keys : key], "")', lambda path, scope: [], "iam=try_scope"),
    ("try(var.web.arn, var.fallback)", lambda path, scope: "x", "iam=try_scope"),
    ('try(aws_s3_bucket.this.arn, "")', lambda path, scope: "x", "iam=try_scope"),
    ('try(var.web[*].arn, "")', lambda path, scope: ["x"], "iam=try_scope"),
    ('try(var.web.arn, "", "")', lambda path, scope: "x", "iam=try_scope"),
    ('try(sha256(var.web.arn), "")', lambda path, scope: "x", "iam=function_unsupported"),
    ('try(var.web.arn,, "")', lambda path, scope: "x", "iam=expression_unsupported"),
    ('try(var.web.arn, "")', _raise(ValueError("iam=selector_type")), "iam=selector_type"),
    ('try(var.web.arn, "")', _raise(DynamicError("iam=null_string")), "iam=null_string"),
    ('try(' + "(" * 48 + "var.web.arn" + ")" * 48 + ', "")', lambda path, scope: "x", "iam=expression_depth"),
])
def test_try_estreito_recusa_forma_e_propaga_erros_que_nao_sao_ausencia(source, lookup, error):
    with pytest.raises(ValueError, match=error):
        _evaluate(source, lookup)


def test_try_estreito_devolve_valor_pendente_sem_cair_no_padrao():
    value = _evaluate('try(var.web.arn, "")', lambda path, scope: Pending("module.static_web.arn"))
    assert value == Pending("module.static_web.arn")
    assert _evaluate('try(var.web.arn, "fallback")', lambda path, scope: "arn") == "arn"


@pytest.mark.parametrize("source,expected", [
    ("true && false", False),
    ("false || true && false", False),
    ('"a" == "a" && true', True),
    ("merge({a = 1}, {b = 2, a = 3})", {"a": 3, "b": 2}),
    ("flatten([[1, [2]], 3, []])", [1, 2, 3]),
    ('trimprefix("arn:aws:s3:::b", "arn:aws:s3:::")', "b"),
    ('urlencode("Prev+Theme=2/~a b._-")', "Prev%2BTheme%3D2%2F~a+b._-"),
])
def test_avaliador_cobre_as_funcoes_da_fonte_s18_como_o_tofu(source, expected):
    assert _evaluate(source, _raise(AssertionError("lookup"))) == expected


@pytest.mark.parametrize("source,error", [
    ("1 && true", "iam=boolean"),
    ("true && 1", "iam=boolean"),
    ("merge({a = 1}, [1])", "iam=merge_type"),
    ('trimprefix(1, "a")', "iam=trimprefix_type"),
    ("urlencode(1)", "iam=urlencode_type"),
])
def test_avaliador_recusa_tipos_fora_das_funcoes_da_fonte_s18(source, error):
    with pytest.raises(ValueError, match=error):
        _evaluate(source, _raise(AssertionError("lookup")))


@pytest.mark.parametrize("mutation", ["unknown", "absent", "absent-unflagged"])
def test_politicas_de_modo_exigem_documento_planejado_conhecido(mutation):
    from fixtures.cnesdata_delivery_lifecycle import mode_source_case
    plan, sources, inputs = mode_source_case()
    change = next(row for row in plan["resource_changes"] if row["type"] == "aws_iam_role_policy")["change"]
    if mutation != "absent-unflagged":
        change["after_unknown"]["policy"] = True
    if mutation != "unknown":
        change["after"].pop("policy")
    with pytest.raises(ValueError, match="iam=mode_unknown_policy"):
        ib.prepare(plan, inputs, ACCOUNT, "application-prepare", sources, mode="mode-canary")


def test_politicas_de_modo_seguem_o_plano_sem_avaliar_a_fonte():
    import re
    from fixtures.cnesdata_delivery_lifecycle import mode_source_case
    plan, sources, inputs = mode_source_case()
    path = "infra/opentofu/modules/runtime-iam/mode-canary.tf"
    sources[path] = re.sub(rb"policy = jsonencode\(.*\)\n", b'policy = sha256("unparsed")\n', sources[path])
    rows = [row for row in plan["resource_changes"] if row["type"] == "aws_iam_role_policy"]
    planned = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity",
                                                        "Resource": "*"}]}
    rows[0]["change"]["after"]["policy"] = json.dumps(planned)
    resolver = ib.prepare(plan, inputs, ACCOUNT, "application-prepare", sources, mode="mode-canary")
    assert len(resolver.traces) == 4
    assert resolver.policy(rows[0]["address"]) == planned
