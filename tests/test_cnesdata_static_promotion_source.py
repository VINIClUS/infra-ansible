"""Cadeia IAM da fonte S18 static-promotion.tf no prepare e no pós-apply do observer-bootstrap."""
import copy
import json
from pathlib import Path

import pytest

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import iam_boundary as ib
from tools.cnesdata_delivery.iam_expression import Budget, DynamicError, Evaluator, MissingTraversal, Pending, parse

FIXTURES = Path(__file__).parent / "fixtures"
SOURCES = FIXTURES / "cnesdata_delivery_sources"
S18 = FIXTURES / "cnesdata_delivery_s18_static_promotion.tf"
S18_SHA256 = "d0bc3a89e5238016b290ca202de9344911ca5270ebce7626e96addbb020e502a"
STATIC = "infra/opentofu/modules/runtime-iam/static-promotion.tf"
MAIN = "infra/opentofu/env/prod/main.tf"
MODE = "infra/opentofu/modules/runtime-iam/mode-canary.tf"
MODE_CANARY = FIXTURES / "cnesdata_delivery_s18_mode_canary.tf"
MODE_CANARY_SHA256 = "739558de5fb2017e64afc7fffa174c30e46e7740203b1df31c819de553983df3"
RENDERED = FIXTURES / "cnesdata_delivery_s18_static_policies.json"
# OpenTofu 1.13.9 `tofu output -raw` of local.static_policies over the S18 locals block, offline, OPERATIONAL inputs.
RENDERED_SHA256 = {
    "vector": {"normal": "490ed9a4d05bbcae5f4a7c31d8b988e85d0d87350743506bf5ad28096ba750ce",
               "recovery": "e9f86d2050ea3428f5401dd2ce920f11d381b0e89c06035bbbaf0007a6230733"},
    "multipart": {"normal": "490ed9a4d05bbcae5f4a7c31d8b988e85d0d87350743506bf5ad28096ba750ce",
                  "recovery": "02d0e4729fb730138c37e3e84a3bf220a9d1988961dd69a719ca57eae2bcbcda"},
    "sem-rollback": {"normal": "490ed9a4d05bbcae5f4a7c31d8b988e85d0d87350743506bf5ad28096ba750ce",
                     "recovery": "85f32baa03bf62d9d5a2858083568e8e6262ac555be5698c48f2761d93450532"},
}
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
    ("try(var.web.arn == var.other, false)", lambda path, scope: "x", "iam=try_scope"),
    ('try(var.web.arn > 1, false)', lambda path, scope: 2, "iam=try_scope"),
    ("try([for key in aws_s3_bucket.this : key], [])", lambda path, scope: [], "iam=try_scope"),
    ("try([for key in var.keys : key], [1])", lambda path, scope: [], "iam=try_scope"),
    ("try(flatten(var.keys), [])", lambda path, scope: [], "iam=try_scope"),
    ('try(var.web.arn == "x", false)', lambda path, scope: Pending("arn"), "iam=condition_unknown"),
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


OPERATIONAL = {
    "mode": "operational", "candidate_keys": ["assets/app.js", "index.html", "theme-init.js"],
    "rollback_versions": [{"key": "index.html", "version_id": "Prev.Index_1"},
                          {"key": "theme-init.js", "version_id": "Prev+Theme=2"}],
    "retire_versions": [{"key": "assets/old.js", "version_id": "Old~Version/3"},
                        {"key": "assets/old.js", "version_id": "Older-4"}],
    "multipart_keys": [], "enabled_until": "2027-02-12T00:00:00Z",
    "binding": {"release_id": "r1", "run_id": 42, "run_attempt": 1, "generation": 2, "product_source_sha": "a" * 40,
                "shared_source_sha": "b" * 40, "static_plan_sha256": "c" * 64},
    "application_promotion": {"enabled_until": "2027-02-12T00:00:00Z"}, "inventory_sha256": "d" * 64,
}
VARIANTS = {"vector": {}, "multipart": {"multipart_keys": ["assets/big.js", "index.html"]},
            "sem-rollback": {"rollback_versions": []}}


def _instance(kind, alias, after, unknown):
    return {"address": f"module.runtime_iam.{kind}.{alias}[0]", "module_address": "module.runtime_iam", "mode": "managed",
            "type": kind, "name": alias, "index": 0,
            "change": {"actions": ["create"], "before": None, "after": after, "after_unknown": unknown}}


def _operational_plan(variant):
    plan = _plan("E2SYNTHETIC0")
    promotion = copy.deepcopy(OPERATIONAL) | VARIANTS[variant]
    plan["variables"]["static_promotion"]["value"] = promotion
    for address in (ROLE, POLICY):
        change = _row(plan, address)["change"]
        change.update(actions=["no-op"], before=copy.deepcopy(change["after"]))
    rendered = json.loads(RENDERED.read_text())[variant]
    module = plan["configuration"]["root_module"]["module_calls"]["runtime_iam"]["module"]
    observer = [row for row in module["resources"] if row["name"] == "static_observer"]
    for alias in ("normal", "recovery"):
        assert c.sha(rendered[alias].encode()) == RENDERED_SHA256[variant][alias]
        name = "cnesdata-prod-static-" + alias
        plan["resource_changes"] += [
            _instance("aws_iam_role", "static_" + alias, {"name": name, "max_session_duration": 3600},
                      {"arn": True, "id": True, "unique_id": True}),
            _instance("aws_iam_role_policy", "static_" + alias,
                      {"name": name + "-runtime", "role": name, "policy": rendered[alias]}, {"id": True})]
        module["resources"] += json.loads(json.dumps(observer).replace("static_observer", "static_" + alias)
                                          .replace("local.static_enabled", "local.static_operational")
                                          .replace(".observer", "." + alias))
    return plan, promotion, rendered


@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_prepare_operational_resolve_normal_e_recovery_da_fonte_s18(variant):
    from fixtures.cnesdata_delivery_lifecycle import STATIC_POLICY_VECTOR
    plan, promotion, rendered = _operational_plan(variant)
    resolver = ib.prepare(plan, {"static_promotion": promotion}, ACCOUNT, "application-prepare", _sources(),
                          mode="operational")
    assert resolver.traces == {f"module.runtime_iam.aws_iam_role_policy.static_{alias}[0]":
                               {f"module.runtime_iam.aws_iam_role.static_{alias}[0]"} for alias in ("normal", "recovery")}
    for alias in ("normal", "recovery"):
        assert resolver.evaluate("runtime_iam", ("ref", ("local", "static_policies", alias))) == rendered[alias]
    assert RENDERED_SHA256[variant]["normal"] == STATIC_POLICY_VECTOR["normal"]["sha256"]


def test_prepare_operational_recusa_politica_planejada_divergente_da_fonte():
    plan, promotion, _ = _operational_plan("vector")
    _row(plan, "module.runtime_iam.aws_iam_role_policy.static_recovery[0]")["change"]["after"]["policy"] = (
        json.loads(RENDERED.read_text())["multipart"]["recovery"])
    with pytest.raises(ValueError, match="iam=known_source_policy"):
        ib.prepare(plan, {"static_promotion": promotion}, ACCOUNT, "application-prepare", _sources(), mode="operational")


@pytest.mark.parametrize("source,lookup,expected", [
    ('try(var.web.mode == "operational", false)', _raise(MissingTraversal("iam=selector")), False),
    ('try(var.web.mode == "operational", false)', lambda path, scope: "operational", True),
    ('try(var.web.mode != "operational", true)', _raise(MissingTraversal("iam=selector_type")), True),
    ("try([for key in var.keys : key], [])", _raise(MissingTraversal("iam=object_binding")), []),
    ("try([for key in var.keys : key], [])", lambda path, scope: ["a"] if path[0] == "var" else scope[path[0]], ["a"]),
    ("try(flatten([for key in var.keys : [key, key]]), [])", lambda path, scope: ["a"] if path[0] == "var" else scope[path[0]],
     ["a", "a"]),
    ("try(var.web.binding, {})", _raise(MissingTraversal("iam=selector")), {}),
])
def test_try_estreito_cobre_as_formas_operacionais_da_fonte_s18(source, lookup, expected):
    assert _evaluate(source, lookup) == expected


def _bound(keys):
    def lookup(path, scope):
        value, fields = (keys, path[2:]) if path[0] == "var" else (scope[path[0]], path[1:])
        for field in fields:
            if type(value) is not dict or field not in value:
                raise MissingTraversal("iam=selector")
            value = value[field]
        return value
    return lookup


@pytest.mark.parametrize("source", [
    "try([for ref in var.keys : ref.missing], [])",
    "try(flatten([for ref in var.keys : [ref.key, ref.missing]]), [])",
])
def test_try_estreito_propaga_ausencia_no_corpo_do_for(source):
    with pytest.raises(MissingTraversal, match="iam=selector"):
        _evaluate(source, _bound([{"key": "index.html"}]))
    assert _evaluate("try([for ref in var.keys : ref.key], [])", _bound([{"key": "index.html"}])) == ["index.html"]


@pytest.mark.parametrize("field,alias", [("retire_versions", "normal"), ("rollback_versions", "recovery")])
def test_operational_propaga_versao_sem_atributo_no_corpo_do_for(field, alias):
    from tools.cnesdata_delivery.iam_source import SourceResolver
    plan, promotion, _ = _operational_plan("vector")
    promotion[field][0].pop("version_id")
    resolver = SourceResolver(plan, _sources(), {"generated_inputs": {"static_promotion": promotion},
                                                 "account_id": ACCOUNT, "region": "us-east-2",
                                                 "purpose": "application-prepare", "mode": "operational"})
    with pytest.raises(ValueError, match="iam=selector"):
        resolver.evaluate("runtime_iam", ("ref", ("local", "static_policies", alias)))


def _mode_plan():
    closed = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
    plan = _plan()
    call = plan["configuration"]["root_module"]["module_calls"]["runtime_iam"]
    call["expressions"]["mode_canary"] = {"references": ["var.mode_canary"]}
    call["module"]["resources"], plan["resource_changes"] = [], []
    for alias in ("mode_seed", "mode_dispatch", "mode_audit_launch", "mode_observe"):
        name = "cnesdata-prod-" + alias.replace("_", "-")
        names = {"references": [f"local.mode_names.{alias}", "local.mode_names"]}
        role = {"references": [f"aws_iam_role.{alias}[0].name", f"aws_iam_role.{alias}[0]", f"aws_iam_role.{alias}"]}
        policy = {"references": [f"local.mode_policies.{alias}", "local.mode_policies"]}
        for kind, after, expressions in (("aws_iam_role", {"name": name}, {"name": names}),
                                         ("aws_iam_role_policy", {"name": name + "-runtime", "role": name, "policy": closed},
                                          {"name": names, "role": role, "policy": policy})):
            plan["resource_changes"].append(_instance(kind, alias, after, {}))
            call["module"]["resources"].append({"address": f"{kind}.{alias}", "mode": "managed", "type": kind, "name": alias,
                                                "count_expression": {"references": ["local.mode_enabled"]},
                                                "expressions": expressions})
    plan["variables"]["mode_canary"] = {"value": {"fixture_only": True}}
    return plan


def test_prepare_mode_canary_le_os_locals_mode_do_mode_canary_tf_real():
    raw = MODE_CANARY.read_bytes()
    assert c.sha(raw) == MODE_CANARY_SHA256
    resolver = ib.prepare(_mode_plan(), {"mode_canary": {"fixture_only": True}}, ACCOUNT, "application-prepare",
                          _sources() | {MODE: raw}, mode="mode-canary")
    assert len(resolver.traces) == 4
    for address in resolver.traces:
        assert resolver.role_producer(address) == address.replace("aws_iam_role_policy", "aws_iam_role")
    assert _local(resolver, "mode_names")["mode_audit_launch"] == "cnesdata-prod-mode-audit-launch"


def test_locals_mode_exigem_escopo_de_modo():
    from tools.cnesdata_delivery.iam_source import SourceResolver
    plan, sources = _plan(), _sources() | {MODE: MODE_CANARY.read_bytes()}
    resolver = SourceResolver(plan, sources, {"generated_inputs": {"static_promotion": STATIC_PROMOTION},
                                              "account_id": ACCOUNT, "region": "us-east-2",
                                              "purpose": "application-prepare", "mode": "observer-bootstrap"})
    with pytest.raises(ValueError, match="iam=mode_local_scope"):
        _local(resolver, "mode_enabled")
