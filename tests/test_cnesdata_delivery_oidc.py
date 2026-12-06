"""Rendered native role/trust/effective policy checks, not Terraform text assertions."""
import json
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures/cnesdata_delivery_roles_anywhere"


def activation_governance():
    from test_cnesdata_session_capacity import governance
    gov = governance()
    prefix = gov["evidence_prefix"] + "ext2/" + "a" * 40 + "/42448000000/1/"
    gov["activation_read"] = {
        "ceiling": {"bucket_arn": "arn:aws:s3:::" + gov["evidence_bucket"],
            "cipher_kms_key_arn": gov["evidence_kms_key_arn"],
            "keys": dict(zip(("payload", "signature", "receipt"),
                (prefix + name for name in ("activation.json", "signature.der", "receipt.json"))))},
        "ordinary_bucket_denies": ["s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "s3:GetBucketObjectLockConfiguration"],
        "plan_role_arn": gov["roles"]["plan"], "identity_sha256": "b" * 64, "session_sha256": "c" * 64,
    }
    return gov


def test_activation_restrictions_exact_capacity_and_original_deadline():
    import copy
    from tools.cnesdata_delivery import session_policy as sp
    gov = activation_governance()
    versions = dict(zip(("payload", "signature", "receipt"), ("P" * 32, "S" * 32, "R" * 32)))
    for selected, expected in (({"receipt": versions["receipt"]}, 1119), (versions, 1068)):
        request = sp.activation_request(gov, selected, deadline="2030-01-01T00:15:00Z")
        assert len(request["Policy"]) + len(request["PolicyArns"][0]["arn"]) == expected
        statements = json.loads(request["Policy"])["Statement"]
        assert statements[0]["Condition"] == {"DateGreaterThanEquals": {"aws:CurrentTime": "2030-01-01T00:15:00Z"}}
        assert not any("NotAction" in statement or "NotResource" in statement for statement in statements)
        assert request["PolicyArns"] == [{"arn": sp.managed_arn(gov, "plan_activation")}]
    versions["receipt"] = "R" * 1024
    with pytest.raises(ValueError, match="2048"):
        sp.activation_request(gov, versions, deadline="2030-01-01T00:15:00Z")
    for selected in ({}, {"payload": "P"}, {"receipt": None}, {"receipt": "null"}, {"receipt": True}):
        with pytest.raises(ValueError):
            sp.activation_request(gov, selected, deadline="2030-01-01T00:15:00Z")
    bad = copy.deepcopy(gov)
    bad["activation_read"]["ceiling"]["keys"]["receipt"] += "*"
    with pytest.raises(ValueError):
        sp.activation_request(bad, {"receipt": "R"}, deadline="2030-01-01T00:15:00Z")


def test_activation_deadline_evaluator_denies_equality_and_requires_timezone():
    from tools.cnesdata_delivery.iam_boundary import effective_iam
    identity = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObjectVersion", "Resource": "*"}]}
    session = {"Version": "2012-10-17", "Statement": identity["Statement"] + [
        {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {
            "DateGreaterThanEquals": {"aws:CurrentTime": "2030-01-01T00:15:00Z"}}}]}
    for now, allowed in (("2030-01-01T00:14:59Z", True), ("2030-01-01T00:15:00Z", False), ("2030-01-01T00:15:01Z", False)):
        assert effective_iam(identity, [session], "s3:GetObjectVersion", "arn:aws:s3:::bucket/object", {"aws:CurrentTime": now}) is allowed
    with pytest.raises(ValueError, match="timezone"):
        effective_iam(identity, [session], "s3:GetObjectVersion", "arn:aws:s3:::bucket/object", {"aws:CurrentTime": "2030-01-01T00:14:59"})


@pytest.fixture(scope="module")
def native():
    from fixtures.cnesdata_delivery_oidc_native import Native
    instance = Native()
    yield instance
    instance.temp.cleanup()


def variables():
    return {"account_id": "111122223333", "region": "us-east-2", "ca_certificate_pem": (FIXTURE / "ca.crt").read_text(),
            "identity": {"trust_anchor_name": "synthetic-anchor", "role_name": "synthetic-cnesdata-api", "profile_name": "synthetic-profile",
                         "common_name": "synthetic-cnesdata-api", "san_uri": "spiffe://synthetic.invalid/cnesdata/api", "duration_seconds": 900},
            "github_delivery": {"provider_arn": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
                "provider_client_ids": ["sts.amazonaws.com"], "provider_thumbprints": ["0" * 40], "read_resource_arns": [],
                "plan_role_name": "cnesdata-test-plan", "deploy_role_name": "cnesdata-test-deploy", "plan_workflow_sha": "a" * 40,
                "deploy_workflow_sha": "b" * 40, "enabled_until": "2030-01-01T00:00:00Z", "state_bucket_arn": "arn:aws:s3:::synthetic-state",
                "state_kms_arn": "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-4000-8000-000000000001",
                "evidence_bucket_arn": "arn:aws:s3:::synthetic-evidence",
                "evidence_kms_arn": "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-4000-8000-000000000002",
                "evidence_prefix": "cnesdata/prod/evidence/", "product_permissions": [], "pass_roles": []}}


def render(native, values, name):
    code, plans, errors = native.plan(values, name)
    assert code == 0, json.dumps(errors, indent=2)
    values = plans[0]["planned_values"]
    return {r["address"]: r["values"] for r in values["root_module"]["resources"] if r["mode"] == "managed"}, values["outputs"]


def application_values():
    values = variables()
    roles = {"observer": "static-observer", "normal": "static-normal", "recovery": "static-recovery",
             "seeder": "canary-seeder", "verifier": "canary-verifier", "fence_operator": "promotion-fence-operator",
             "mode_seed": "mode-seed", "mode_dispatch": "mode-dispatch",
             "mode_audit_launch": "mode-audit-launch", "mode_observe": "mode-observe"}
    values["application_promotion"] = {"role_name": "cnesdata-prod-application", "workflow_sha": "c" * 40,
        "source_closure_sha256": "d" * 64, "enabled_until": "2030-01-01T00:00:00Z",
        "delegations": {k: "arn:aws:iam::111122223333:role/cnesdata-prod-" + v for k, v in roles.items()}}
    return values


def test_application_is_absent_by_default(native):
    resources, outputs = render(native, variables(), "application-disabled")
    assert not any(k.startswith("aws_iam_role.application") for k in resources)
    assert outputs.get("application_promotion", {}).get("value") is None
    assert outputs.get("application_coordination_policy", {}).get("value") is None


def test_application_owns_coordination_and_only_exact_product_delegation(native):
    resources, outputs = render(native, application_values(), "application-enabled")
    assert "aws_iam_role.application[0]" in resources
    policy = json.loads(resources["aws_iam_role_policy.application[0]"]["policy"])
    role = resources["aws_iam_role.application[0]"]
    trust = json.loads(role["assume_role_policy"])["Statement"]
    assert len(trust) == 1
    assert trust[0]["Principal"] == {"Federated": variables()["github_delivery"]["provider_arn"]}
    assert trust[0]["Condition"]["StringEquals"] == {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:VINIClUS/CnesData:environment:production",
        "token.actions.githubusercontent.com:job_workflow_ref": "VINIClUS/infra-ansible/.github/workflows/reusable-cnesdata-application-gate.yml@" + "c" * 40}
    fragment = outputs["application_promotion"]
    assert fragment["sensitive"] is True
    assert fragment["value"]["application_role_arn"] == "arn:aws:iam::111122223333:role/cnesdata-prod-application"
    assert fragment["value"]["application_role_name"] == "cnesdata-prod-application"
    assert fragment["value"]["producer"]["workflow_sha"] == "c" * 40
    assert fragment["value"]["fragment_version"] == 4
    assert "caller" not in fragment["value"] and "predecessor_reads" not in fragment["value"]
    assert fragment["value"]["caller_by_purpose"] == {
        purpose: {"repository": "VINIClUS/CnesData", "workflow_path": path,
                  "ref": "refs/heads/main", "environment": "production"}
        for purpose, path in (("promotion", ".github/workflows/promote-production.yml"),
                              ("mode-readiness-drill", ".github/workflows/readiness-production.yml"))}
    from fixtures.cnesdata_iam_evaluation import allowed
    roles = application_values()["application_promotion"]["delegations"]
    assert allowed(policy, "sts:AssumeRole", roles["observer"], {"sts:RoleSessionName": "sp-i-" + "a" * 40})
    assert not allowed(policy, "sts:AssumeRole", "arn:aws:iam::111122223333:role/limnopulse-observer", {"sts:RoleSessionName": "sp-i-" + "a" * 40})
    assert not allowed(policy, "sts:AssumeRole", roles["observer"], {"sts:RoleSessionName": "arbitrary"})
    modes = {"mode_seed": ("us", "rs", "ds"), "mode_dispatch": ("ux", "rx", "dx", "dr", "h1", "h2"),
             "mode_audit_launch": ("ax",), "mode_observe": ("uo", "ro", "ao", "do")}
    for alias, codes in modes.items():
        for code in {code for group in modes.values() for code in group}:
            assert allowed(policy, "sts:AssumeRole", roles[alias],
                           {"sts:RoleSessionName": "mc-" + code + "-" + "a" * 40}) is (code in codes)
        for bad in ("mc-zz-" + "a" * 40, "mc-" + codes[0] + "-" + "a" * 39,
                    "mc-" + codes[0] + "-" + "a" * 41):
            assert not allowed(policy, "sts:AssumeRole", roles[alias], {"sts:RoleSessionName": bad})
    for action, resource in [("s3:PutObject", "arn:aws:s3:::cnesdata-prod-static-web/index.html"),
                             ("s3:GetObject", "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate"),
                             ("cloudfront:CreateInvalidation", "arn:aws:cloudfront::111122223333:distribution/EXAMPLE")]:
        assert not allowed(policy, action, resource)
    assert set(outputs["github"]["value"]) == {"infrastructure_plan_role_arn", "infrastructure_deploy_role_arn"}


@pytest.mark.parametrize("status,purpose,names", [
    ("planned", "phase-a", {"envelope.json", "lease.json", "checkpoint.json"}),
    ("applied", "phase-a", {"envelope.json", "lease.json", "checkpoint.json", "drift.json", "ecr-before.json"}),
    ("applied", "bootstrap", {"envelope.json", "lease.json", "checkpoint.json", "drift.json"}),
    ("terminal", "application", {"terminal.json", "lease.json", "checkpoint.json"}),
])
def test_native_application_history_exact_objects_and_decrypt_only(native, status, purpose, names):
    from fixtures.cnesdata_iam_evaluation import allowed
    from tools.cnesdata_delivery import contract as c
    data = application_values()
    history = {"protocol": "lifecycle" if status == "terminal" else "legacy-infra", "source_sha": "e" * 40,
               "run_id": 42, "run_attempt": 2, "status": status, "purpose": purpose}
    data["application_promotion"]["predecessor_read"] = history
    resources, outputs = render(native, data, "history-" + status + "-" + purpose)
    fragment = outputs["application_promotion"]["value"]
    assert fragment["fragment_version"] == 4
    assert {k: fragment["predecessor_reads"][k] for k in history} == history
    private = fragment["predecessor_reads"]
    root = "arn:aws:s3:::synthetic-evidence/cnesdata/prod/evidence/"
    prefix = root + ("lifecycle/" if status == "terminal" else "") + "e" * 40 + "/42/2/" + status + "/"
    assert set(private["object_arns"]) == {prefix + name for name in names}
    history_policy = json.loads(resources["aws_iam_role_policy.application_history[0]"]["policy"])
    assert private["policy_sha256"] == c.sha(resources["aws_iam_role_policy.application_history[0]"]["policy"].encode())
    key = data["github_delivery"]["evidence_kms_arn"]
    for name in names:
        obj = prefix + name
        context = {"kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:EncryptionContext:aws:s3:arn": obj}
        assert allowed(history_policy, "s3:GetObject", obj)
        assert allowed(history_policy, "kms:Decrypt", key, context)
        for action in ("s3:PutObject", "s3:DeleteObject", "s3:GetObjectVersion"):
            assert not allowed(history_policy, action, obj)
        assert not allowed(history_policy, "kms:Encrypt", key, context)
        assert not allowed(history_policy, "kms:GenerateDataKey", key, context)
        assert not allowed(history_policy, "kms:Decrypt", key, context | {"kms:ViaService": "s3.us-east-1.amazonaws.com"})
    for obj in (prefix + "unknown.json", prefix.replace("/42/2/", "/43/2/") + "checkpoint.json",
                "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate"):
        assert not allowed(history_policy, "s3:GetObject", obj)
        assert not allowed(history_policy, "kms:Decrypt", key, {"kms:ViaService": "s3.us-east-2.amazonaws.com",
                                                               "kms:EncryptionContext:aws:s3:arn": obj})


def test_rendered_oidc_roles_are_separate_and_exact(native):
    resources, outputs = render(native, variables(), "oidc")
    for role, char in (("plan", "a"), ("deploy", "b")):
        rendered = resources[f'aws_iam_role.delivery["{role}"]']
        trust = json.loads(rendered["assume_role_policy"])
        assert len(trust["Statement"]) == 1
        statement = trust["Statement"][0]
        assert statement["Action"] == "sts:AssumeRoleWithWebIdentity"
        assert statement["Principal"] == {"Federated": variables()["github_delivery"]["provider_arn"]}
        exact = statement["Condition"]["StringEquals"]
        assert exact == {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
            "token.actions.githubusercontent.com:sub": "repo:VINIClUS/CnesData:environment:production",
            "token.actions.githubusercontent.com:job_workflow_ref":
            f"VINIClUS/infra-ansible/.github/workflows/reusable-cnesdata-infra-{role}-gate.yml@{char * 40}"}
        assert statement["Condition"]["DateLessThan"] == {"aws:CurrentTime": "2030-01-01T00:00:00Z"}
        policy = json.loads(resources[f'aws_iam_role_policy.delivery["{role}"]']["policy"])
        assert any(s["Effect"] == "Deny" and "sts:AssumeRole" in s["Action"] for s in policy["Statement"])
        state = "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate"
        writers = [s for s in policy["Statement"] if s["Effect"] == "Allow" and s["Resource"] == state and "s3:PutObject" in s["Action"]]
        assert bool(writers) is (role == "deploy")
        assert not any(s["Effect"] == "Allow" and any(a.endswith(":*") for a in s["Action"]) for s in policy["Statement"])
        from tools.cnesdata_delivery.session_policy import request
        from fixtures.cnesdata_iam_evaluation import effective as permits
        settings = variables()["github_delivery"]
        governance = {"account_id": variables()["account_id"], "state_bucket": "synthetic-state",
            "evidence_bucket": "synthetic-evidence", "state_kms_key_arn": settings["state_kms_arn"],
            "evidence_kms_key_arn": settings["evidence_kms_arn"], "evidence_prefix": settings["evidence_prefix"],
            "roles": {kind: f"arn:aws:iam::111122223333:role/cnesdata-test-{kind}" for kind in ("plan", "deploy")}}
        historical = "cnesdata/prod/evidence/" + "c" * 40 + "/9/1/planned/*"
        session_request = request(governance, "d" * 40, 10, 1, role, [historical])
        session = json.loads(session_request["Policy"])
        managed = json.loads(resources[f'aws_iam_policy.delivery_session["{role}"]']["policy"])
        assert len(session_request["Policy"]) + sum(len(item["arn"]) for item in session_request["PolicyArns"]) <= 2048
        def effective(action, resource, context=None):
            return permits(policy, managed, session, action, resource, context)
        status = "planned" if role == "plan" else "applied"
        own_prefix = "cnesdata/prod/evidence/" + "d" * 40 + "/10/1/" + status + "/"
        own = "arn:aws:s3:::synthetic-evidence/" + own_prefix + "envelope.json"
        old = "arn:aws:s3:::synthetic-evidence/" + historical[:-1] + "plan.bin"
        assert effective("s3:PutObject", own) and effective("s3:GetObject", own)
        assert effective("s3:GetObject", old) and not effective("s3:PutObject", old)
        assert not effective("s3:DeleteObject", own) and not effective("s3:DeleteObject", old)
        assert not effective("s3:GetObjectVersion", old, {"s3:VersionId": "unapproved"})
        assert not effective("s3:ListBucketVersions", settings["evidence_bucket_arn"])
        assert not effective("s3:ListBucket", settings["evidence_bucket_arn"], {"s3:prefix": own_prefix})
        assert not effective("s3:ListBucket", settings["evidence_bucket_arn"], {"s3:prefix": "cnesdata/prod/evidence/"})
        assert effective("s3:PutObject", state) is (role == "deploy")
        assert effective("s3:DeleteObject", state + ".tflock")
        assert not effective("s3:DeleteObject", state)
        context = {"kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:EncryptionContext:aws:s3:arn": own}
        assert effective("kms:GenerateDataKey", settings["evidence_kms_arn"], context)
        assert not effective("kms:GenerateDataKey", settings["evidence_kms_arn"], context | {"kms:EncryptionContext:aws:s3:arn": old})
        assert effective("kms:Decrypt", settings["evidence_kms_arn"], context | {"kms:EncryptionContext:aws:s3:arn": old})
        assert not effective("kms:Decrypt", settings["evidence_kms_arn"], context | {"kms:ViaService": "ec2.us-east-2.amazonaws.com"})
        assert not effective("sts:AssumeRole", "*")
    assert set(outputs["github"]["value"]) == {"infrastructure_plan_role_arn", "infrastructure_deploy_role_arn"}
    assert not any(key.startswith("aws_iam_openid_connect_provider.") for key in resources)


@pytest.mark.parametrize("field,value", [("plan_workflow_sha", "main"), ("provider_arn", "arn:aws:iam::999988887777:oidc-provider/token.actions.githubusercontent.com")])
def test_native_rejects_unreviewed_provider_or_mutable_trust(native, field, value):
    data = variables()
    data["github_delivery"][field] = value
    code, _, diagnostics = native.plan(data, "invalid-" + field)
    assert code != 0 and diagnostics


def test_native_identity_managed_and_inline_bound_exact_inverse(native):
    from fixtures.cnesdata_iam_evaluation import effective
    from tools.cnesdata_delivery.session_policy import lifecycle_request
    data = application_values()
    owned = "arn:aws:scheduler:us-east-2:111122223333:schedule/cnesdata-prod/cnesdata-prod-audit"
    preexisting = owned + "-prior"
    foreign = owned.replace("cnesdata-prod-audit", "other-product-audit")
    data["github_delivery"]["product_permissions"] = [{"actions": ["scheduler:DeleteSchedule"], "resources": [owned, preexisting]}]
    resources, _ = render(native, data, "inverse-native-boundary")
    identity = json.loads(resources['aws_iam_role_policy.delivery["deploy"]']["policy"])
    managed = json.loads(resources['aws_iam_policy.delivery_session["deploy"]']["policy"])
    settings = data["github_delivery"]
    governance = {"account_id": data["account_id"], "state_bucket": "synthetic-state", "evidence_bucket": "synthetic-evidence",
                  "evidence_prefix": settings["evidence_prefix"], "evidence_kms_key_arn": settings["evidence_kms_arn"],
                  "roles": {"deploy": "arn:aws:iam::111122223333:role/cnesdata-test-deploy"}}
    advance = json.loads(lifecycle_request(governance, "a" * 40, 123, 1, "deploy", "phase-c-audit",
                                          direction="advance")["Policy"])
    inverse = json.loads(lifecycle_request(governance, "a" * 40, 123, 1, "deploy", "phase-c-audit-converge",
                                          direction="converge", delete_resources=[owned])["Policy"])
    assert not effective(identity, managed, advance, "scheduler:DeleteSchedule", owned)
    assert effective(identity, managed, inverse, "scheduler:DeleteSchedule", owned)
    assert not effective(identity, managed, inverse, "scheduler:DeleteSchedule", preexisting)
    assert not effective(identity, managed, inverse, "scheduler:DeleteSchedule", foreign)
    lease = "arn:aws:s3:::synthetic-state/shared/cnesdata-delivery/prod/coordination/cnesdata-prod.lease.json"
    assert effective(identity, managed, inverse, "s3:GetObject", lease)
    assert not effective(identity, managed, inverse, "s3:PutObject", lease)
    assert not effective(identity, managed, inverse, "s3:DeleteObject", lease)


def test_native_application_sessions_separate_keeper_history_and_operation(native):
    from fixtures.cnesdata_iam_evaluation import effective
    from tools.cnesdata_delivery.session_policy import application_request
    data = application_values()
    data["application_promotion"]["predecessor_read"] = {
        "protocol": "legacy-infra", "source_sha": "e" * 40, "run_id": 42, "run_attempt": 2,
        "status": "applied", "purpose": "phase-a"}
    resources, outputs = render(native, data, "application-session-union")
    identity = json.loads(resources["aws_iam_role_policy.application[0]"]["policy"])
    identity["Statement"] += json.loads(resources["aws_iam_role_policy.application_history[0]"]["policy"])["Statement"]
    managed = json.loads(resources["aws_iam_policy.application_session[0]"]["policy"])
    ops = json.loads(resources["aws_iam_policy.application_ops_session[0]"]["policy"])
    settings = data["github_delivery"]
    roles = data["application_promotion"]["delegations"]
    governance = {"account_id": data["account_id"], "state_bucket": "synthetic-state", "evidence_bucket": "synthetic-evidence",
                  "evidence_prefix": settings["evidence_prefix"], "evidence_kms_key_arn": settings["evidence_kms_arn"],
                  "roles": {"application": "arn:aws:iam::111122223333:role/cnesdata-prod-application"},
                  "application_delegations": roles}
    requests = [application_request(governance, "b" * 40, 44, 1, "keeper", application_purpose="promotion"),
                application_request(governance, "b" * 40, 44, 1, "publish-static", application_purpose="promotion",
                            delegations=["normal", "observer"], sessions={"normal": "sp-publish-" + "a" * 40, "observer": "sp-i-" + "a" * 40})]
    for request in requests:
        assert len(request["Policy"]) + len(request["PolicyArns"][0]["arn"]) <= 2048
    keeper, operation = (json.loads(x["Policy"]) for x in requests)
    lease = "arn:aws:s3:::synthetic-state/shared/cnesdata-delivery/prod/coordination/cnesdata-prod.lease.json"
    assert effective(identity, managed, keeper, "s3:PutObject", lease)
    assert not effective(identity, ops, operation, "s3:PutObject", lease)
    assert effective(identity, ops, operation, "s3:GetObject", lease)
    history = outputs["application_promotion"]["value"]["predecessor_reads"]["object_arns"]
    for arn in history:
        assert effective(identity, managed, keeper, "s3:GetObject", arn)
        assert not effective(identity, ops, operation, "s3:GetObject", arn)
        assert not effective(identity, managed, keeper, "s3:PutObject", arn)
        context = {"kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:EncryptionContext:aws:s3:arn": arn}
        assert effective(identity, managed, keeper, "kms:Decrypt", settings["evidence_kms_arn"], context)
        assert not effective(identity, managed, keeper, "kms:Encrypt", settings["evidence_kms_arn"], context)
    own = "arn:aws:s3:::synthetic-evidence/cnesdata/prod/evidence/lifecycle/" + "b" * 40 + "/44/1/"
    for policy, document, step in ((keeper, managed, "terminal"), (operation, ops, "publish-static")):
        assert effective(identity, document, policy, "s3:PutObject", own + step + "/receipt.json")
        assert not effective(identity, document, policy, "s3:PutObject", own + "other-step/receipt.json")
        assert not effective(identity, document, policy, "s3:GetObject", own.replace("/44/1/", "/45/1/") + "receipt.json")
        assert not effective(identity, document, policy, "s3:GetObject", "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate")
    for role, pattern in (("normal", "sp-publish-" + "a" * 40), ("observer", "sp-i-" + "a" * 40)):
        assert effective(identity, ops, operation, "sts:AssumeRole", roles[role], {"sts:RoleSessionName": pattern})
        assert not effective(identity, managed, keeper, "sts:AssumeRole", roles[role], {"sts:RoleSessionName": pattern})
        assert not effective(identity, ops, operation, "sts:AssumeRole", roles[role], {"sts:RoleSessionName": pattern[:-1] + "b"})
    assert not effective(identity, ops, operation, "sts:AssumeRole", roles["recovery"], {"sts:RoleSessionName": "sp-rollback-" + "a" * 40})


@pytest.mark.parametrize("step", ["closed-ready", "keeper"])
@pytest.mark.parametrize("with_history", [False, True])
def test_native_application_fragment_requires_original_owner_and_exact_iam_readback(native, with_history, step, monkeypatch, tmp_path):
    import copy
    from urllib.parse import quote
    from tools.cnesdata_delivery import contract as c, session_owner
    from tools.cnesdata_delivery.session_policy import managed_arn
    from test_cnesdata_session_owner import original_owner
    gov, descriptor, proof, files, api, now = original_owner("plan", "application-prepare")
    data = application_values()
    data["application_promotion"]["enabled_until"] = c.utc(now + 10000)
    if with_history:
        data["application_promotion"]["predecessor_read"] = {
            "protocol": "legacy-infra", "source_sha": "e" * 40, "run_id": 42, "run_attempt": 2,
            "status": "applied", "purpose": "phase-a"}
    resources, outputs = render(native, data, "application-fragment-readback-" + str(with_history))
    fragment = outputs["application_promotion"]["value"]
    settings = data["github_delivery"]
    gov.update(state_bucket="synthetic-state", evidence_bucket="synthetic-evidence", evidence_prefix=settings["evidence_prefix"],
               state_kms_key_arn=settings["state_kms_arn"], evidence_kms_key_arn=settings["evidence_kms_arn"],
               application_fragment=fragment, application_configuration=data["application_promotion"],
               application_source_closure_sha256=data["application_promotion"]["source_closure_sha256"],
               gate_shas={"application": "c" * 40})
    if with_history:
        from tools.cnesdata_delivery.session_policy import predecessor_keys
        gov["predecessor_read"] = data["application_promotion"]["predecessor_read"]
        # Native IAM fixture: structural historical metadata only. Real original
        # receipt/private-byte authentication is exercised by application tests.
        entries = [{"name": key.rsplit("/", 1)[1], "sha256": c.sha(key.encode()), "size": 10}
                   for key in predecessor_keys(gov, gov["predecessor_read"])]
        gov["lifecycle_predecessor"] = {"predecessor_version": 1, "protocol": "legacy-infra", "repository": c.REPOSITORY,
            "source_sha": "e" * 40, "run_id": 42, "run_attempt": 2, "owner_sha256": "a" * 64, "generation": None,
            "session_sha256": "b" * 64, "checkpoint_sha256": next(x["sha256"] for x in entries if x["name"] == "checkpoint.json"),
            "artifact_id": 42, "artifact_digest": "sha256:" + "c" * 64, "producer_job_id": 91,
            "producer_name": "apply / execute", "objects": entries}
    gov["roles"]["application"] = fragment["application_role_arn"]
    from tools.cnesdata_delivery.session_policy import coordination_object
    gov |= coordination_object(gov)
    pin = gov["session_policy_pins"].pop("plan")
    pin.update(role_arn=fragment["application_role_arn"], policy_arn=managed_arn(gov, "application"),
               document=json.loads(resources["aws_iam_policy.application_session[0]"]["policy"]))
    pin["document_sha256"] = c.sha(c.canonical(pin["document"]))
    gov["session_policy_pins"]["application"] = pin
    ops = copy.deepcopy(pin)
    ops.update(policy_arn=managed_arn(gov, "application_ops"),
               document=json.loads(resources["aws_iam_policy.application_ops_session[0]"]["policy"]))
    ops["document_sha256"] = c.sha(c.canonical(ops["document"]))
    gov["session_policy_pins"]["application_ops"] = ops
    measured = {"managed_session_policy": session_owner._facts(pin, c.report_key(gov)), "application_fragment_sha256": c.sha(c.canonical(fragment)),
                "ops_session_policy": session_owner._facts(ops, c.report_key(gov))}
    name = "policy-evaluation.json"
    files[name] = c.canonical({"check_id": "policy-evaluation", "source_sha": descriptor["source_sha"], "measurement": measured})
    next(x for x in proof["reports"] if x["check_id"] == "policy-evaluation").update(size=len(files[name]), sha256=c.sha(files[name]))
    digest = c.sha(c.canonical(measured))
    next(x for x in proof["checks"] if x["check_id"] == "policy-evaluation").update(expected_sha256=digest, observed_sha256=digest)
    api.freeze_owner(gov, proof, files)
    gov["session_owner_references"] = {"application": api.owner_reference}
    authority = session_owner.authenticate_lifecycle(gov, api, descriptor["source_sha"], "application", "application-prepare", now)
    assert authority.application_fragment == fragment
    assert authority.ops_pin == ops
    assert authority.application_fragment is not fragment
    assert authority.proof_sha256 == c.sha(api.owner_files["proof.json"])
    # P42: admission hydrates the coordination policy and delegations from the protected fragment.
    from tools.cnesdata_delivery.session_policy import coordination_policy
    coordination = outputs["application_coordination_policy"]
    assert coordination["sensitive"] is True
    assert coordination["value"] == resources["aws_iam_role_policy.application[0]"]["policy"]
    derived = session_owner._terraform_document_digest(coordination_policy(fragment))
    assert derived == fragment["policy_sha256"] == c.sha(coordination["value"].encode())
    assert gov["application_delegations"] == fragment["delegations"]
    mismatched = copy.deepcopy(gov)
    mismatched["application_configuration"]["delegations"]["observer"] = mismatched["application_configuration"]["delegations"]["normal"]
    with pytest.raises(ValueError, match="private original ten delegations"):
        session_owner.application_fragment(mismatched | coordination_object(mismatched), now)
    hydrated = gov | coordination_object(gov)
    identity = session_owner.application_identity_document(hydrated, fragment)
    expected = json.loads(coordination["value"])["Statement"]
    if with_history:
        from tools.cnesdata_delivery.session_policy import predecessor_policy
        expected = expected + predecessor_policy(gov, gov["predecessor_read"])["Statement"]
    assert identity == {"Version": "2012-10-17", "Statement": expected}
    moved = copy.deepcopy(gov)
    moved["application_fragment"]["lease"]["key"] = "other.json"
    with pytest.raises(ValueError, match="application coordination policy commitment"):
        session_owner.application_identity_document(gov | coordination_object(moved), fragment)
    raw = {key: value for key, value in gov.items() if key not in ("application_coordination_policy", "application_delegations")}
    for absent in ("delegations", "evidence", "application_role_arn"):
        lacking = copy.deepcopy(raw)
        lacking["application_fragment"].pop(absent)
        assert coordination_object(lacking) == {}
        with pytest.raises(ValueError, match="protected application coordination policy"):
            session_owner.application_identity_document(raw | coordination_object(lacking), fragment)
    with pytest.raises(ValueError, match="coordination policy source"):
        coordination_object(gov | {"application_fragment": fragment | {"delegations": {"observer": "x"}}})
    # Infra lifecycle credentials must authenticate the application fragment too,
    # before reaching their own plan/deploy token exchange.
    from tools.cnesdata_delivery import lifecycle_runtime
    old_fragment = copy.deepcopy(gov)
    old_fragment["application_fragment"]["fragment_version"] = 3
    exchanges = []
    monkeypatch.setattr(lifecycle_runtime.time, "time", lambda: now)
    monkeypatch.setattr(lifecycle_runtime, "admission", lambda role, **options: (old_fragment,
        {"source_sha": descriptor["source_sha"], "step": "prepare-plan"},
        {"purpose": "application-prepare", "direction": "advance"}, api, {"id": 44, "run_attempt": 1}, {}))
    monkeypatch.setattr(lifecycle_runtime, "oidc_credentials", lambda *args: exchanges.append(args))
    with pytest.raises(ValueError, match="private fragment version"):
        lifecycle_runtime.credentials("plan")
    assert exchanges == []
    for field, value in (("trust_sha256", "f" * 64),):
        changed = copy.deepcopy(gov)
        changed["application_fragment"][field] = value
        with pytest.raises(ValueError, match="original owner private fragment commitment"):
            session_owner.authenticate_lifecycle(changed, api, descriptor["source_sha"], "application", "application-prepare", now)
    for version in (1, 2, 3):
        bad = copy.deepcopy(gov)
        bad["application_fragment"]["fragment_version"] = version
        with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
    for purpose in ("promotion", "mode-readiness-drill"):
        bad = copy.deepcopy(gov)
        bad["application_fragment"]["caller_by_purpose"][purpose]["workflow_path"] = ".github/workflows/other.yml"
        with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
    bad = copy.deepcopy(gov)
    bad["application_configuration"]["caller"] = "unreviewed"
    with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
    bad = copy.deepcopy(gov)
    bad["application_fragment"]["extra"] = True
    with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
    bad = copy.deepcopy(gov)
    bad["application_fragment"]["delegations"]["normal"] = "arn:aws:iam::111122223333:role/cnesdata-prod-foreign"
    with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
    if with_history:
        bad = copy.deepcopy(gov)
        bad["application_fragment"]["predecessor_reads"]["object_arns"][0] += "*"
        with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
        for mutation in ("hash", "missing", "null", "current-purpose", "selector-null", "reference-missing", "reference-extra", "reference-run", "output-float"):
            bad = copy.deepcopy(gov)
            if mutation == "hash": bad["application_fragment"]["predecessor_reads"]["policy_sha256"] = "0" * 64
            if mutation == "missing": bad["application_fragment"].pop("predecessor_reads")
            if mutation == "null": bad["application_fragment"]["predecessor_reads"] = None
            if mutation == "current-purpose": bad["application_fragment"]["predecessor_reads"]["purpose"] = "promotion"
            if mutation == "selector-null": bad["predecessor_read"] = None
            if mutation == "reference-missing": bad.pop("lifecycle_predecessor")
            if mutation == "reference-extra": bad["lifecycle_predecessor"]["objects"][0]["bucket"] = "foreign"
            if mutation == "reference-run": bad["lifecycle_predecessor"]["run_id"] = 43
            if mutation == "output-float": bad["application_fragment"]["predecessor_reads"]["run_id"] = 42.0
            with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
    else:
        bad = copy.deepcopy(gov)
        bad["lifecycle_predecessor"] = {"protocol": "legacy-infra"}
        with pytest.raises(ValueError): session_owner.application_fragment(bad, now)
        for value in (None, {}):
            bad = copy.deepcopy(gov)
            bad["application_fragment"]["predecessor_reads"] = value
            with pytest.raises(ValueError): session_owner.application_fragment(bad, now)


    class Guard:
        def __init__(self): self.admissions = []
        def check(self, seconds=1): self.admissions.append(seconds)
    class IAM:
        def __init__(self, mutation=None):
            self.mutation, self.roles_read, self.policies_read = mutation, 0, 0
        def call(self, service, operation, **parameters):
            assert service == "iam"
            served = ops if parameters.get("PolicyArn") == ops["policy_arn"] else pin
            if operation == "get_policy":
                return {"Policy": {"Arn": served["policy_arn"], "PolicyName": served["policy_arn"].rsplit("/", 1)[1],
                    "DefaultVersionId": "v9" if self.mutation == "managed-default" else served["default_version_id"],
                    "AttachmentCount": 0, "PermissionsBoundaryUsageCount": 0}}
            if operation == "get_policy_version":
                return {"PolicyVersion": {"VersionId": served["default_version_id"], "IsDefaultVersion": True, "Document": served["document"]}}
            if operation == "get_role":
                self.roles_read += 1
                value = {"RoleName": fragment["application_role_name"], "Arn": fragment["application_role_arn"],
                         "RoleId": "AROAoriginal", "MaxSessionDuration": 3600,
                         "AssumeRolePolicyDocument": resources["aws_iam_role.application[0]"]["assume_role_policy"]}
                if self.mutation == "boundary": value["PermissionsBoundary"] = {"PermissionsBoundaryArn": "other"}
                if self.mutation == "trust": value["AssumeRolePolicyDocument"] = {"Statement": []}
                if self.mutation == "duration": value["MaxSessionDuration"] = 7200
                if self.mutation == "role-replaced" and self.roles_read == 2: value["RoleId"] = "AROAreplaced"
                return {"Role": value}
            if operation == "list_role_policies":
                names = ["cnesdata-application-coordination"] + (["cnesdata-application-predecessor-read"] if with_history else [])
                if self.mutation == "extra-policy": names.append("other-policy")
                return {"IsTruncated": self.mutation == "truncated", "PolicyNames": names}
            if operation == "list_attached_role_policies":
                freeze = "arn:aws:iam::" + fragment["application_role_arn"].split(":")[4] + ":policy/cnesdata-budget-freeze"
                attached = {"attached": [{"PolicyArn": "other"}],
                            "freeze": [{"PolicyName": "cnesdata-budget-freeze", "PolicyArn": freeze}]}.get(self.mutation, [])
                return {"IsTruncated": False, "AttachedPolicies": attached}
            assert operation == "get_role_policy"
            self.policies_read += 1
            key = "application_history" if parameters["PolicyName"].endswith("predecessor-read") else "application"
            document = resources[f"aws_iam_role_policy.{key}[0]"]["policy"]
            if self.mutation == "policy-changed" and self.roles_read == 2: document = '{"Statement":[]}'
            return {"RoleName": fragment["application_role_name"], "PolicyName": parameters["PolicyName"],
                    "PolicyDocument": quote(document)}
    guard = Guard()
    report = session_owner.verify_application(IAM(), authority, now + 3600, guard, clock=lambda: now)
    assert report["fragment_sha256"] == measured["application_fragment_sha256"]
    original_documents = session_owner.verify_application(IAM(), authority, now + 3600, Guard(), clock=lambda: now, include_documents=True)
    assert original_documents["role_id"] == "AROAoriginal"
    assert original_documents["documents"]["application_managed"] == pin["document"]
    expected_policies = [json.loads(resources["aws_iam_role_policy.application[0]"]["policy"])]
    if with_history:
        expected_policies.append(json.loads(resources["aws_iam_role_policy.application_history[0]"]["policy"]))
    assert original_documents["documents"]["application_identity"] == {"Version": "2012-10-17",
        "Statement": [statement for document in expected_policies for statement in document["Statement"]]}
    assert 20 in guard.admissions and set(guard.admissions) == {1, 20}
    for mutation in ("managed-default", "boundary", "trust", "duration", "role-replaced", "extra-policy", "truncated", "attached", "policy-changed"):
        with pytest.raises(ValueError):
            session_owner.verify_application(IAM(mutation), authority, now + 3600, Guard(), clock=lambda: now)
    with pytest.raises(ValueError, match="freeze=attached"):
        session_owner.verify_application(IAM("freeze"), authority, now + 3600, Guard(), clock=lambda: now)

    # Own-role bootstrap uses the real source and authority/readback validators.
    # The OIDC exchange and IAM network boundary are synthetic; no AWS is used.
    import subprocess
    from datetime import datetime, timezone
    from tools.cnesdata_delivery import application_gate as ag
    product = tmp_path / "product"
    script = product / "scripts/promotion/promote_api.py"
    script.parent.mkdir(parents=True)
    script.write_text("def execute_shared_operation(operation, request, context):\n    raise RuntimeError('fixture not an operational adapter')\n")
    def git(*args):
        return subprocess.run(["git", *args], cwd=product, check=True, capture_output=True).stdout.decode().strip()
    git("init", "-q")
    git("add", ".")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "bootstrap source fixture")
    source = git("rev-parse", "HEAD")
    proof["source"]["source_sha"] = source
    for row in proof["reports"]:
        report_value = c.loads(files[row["name"]], canonical=True)
        report_value["source_sha"] = source
        files[row["name"]] = c.canonical(report_value)
        row.update(size=len(files[row["name"]]), sha256=c.sha(files[row["name"]]))
    api.freeze_owner(gov, proof, files)
    gov["session_owner_references"]["application"] = api.owner_reference
    manifest = {"version": 1, "source_sha": source, "files": {"scripts/promotion/promote_api.py": c.sha(script.read_bytes())}}
    gov.update(role="application", application_product_source_manifest=manifest,
               application_product_source_closure_sha256=c.sha(c.canonical(manifest)))
    request = {"source_sha": source, "step": step, "application_purpose": "promotion"}
    run = {"id": 44, "run_attempt": 1}
    exported = tmp_path / "github-env"
    monkeypatch.setenv("GITHUB_ENV", str(exported))
    native_credentials = {"AccessKeyId": "synthetic-key", "SecretAccessKey": "synthetic-secret", "SessionToken": "synthetic-token",
                          "Expiration": datetime.fromtimestamp(now + 3600, timezone.utc)}
    bootstrap_exchanges = []
    def oidc(governance, role, restriction, current_run):
        assert role == "application" and current_run == run
        statements = json.loads(restriction["Policy"])["Statement"]
        assert ({"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"} in statements) is (step == "keeper")
        assert not any(item["Effect"] == "Allow" and item["Action"] == "sts:AssumeRole" for item in statements)
        bootstrap_exchanges.append(restriction)
        return native_credentials
    identity_change = {}
    class BootstrapIAM(IAM):
        def __init__(self, governance, *, credentials):
            super().__init__()
            assert credentials == native_credentials
            self.identity = {"Account": gov["account_id"], "Arn": fragment["application_role_arn"].replace("arn:aws:iam::", "arn:aws:sts::").replace(":role/", ":assumed-role/") + "/cnesdata-44-1",
                             "UserId": "AROAoriginal:cnesdata-44-1"} | identity_change
    monkeypatch.setattr(lifecycle_runtime, "oidc_credentials", oidc)
    monkeypatch.setattr(lifecycle_runtime, "AWS", BootstrapIAM)
    admitted = (gov, request, {"purpose": "application-prepare"}, api, run, {})
    ag.credentials(admitted, product=product)
    original_export = exported.read_bytes()
    assert b"AWS_CREDENTIAL_EXPIRATION=" in original_export and len(bootstrap_exchanges) == 1
    import time
    live = session_owner.authenticate_lifecycle(gov, api, source, "application", "application-prepare", time.time())
    window = native_credentials["Expiration"].timestamp()
    guard = ag._verify_session(BootstrapIAM(gov, credentials=native_credentials), gov, live, run, window)
    from dataclasses import replace
    edge = ag._verify_session(BootstrapIAM(gov, credentials=native_credentials), gov, replace(live, expires_at=window), run, window)
    with monkeypatch.context() as pinned:
        pinned.setattr(ag.time, "time", lambda: window)
        with pytest.raises(ValueError, match="original bootstrap credential/freeze window"):
            guard.check()
        pinned.setattr(ag.time, "time", lambda: window - 0.5)
        guard.check()
        with pytest.raises(ValueError, match="original bootstrap credential/freeze window"):
            guard.check(1)
        edge.check()
    closures = []
    def closing(*args, **kwargs):
        ag_closure(*args, **kwargs)
        closures.append(1)
        if len(closures) == 2: late.setattr(ag.time, "time", lambda: window + 1)
    ag_closure = ag.authenticate_adapter_closure
    with monkeypatch.context() as late:
        late.setattr(ag, "authenticate_adapter_closure", closing)
        with pytest.raises(ValueError, match="original bootstrap credential/freeze window"):
            ag.credentials(admitted, product=product)
    assert len(closures) == 2 and exported.read_bytes() == original_export
    for field, value in (("UserId", "AROAother:cnesdata-44-1"), ("Account", "999900001111"), ("Arn", "arn:aws:sts::111122223333:assumed-role/foreign/cnesdata-44-1")):
        identity_change.clear()
        identity_change[field] = value
        with pytest.raises(ValueError, match="original bootstrap GetCallerIdentity"):
            ag.credentials(admitted, product=product)
        assert exported.read_bytes() == original_export
    before = len(bootstrap_exchanges)
    script.write_text(script.read_text() + "# dirty source\n")
    with pytest.raises(ValueError, match="dirty or shadowed"):
        ag.credentials(admitted, product=product)
    assert len(bootstrap_exchanges) == before


def test_native_schema_confirms_readonly_computed_delta_fields(native):
    from tools.cnesdata_delivery.lifecycle_contract import COMPUTED_OUTPUTS
    schemas = native.schema()
    for name, expected in COMPUTED_OUTPUTS.items():
        observed = {key for key, value in schemas[name]["block"]["attributes"].items()
                    if value.get("computed") and not value.get("optional") and not value.get("required")}
        assert observed == expected, name


@pytest.mark.parametrize("mutation", [None, "extra", "extra-history", "string-run", "bool-run", "float-run", "old-six", "foreign-role",
                                      "zero-closure"])
def test_private_application_raw_configuration_is_closed_before_terraform_coercion(mutation):
    from tools.cnesdata_delivery import session_owner
    assert callable(getattr(session_owner, "application_configuration", None)), "raw application configuration validator required"
    value = application_values()["application_promotion"]
    value["predecessor_read"] = {"protocol": "legacy-infra", "source_sha": "e" * 40,
        "run_id": 42, "run_attempt": 2, "status": "applied", "purpose": "phase-a"}
    if mutation == "extra": value["caller"] = {}
    if mutation == "extra-history": value["predecessor_read"]["bucket"] = "foreign"
    if mutation == "string-run": value["predecessor_read"]["run_id"] = "42"
    if mutation == "bool-run": value["predecessor_read"]["run_id"] = True
    if mutation == "float-run": value["predecessor_read"]["run_id"] = 42.0
    if mutation == "old-six": value["delegations"] = {k: v for k, v in value["delegations"].items() if not k.startswith("mode_")}
    if mutation == "foreign-role": value["delegations"]["mode_seed"] += "-foreign"
    if mutation == "zero-closure": value["source_closure_sha256"] = "0" * 64
    if mutation is None:
        assert session_owner.application_configuration(value, "111122223333") == value
    elif mutation == "zero-closure":
        with pytest.raises(ValueError, match="application producer closure sentinel"):
            session_owner.application_configuration(value, "111122223333")
    else:
        with pytest.raises(ValueError): session_owner.application_configuration(value, "111122223333")


@pytest.mark.parametrize("closure", ["0" * 64, "0" * 63 + "1"])
def test_native_application_refuses_only_the_64_zero_closure_sentinel(native, closure):
    """Decision 1 of 6886977054: variables.tf refuses the sentinel; outputs.tf is unchanged."""
    data = application_values()
    data["application_promotion"]["source_closure_sha256"] = closure
    code, plans, errors = native.plan(data, "closure-" + closure[-1])
    if closure == "0" * 64:
        assert code != 0 and any("64-zero" in json.dumps(item) for item in errors), errors
    else:
        assert code == 0, json.dumps(errors, indent=2)
        assert plans[0]["planned_values"]["outputs"]["application_promotion"]["value"]["producer"]["source_closure_sha256"] == closure


@pytest.mark.parametrize("mutation", ["extra", "extra-history", "string-run", "bool-run"])
def test_native_application_raw_extra_fields_never_disappear_by_coercion(native, mutation):
    data = application_values()
    value = data["application_promotion"]
    value["predecessor_read"] = {"protocol": "legacy-infra", "source_sha": "e" * 40,
        "run_id": 42, "run_attempt": 2, "status": "applied", "purpose": "phase-a"}
    if mutation == "extra": value["caller"] = {}
    if mutation == "extra-history": value["predecessor_read"]["bucket"] = "foreign"
    if mutation == "string-run": value["predecessor_read"]["run_id"] = "42"
    if mutation == "bool-run": value["predecessor_read"]["run_id"] = True
    code, _, errors = native.plan(data, "raw-" + mutation)
    assert code != 0 and any(x["severity"] == "error" for x in errors)



def test_native_mode_sessions_intersect_exact_role_session_and_purpose(native):
    from fixtures.cnesdata_iam_evaluation import effective
    from fixtures.cnesdata_delivery_lifecycle import MODE_SESSION_VECTORS
    from tools.cnesdata_delivery import lifecycle_contract as lc
    from tools.cnesdata_delivery.session_policy import application_request
    data = application_values()
    resources, _ = render(native, data, "mode-session-exact")
    identity = json.loads(resources["aws_iam_role_policy.application[0]"]["policy"])
    managed = json.loads(resources["aws_iam_policy.application_ops_session[0]"]["policy"])
    settings = data["github_delivery"]
    roles = data["application_promotion"]["delegations"]
    gov = {"account_id": data["account_id"], "state_bucket": "synthetic-state", "evidence_bucket": "synthetic-evidence",
           "evidence_prefix": settings["evidence_prefix"], "evidence_kms_key_arn": settings["evidence_kms_arn"],
           "roles": {"application": "arn:aws:iam::111122223333:role/cnesdata-prod-application"}, "application_delegations": roles}
    for vector in MODE_SESSION_VECTORS:
        binding = vector["binding"]
        purpose = "promotion" if binding["context_kind"] == "promotion" else "mode-readiness-drill"
        session = lc.mode_session(binding, purpose)
        alias, name = session["alias"], session["session_name"]
        request = application_request(gov, binding["product_source_sha"], binding["run_id"], binding["run_attempt"],
            binding["operation"], application_purpose=purpose, delegations=[alias], sessions={alias: name})
        assert len(request["Policy"]) + len(request["PolicyArns"][0]["arn"]) <= 2048
        policy = json.loads(request["Policy"])
        for other in MODE_SESSION_VECTORS:
            assert effective(identity, managed, policy, "sts:AssumeRole", roles[other["alias"]],
                             {"sts:RoleSessionName": other["session_name"]}) is (other["operation"] == vector["operation"])
        assert not effective(identity, managed, policy, "sts:AssumeRole", roles[alias],
                             {"sts:RoleSessionName": name[:-1] + ("0" if name[-1] != "0" else "1")})
    for alias, name in (("mode_audit_launch", "mc-ax-" + "a" * 40), ("normal", "sp-publish-" + "a" * 40),
                        ("mode_dispatch", "mc-ux-" + "a" * 40), ("fence_operator", "promotion-fence-r1")):
        with pytest.raises(ValueError):
            application_request(gov, "b" * 40, 44, 1, "readiness", application_purpose="mode-readiness-drill",
                                delegations=[alias], sessions={alias: name})
    with pytest.raises(ValueError):
        application_request(gov, "b" * 40, 44, 1, "unit-start", application_purpose="promotion", delegations=["mode_dispatch"])


def test_native_closed_ready_composition_is_readonly_and_frozen(native):
    """Native shared policies; synthetic fence policy is not product provenance."""
    from fixtures.cnesdata_iam_evaluation import effective, allowed
    from tools.cnesdata_delivery.session_policy import application_request
    data = application_values()
    resources, _ = render(native, data, "application-closed-ready")
    identity = json.loads(resources["aws_iam_role_policy.application[0]"]["policy"])
    managed = json.loads(resources["aws_iam_policy.application_ops_session[0]"]["policy"])
    settings = data["github_delivery"]
    roles = data["application_promotion"]["delegations"]
    gov = {"account_id": data["account_id"], "state_bucket": "synthetic-state", "evidence_bucket": "synthetic-evidence",
           "evidence_prefix": settings["evidence_prefix"], "evidence_kms_key_arn": settings["evidence_kms_arn"],
           "roles": {"application": "arn:aws:iam::111122223333:role/cnesdata-prod-application"}, "application_delegations": roles}
    session = json.loads(application_request(gov, "b" * 40, 44, 1, "closed-ready", application_purpose="promotion",
                         delegations=["fence_operator"], sessions={"fence_operator": "promotion-fence-r1"})["Policy"])
    def app(action, arn, context=None): return effective(identity, managed, session, action, arn, context)
    assert app("sts:AssumeRole", roles["fence_operator"], {"sts:RoleSessionName": "promotion-fence-r1"})
    assert not app("sts:AssumeRole", roles["fence_operator"], {"sts:RoleSessionName": "promotion-fence-r2"})
    assert not app("sts:AssumeRole", roles["normal"], {"sts:RoleSessionName": "promotion-fence-r1"})
    own = "arn:aws:s3:::synthetic-evidence/cnesdata/prod/evidence/lifecycle/" + "b" * 40 + "/44/1/"
    assert app("s3:PutObject", own + "closed-ready/sdk-original-intent.json")
    for arn in (own + "other/receipt.json", "arn:aws:s3:::synthetic-state/shared/cnesdata-delivery/prod/coordination/cnesdata-prod.lease.json"):
        assert not app("s3:PutObject", arn)
    for arn in (own.replace("/44/1/", "/43/1/") + "closed-ready/receipt.json", "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate"):
        assert not app("s3:GetObject", arn)
    for action in ("iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies"):
        assert app(action, roles["fence_operator"])
        assert not app(action, roles["fence_operator"] + "-foreign")
    table = "arn:aws:dynamodb:us-east-2:111122223333:table/cnesdata-prod-control"
    execution = "arn:aws:states:us-east-2:111122223333:execution:cnesdata-prod-probe:original"
    assert not app("dynamodb:GetItem", table)
    assert not app("states:DescribeExecution", execution)
    # Synthetic policy fixture only. Product #500 source includes this grant,
    # but source integration is not evidence that its IAM has been applied.
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table,
         "Condition": {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["ENV#prod#FENCE", "ENV#prod#SEMAPHORE"]}, "Null": {"dynamodb:LeadingKeys": "false"}}},
        {"Effect": "Allow", "Action": "states:DescribeExecution", "Resource": execution}]}
    frozen = {"Version": "2012-10-17", "Statement": [
        {**item, "Condition": {**item.get("Condition", {}), "DateLessThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"}}} for item in policy["Statement"]]}
    context = {"aws:CurrentTime": "2029-12-31T23:59:59Z", "dynamodb:LeadingKeys": ["ENV#prod#FENCE"]}
    empty = {"Version": "2012-10-17", "Statement": []}
    assert effective(policy, empty, frozen, "dynamodb:GetItem", table, context)
    assert effective(policy, empty, frozen, "dynamodb:GetItem", table, context | {"dynamodb:LeadingKeys": ["ENV#prod#SEMAPHORE"]})
    for changed in ({"dynamodb:LeadingKeys": ["TENANT"]}, {"dynamodb:LeadingKeys": []}, {"aws:CurrentTime": "2030-01-01T00:00:00Z"}):
        assert not effective(policy, empty, frozen, "dynamodb:GetItem", table, context | changed)
    assert not effective(policy, empty, frozen, "dynamodb:UpdateItem", table, context)
    assert effective(policy, empty, frozen, "states:DescribeExecution", execution, context)
    assert not effective(policy, empty, frozen, "states:DescribeExecution", execution + "-foreign", context)
    legacy = {**policy, "Statement": policy["Statement"][:1]}
    assert not effective(legacy, empty, frozen, "states:DescribeExecution", execution, context)
    assert not effective(policy, empty, frozen, "states:DescribeExecution", execution, context | {"aws:CurrentTime": "2030-01-01T00:00:00Z"})
    # The native OIDC trust's source freeze also rejects new sessions at expiry.
    trust = json.loads(resources["aws_iam_role.application[0]"]["assume_role_policy"])
    claim = trust["Statement"][0]["Condition"]["StringEquals"]
    assert allowed(trust, "sts:AssumeRoleWithWebIdentity", "*", claim | {"aws:CurrentTime": "2029-12-31T23:59:59Z"})
    assert not allowed(trust, "sts:AssumeRoleWithWebIdentity", "*", claim | {"aws:CurrentTime": "2030-01-01T00:00:00Z"})
    from tools.cnesdata_delivery import iam_boundary, lifecycle_contract as lc
    scope = {"role_arn": roles["fence_operator"], "session_name": "promotion-fence-r1", "control_table_arn": table,
        "execution_arn": execution, "foreign_execution_arn": execution + "-foreign",
        "evidence_arn": own + "closed-ready/sdk-original-intent.json",
        "lease_arn": "arn:aws:s3:::synthetic-state/shared/cnesdata-delivery/prod/coordination/cnesdata-prod.lease.json"}
    documents = {"application_identity": identity, "application_managed": managed, "application_session": session,
        "fence_identity": policy, "fence_session": frozen, "freeze": {"frozen_until": "2030-01-01T00:00:00Z",
        "application_fragment_sha256": "a" * 64, "owner_policy_sha256": "b" * 64}}
    report = iam_boundary.fence_effective_evaluation(documents, scope, evaluator_source_sha="c" * 40, observed_at="2029-12-31T23:59:59Z")
    assert {item["case_id"] for item in report["cases"]} == set(lc.FENCE_EVALUATION_CASES)
    assert all(item["observed"] is item["expected"] for item in report["cases"])
    with pytest.raises(ValueError, match="effective IAM case"):
        iam_boundary.fence_effective_evaluation(documents | {"fence_identity": legacy}, scope,
            evaluator_source_sha="c" * 40, observed_at="2029-12-31T23:59:59Z")


@pytest.mark.parametrize("value,exists", [(None, False), (None, True), ([], True), (["FENCE"], True), (["FOREIGN"], True)])
def test_finite_iam_allvalues_and_null_are_independent(value, exists):
    from fixtures.cnesdata_iam_evaluation import allowed
    condition = {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["FENCE"]}}
    statement = {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "*", "Condition": condition}
    context = {"dynamodb:LeadingKeys": value} if exists else {}
    assert allowed({"Statement": [statement]}, "dynamodb:GetItem", "*", context) is (value != ["FOREIGN"])
    condition["Null"] = {"dynamodb:LeadingKeys": "false"}
    assert allowed({"Statement": [statement]}, "dynamodb:GetItem", "*", context) is (exists and value == ["FENCE"])


@pytest.mark.parametrize("now,expected", [("2029-12-31T21:00:00-03:00", False), ("2029-12-31T20:59:59.999999-03:00", True),
    ("2030-01-01T00:00:00.000001Z", False), ("2030-01-01T01:00:00+01:00", False), (None, False)])
def test_finite_iam_date_less_than_has_no_other_deny_condition(now, expected):
    from fixtures.cnesdata_iam_evaluation import allowed
    policy = {"Statement": [{"Effect": "Allow", "Action": "states:DescribeExecution", "Resource": "*",
               "Condition": {"DateLessThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"}}}]}
    assert allowed(policy, "states:DescribeExecution", "*", {} if now is None else {"aws:CurrentTime": now}) is expected


DEFAULT_DOCUMENT_SHA256 = {
    "plain": {
        'aws_iam_policy.delivery_session["deploy"]': "c8d9d0a6c4181dfb1ad7c1f652be74bbc0f085b9cfbfb41c0a2bbb2436391fb4",
        'aws_iam_policy.delivery_session["plan"]': "eeb6af9834643b16646098c769763ca8aa7751fb3ab320f65103cd649450b872",
        'aws_iam_role_policy.delivery["deploy"]': "46a19b36c7ee40173c64e6fd79428a0324af086fff37278388168ea62790c09e",
        'aws_iam_role_policy.delivery["plan"]': "c5102ffa676ce77f78f9f4c550e88fa9cbf852838aef768045217dfb4c719d03",
    },
    "app": {
        "aws_iam_policy.application_ops_session[0]": "a0aa515ffebe8a51ef07b73456cd28a21fb39ecbb7d4507ec5cb19e68b2835e4",
        "aws_iam_policy.application_session[0]": "ba15d380c9aad4fa7894797da53089d206f761f719a7140000bfb1bd3b99ea78",
        'aws_iam_policy.delivery_session["deploy"]': "c8d9d0a6c4181dfb1ad7c1f652be74bbc0f085b9cfbfb41c0a2bbb2436391fb4",
        'aws_iam_policy.delivery_session["plan"]': "eeb6af9834643b16646098c769763ca8aa7751fb3ab320f65103cd649450b872",
        "aws_iam_role_policy.application[0]": "6d3d444c88531a34cb0e57c3f60528159d03cef40aeb380c47e13edeef804e65",
        'aws_iam_role_policy.delivery["deploy"]': "05288fdf5b728205ac2dd58b2fec4ad9470a384746078c7a74d932322062e29f",
        'aws_iam_role_policy.delivery["plan"]': "ab514a9e0af37da3ea976f3403ced5976a4bef806db31f26386d51d22a49753f",
    },
}
EVIDENCE_BUCKET = "arn:aws:s3:::synthetic-evidence"
EXT2_PREFIX = "cnesdata/prod/evidence/ext2/" + "a" * 40 + "/42448000000/1/"
EXT2_KEYS = {"payload": EXT2_PREFIX + "activation.json", "signature": EXT2_PREFIX + "signature.der",
             "receipt": EXT2_PREFIX + "receipt.json"}
EXT2_OBJECTS = {slot: EVIDENCE_BUCKET + "/" + key for slot, key in EXT2_KEYS.items()}
VERSION_RETENTION_ACTIONS = ["s3:GetObjectVersion", "s3:GetObjectRetention", "s3:PutObjectRetention",
                             "s3:DeleteObjectVersion", "s3:GetObjectVersionAcl", "s3:PutObjectVersionAcl",
                             "s3:GetObjectVersionTagging", "s3:PutObjectVersionTagging",
                             "s3:GetObjectVersionAttributes", "s3:GetObjectVersionForReplication"]


def activation_input(values):
    values["github_delivery"]["activation_read"] = {
        "bucket_arn": EVIDENCE_BUCKET, "cipher_kms_key_arn": values["github_delivery"]["evidence_kms_arn"],
        "keys": dict(EXT2_KEYS)}
    return values


def documents(resources):
    import hashlib
    return {address: hashlib.sha256(value["policy"].encode()).hexdigest() for address, value in resources.items()
            if address.startswith(("aws_iam_role_policy.", "aws_iam_policy."))}


def attached_documents(resources, role):
    name = resources[f'aws_iam_role.delivery["{role}"]']["name"]
    policies = {f"arn:aws:iam::111122223333:policy/{value['name']}": json.loads(value["policy"])
                for address, value in resources.items() if address.startswith("aws_iam_policy.")}
    return [policies[value["policy_arn"]] for address, value in sorted(resources.items())
            if address.startswith("aws_iam_role_policy_attachment.") and value["role"] == name]


def rendered_policies(resources, role):
    from fixtures.cnesdata_iam_evaluation import union
    inline = json.loads(resources[f'aws_iam_role_policy.delivery["{role}"]']["policy"])
    return (union(inline, *attached_documents(resources, role)),
            json.loads(resources[f'aws_iam_policy.delivery_session["{role}"]']["policy"]))


def test_native_activation_read_null_preserves_every_default_document(native):
    plain, _ = render(native, variables(), "activation-default-plain")
    assert documents(plain) == DEFAULT_DOCUMENT_SHA256["plain"]
    explicit = variables()
    explicit["github_delivery"]["activation_read"] = None
    nulled, _ = render(native, explicit, "activation-explicit-null")
    assert documents(nulled) == DEFAULT_DOCUMENT_SHA256["plain"]
    application, _ = render(native, application_values(), "activation-default-application")
    assert documents(application) == DEFAULT_DOCUMENT_SHA256["app"]


def test_native_default_documents_grant_no_version_or_retention_outside_opt_in(native):
    from fixtures.cnesdata_iam_evaluation import decision
    for values, name in ((variables(), "premise-plain"), (application_values(), "premise-application")):
        resources, _ = render(native, values, name)
        for role in ("plan", "deploy"):
            for document in rendered_policies(resources, role):
                for action in VERSION_RETENTION_ACTIONS:
                    for resource in (EXT2_OBJECTS["receipt"], EVIDENCE_BUCKET + "/other/key",
                                     "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate", "*"):
                        assert decision(document, action, resource) != "Allow", (role, action, resource)


def test_native_activation_read_changes_only_plan_and_only_for_exact_reads(native):
    from fixtures.cnesdata_iam_evaluation import decision
    default, _ = render(native, application_values(), "activation-compare-default")
    enabled, _ = render(native, activation_input(application_values()), "activation-compare-enabled")
    changed = {key for key in default if default[key] != enabled[key]}
    assert changed == {'aws_iam_role_policy.delivery["plan"]', 'aws_iam_policy.delivery_session["plan"]'}
    assert set(enabled) - set(default) == {"aws_iam_policy.plan_activation_session[0]"}
    identity, managed = rendered_policies(enabled, "plan")
    activation = json.loads(enabled["aws_iam_policy.plan_activation_session[0]"]["policy"])
    for document in (identity, activation):
        for slot, resource in EXT2_OBJECTS.items():
            for action in ("s3:GetObjectVersion", "s3:GetObjectRetention"):
                assert decision(document, action, resource) == "Allow"
            for action in ("s3:DeleteObjectVersion", "s3:PutObjectRetention", "s3:PutObjectVersionAcl"):
                assert decision(document, action, resource) != "Allow", (slot, action)
    for slot, resource in EXT2_OBJECTS.items():
        for action in ("s3:GetObjectVersion", "s3:GetObjectRetention", "s3:DeleteObjectVersion", "s3:PutObjectRetention"):
            assert decision(managed, action, resource) != "Allow", (slot, action)
        for action in ("s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:PutObjectLegalHold"):
            assert decision(managed, action, resource) == "Deny", (slot, action)
            assert decision(activation, action, resource) != "Allow", (slot, action)
    for document in (identity, managed, activation):
        for action in VERSION_RETENTION_ACTIONS:
            for resource in (EVIDENCE_BUCKET + "/" + EXT2_PREFIX + "other.json", EVIDENCE_BUCKET + "/other",
                             "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate"):
                assert decision(document, action, resource) != "Allow", (action, resource)
    assert [statement["Action"] for statement in activation["Statement"]] == [
        ["s3:GetObjectVersion", "s3:GetObjectRetention"], ["s3:GetBucketVersioning", "s3:GetEncryptionConfiguration",
        "s3:GetBucketObjectLockConfiguration"], ["kms:Decrypt", "kms:GenerateDataKey"]]
    assert activation["Statement"][2]["Condition"]["StringEquals"]["kms:EncryptionContext:aws:s3:arn"] == list(EXT2_OBJECTS.values())
    policy_reads = [statement for statement in managed["Statement"] if statement.get("Action") == ["iam:GetPolicy", "iam:GetPolicyVersion"]]
    assert any("activation-session" in str(statement["Resource"]) for statement in policy_reads)


def test_native_activation_read_intersects_with_exact_receipt_then_three_version_sessions(native):
    from tools.cnesdata_delivery import session_policy as sp
    from tools.cnesdata_delivery.iam_boundary import effective_iam
    data = activation_input(application_values())
    resources, _ = render(native, data, "activation-intersection")
    identity, managed = rendered_policies(resources, "plan")
    activation_managed = json.loads(resources["aws_iam_policy.plan_activation_session[0]"]["policy"])
    settings = data["github_delivery"]
    gov = activation_governance()
    gov["evidence_bucket"], gov["state_bucket"] = "synthetic-evidence", "synthetic-state"
    gov["evidence_prefix"], gov["evidence_kms_key_arn"] = settings["evidence_prefix"], settings["evidence_kms_arn"]
    gov["activation_read"]["ceiling"] = {"bucket_arn": EVIDENCE_BUCKET, "cipher_kms_key_arn": settings["evidence_kms_arn"],
                                         "keys": dict(EXT2_KEYS)}
    versions = {"payload": "P" * 32, "signature": "S" * 32, "receipt": "R" * 32}
    early, late = "2030-01-01T00:14:59Z", "2030-01-01T00:15:00Z"
    kms = settings["evidence_kms_arn"]
    state_key = "arn:aws:s3:::synthetic-state/cnesdata/prod/opentofu.tfstate"
    fourth = EVIDENCE_BUCKET + "/" + EXT2_PREFIX + "fourth.json"

    attached = {sp.managed_arn(gov, "plan"): managed, sp.managed_arn(gov, "plan_activation"): activation_managed}

    def Session(request):
        return json.loads(request["Policy"]), [attached[item["arn"]] for item in request["PolicyArns"]]

    def permitted(session, action, resource, context=None):
        inline, documents = session
        return effective_iam(identity, [*documents, inline], action, resource, {"aws:CurrentTime": early} | (context or {}))

    ordinary_permitted = permitted
    receipt_only = Session(sp.activation_request(gov, {"receipt": versions["receipt"]}, deadline=late))
    full = Session(sp.activation_request(gov, versions, deadline=late))
    receipt = EXT2_OBJECTS["receipt"]
    receipt_context = {"kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:EncryptionContext:aws:s3:arn": receipt}
    assert permitted(receipt_only, "s3:GetObjectVersion", receipt, {"s3:VersionId": versions["receipt"]})
    assert permitted(receipt_only, "kms:Decrypt", kms, receipt_context)
    assert not permitted(receipt_only, "s3:GetObjectVersion", receipt, {"s3:VersionId": "wrong"})
    assert not permitted(receipt_only, "s3:GetObjectVersion", EXT2_OBJECTS["payload"], {"s3:VersionId": versions["payload"]})
    for slot in ("payload", "signature"):
        assert not permitted(receipt_only, "s3:GetObjectRetention", EXT2_OBJECTS[slot])
        assert not permitted(receipt_only, "kms:Decrypt", kms, receipt_context | {"kms:EncryptionContext:aws:s3:arn": EXT2_OBJECTS[slot]})
    for slot, resource in EXT2_OBJECTS.items():
        version = {"s3:VersionId": versions[slot]}
        context = {"kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:EncryptionContext:aws:s3:arn": resource}
        assert permitted(full, "s3:GetObjectVersion", resource, version)
        assert not permitted(full, "s3:GetObjectVersion", resource, {"s3:VersionId": "wrong"})
        assert permitted(full, "s3:GetObjectRetention", resource)
        assert not permitted(full, "s3:GetObject", resource)
        for action in ("s3:PutObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention", "s3:PutObjectLegalHold"):
            assert not permitted(full, action, resource, version), action
        assert permitted(full, "kms:Decrypt", kms, context)
        assert permitted(full, "kms:GenerateDataKey", kms, context)
        assert not permitted(full, "kms:Encrypt", kms, context)
        assert not permitted(full, "kms:Decrypt", kms, context | {"kms:ViaService": "ec2.us-east-2.amazonaws.com"})
        assert not permitted(full, "kms:Decrypt", kms, context | {"kms:EncryptionContext:aws:s3:arn": state_key})
        assert not permitted(full, "kms:Decrypt", kms, context | {"kms:EncryptionContext:aws:s3:arn": fourth})
    assert not permitted(full, "s3:GetObjectVersion", fourth, {"s3:VersionId": versions["receipt"]})
    for action, resource in (("s3:PutObject", state_key), ("s3:GetObject", state_key), ("dynamodb:GetItem", "*"),
                             ("s3:ListBucket", EVIDENCE_BUCKET), ("sts:AssumeRole", "*")):
        assert not permitted(full, action, resource, {"s3:prefix": EXT2_PREFIX}), action
    for action in ("s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "s3:GetBucketObjectLockConfiguration"):
        assert permitted(full, action, EVIDENCE_BUCKET)
        assert not permitted(full, action, "arn:aws:s3:::synthetic-state")
    assert not effective_iam(identity, [*full[1], full[0]], "s3:GetObjectVersion", receipt,
                             {"aws:CurrentTime": late, "s3:VersionId": versions["receipt"]})
    historical = {"source_sha": "d" * 40, "run_id": 9, "run_attempt": 1, "protocol": "legacy-infra", "status": "applied", "purpose": "phase-a"}
    terminal = historical | {"protocol": "lifecycle", "status": "terminal", "purpose": "application"}
    ordinary_sessions = [Session(sp.request(gov, "d" * 40, 10, 1, "plan", [])),
        Session(sp.lifecycle_request(gov, "d" * 40, 10, 1, "plan", "plan-step", direction="advance")),
        Session(sp.lifecycle_request(gov, "d" * 40, 10, 1, "plan", "plan-step", direction="advance", predecessor=historical)),
        Session(sp.lifecycle_request(gov, "d" * 40, 10, 1, "plan", "plan-step", direction="advance", predecessor=terminal))]
    for ordinary in ordinary_sessions:
        for resource in (*EXT2_OBJECTS.values(), fourth):
            for action in ("s3:GetObjectVersion", "s3:GetObjectRetention"):
                assert not ordinary_permitted(ordinary, action, resource, {"s3:VersionId": versions["receipt"]}), (action, resource)
        for resource in EXT2_OBJECTS.values():
            assert not ordinary_permitted(ordinary, "s3:GetObject", resource), resource
        for action in gov["activation_read"]["ordinary_bucket_denies"]:
            assert not ordinary_permitted(ordinary, action, EVIDENCE_BUCKET), action


def test_native_activation_read_documents_stay_inside_iam_quotas(native):
    default, _ = render(native, variables(), "activation-quota-default")
    enabled, _ = render(native, activation_input(variables()), "activation-quota-enabled")
    for resources in (default, enabled):
        for role in ("plan", "deploy"):
            identity, managed = (resources[key]["policy"] for key in (
                f'aws_iam_role_policy.delivery["{role}"]', f'aws_iam_policy.delivery_session["{role}"]'))
            assert len("".join(identity.split())) <= 10240
            assert len("".join(managed.split())) <= 6144


@pytest.mark.parametrize("mutation", ["wildcard", "duplicate", "lifecycle", "state", "foreign-key-arn", "bad-bucket", "key-over-limit"])
def test_native_activation_read_rejects_unclosed_or_overlapping_ceiling(native, mutation):
    data = activation_input(variables())
    ceiling = data["github_delivery"]["activation_read"]
    if mutation == "wildcard":
        ceiling["keys"]["receipt"] += "*"
    elif mutation == "duplicate":
        ceiling["keys"]["signature"] = ceiling["keys"]["payload"]
    elif mutation == "lifecycle":
        ceiling["keys"]["payload"] = "cnesdata/prod/evidence/lifecycle/" + "a" * 40 + "/1/1/x.json"
    elif mutation == "state":
        ceiling["keys"]["payload"] = "cnesdata/prod/opentofu.tfstate"
    elif mutation == "key-over-limit":
        ceiling["keys"]["payload"] = EXT2_PREFIX + "p" * (129 - len(EXT2_PREFIX))
    elif mutation == "foreign-key-arn":
        ceiling["cipher_kms_key_arn"] = "arn:aws:kms:us-east-2:999988887777:key/00000000-0000-4000-8000-000000000009"
    else:
        ceiling["bucket_arn"] = "arn:aws:s3:::synthetic-evidence/prefix"
    code, _, diagnostics = native.plan(data, "activation-invalid-" + mutation)
    assert code != 0 and diagnostics


def test_native_activation_read_accepts_a_key_exactly_at_the_python_limit_and_tofu_mirrors_the_literal(native):
    from tools.cnesdata_delivery import session_policy as sp
    import re
    from fixtures.cnesdata_delivery_oidc_native import ROOT
    text = (ROOT / "variables.tf").read_text()
    assert sp.ACTIVATION_KEY_LIMIT == 128
    assert re.search(rf"length\(key\) <= {sp.ACTIVATION_KEY_LIMIT}\b", text)
    data = activation_input(variables())
    data["github_delivery"]["activation_read"]["keys"]["payload"] = EXT2_PREFIX + "p" * (128 - len(EXT2_PREFIX))
    code, _, diagnostics = native.plan(data, "activation-key-at-limit")
    assert code == 0, diagnostics


OWN_ROLE_READS = ("iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies")


@pytest.mark.parametrize("listed", [False, True])
def test_native_plan_identity_reads_its_own_role_only_when_governed_read_arns_list_it(native, listed):
    from fixtures.cnesdata_iam_evaluation import decision
    own = "arn:aws:iam::111122223333:role/cnesdata-test-plan"
    other = "arn:aws:iam::111122223333:role/cnesdata-test-deploy"
    data = variables()
    data["github_delivery"]["read_resource_arns"] = [own] if listed else []
    resources, _ = render(native, data, f"own-role-readback-{listed}")
    identity, managed = rendered_policies(resources, "plan")
    for action in OWN_ROLE_READS:
        assert (decision(identity, action, own) == "Allow") is listed, action
        assert decision(identity, action, other) is None, action
        assert decision(managed, action, own) == "Allow"
    for action in ("iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy", "iam:DeleteRolePolicy"):
        assert decision(identity, action, own) != "Allow", action


PRODUCT_READ_SHAPE = (("acm", "us-east-1", "certificate/", 1), ("athena", "us-east-2", "workgroup/", 1),
    ("cloudfront", "", "distribution/", 1), ("cloudfront", "", "function/", 2), ("cloudfront", "", "origin-access-control/", 1),
    ("cognito-idp", "us-east-2", "userpool/", 1), ("dynamodb", "us-east-2", "table/", 2), ("ecr", "us-east-2", "repository/", 1),
    ("ecs", "us-east-2", "cluster/", 1), ("ecs", "us-east-2", "task-definition/", 6), ("events", "us-east-2", "rule/", 2),
    ("iam", "", "role/", 13), ("lambda", "us-east-2", "function:", 1), ("logs", "us-east-2", "log-group:", 1),
    ("sns", "us-east-2", "", 3), ("wafv2", "us-east-1", "global/webacl/", 1))
S3_READ_LENGTHS = (41, 37, 33, 32, 31)
GLOBAL_ONLY_READS = (("ecs:DescribeTaskDefinition", "*"), ("cognito-idp:DescribeUserPoolDomain", "*"),
    ("cloudwatch:ListTagsForResource", "arn:aws:cloudwatch:us-east-2:111122223333:alarm:cnesdata-prod-operator"))
PROD_STATE_BUCKET = "arn:aws:s3:::" + "s" * 48
PROD_EVIDENCE_BUCKET = "arn:aws:s3:::" + "e" * 45
READ_POLICIES = {group: f'aws_iam_policy.delivery_product_read["{group}"]' for group in ("a", "b")}
READ_POLICY_HEADROOM = 2048
IAM_QUOTAS = {'aws_iam_role_policy.delivery["plan"]': 10240, 'aws_iam_role_policy.delivery["deploy"]': 10240,
              'aws_iam_policy.delivery_session["plan"]': 6144, 'aws_iam_policy.delivery_session["deploy"]': 6144,
              'aws_iam_policy.delivery_session["audit"]': 6144, READ_POLICIES["a"]: 6144, READ_POLICIES["b"]: 6144}
LIFECYCLE_ROLES = tuple(f"arn:aws:iam::111122223333:role/cnesdata-prod-{name}" for name in (
    "static-observer", "static-normal", "static-recovery", "mode-seed", "mode-dispatch", "mode-audit-launch", "mode-observe"))
LIFECYCLE_MACHINE = "arn:aws:states:us-east-2:111122223333:stateMachine:cnesdata-prod"
LIFECYCLE_GROUPS = tuple(f"arn:aws:scheduler:us-east-2:111122223333:schedule-group/cnesdata-prod-{mode}"
                         for mode in ("recovery", "audit"))
LIFECYCLE_SCHEDULES = tuple(f"arn:aws:scheduler:us-east-2:111122223333:schedule/cnesdata-prod-{mode}/cnesdata-prod-{mode}"
                            for mode in ("recovery", "audit"))
LIFECYCLE_RULES = tuple(f"arn:aws:events:us-east-2:111122223333:rule/cnesdata-prod-scheduler-{name}"
                        for name in ("recovery-failed", "audit-failed", "audit-succeeded"))
LIFECYCLE_ALARMS = tuple(f"arn:aws:cloudwatch:us-east-2:111122223333:alarm:cnesdata-prod-scheduler-{name}" for name in (
    "recovery-repeated-failure", "recovery-lost-invocation", "audit-repeated-failure", "audit-lost-invocation",
    "audit-outbox-backlog"))
LIFECYCLE_POLICY_ROLES = tuple(f"arn:aws:iam::111122223333:role/cnesdata-prod-{name}"
                               for name in ("scheduler-recovery", "scheduler-audit", "api-roles-anywhere"))
LIFECYCLE_READS = (*LIFECYCLE_ROLES, LIFECYCLE_MACHINE, *LIFECYCLE_GROUPS, *LIFECYCLE_SCHEDULES, *LIFECYCLE_RULES)
LIFECYCLE_WRITES = (
    (["iam:CreateRole", "iam:TagRole", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"], LIFECYCLE_ROLES),
    (["iam:PutRolePolicy"], LIFECYCLE_POLICY_ROLES),
    (["states:CreateStateMachine", "states:TagResource", "states:UpdateStateMachine"], (LIFECYCLE_MACHINE,)),
    (["scheduler:CreateScheduleGroup", "scheduler:TagResource"], LIFECYCLE_GROUPS),
    (["scheduler:CreateSchedule", "scheduler:UpdateSchedule"], LIFECYCLE_SCHEDULES),
    (["events:PutRule", "events:TagResource"], LIFECYCLE_RULES),
    (["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], LIFECYCLE_ALARMS))
LIFECYCLE_PASS_ROLES = (("scheduler-recovery", "scheduler.amazonaws.com"), ("scheduler-audit", "scheduler.amazonaws.com"),
                        ("step-functions", "states.amazonaws.com"))


def product_arn(service, region, kind, name, width):
    head = f"arn:aws:{service}:{region}:111122223333:{kind}cnesdata-prod-{name}"
    return head + "x" * (width - len(head))


def product_scope():
    """W2b scope plus the lifecycle creates, lengths at or above the real one: 58 read ARNs, 3 revisions, 7 pass roles."""
    reads = [product_arn(service, region, kind, f"{index}-", 71)
             for service, region, kind, count in PRODUCT_READ_SHAPE for index in range(count)]
    reads += [f"arn:aws:s3:::cnesdata-prod-{index}-".ljust(length, "x") for index, length in enumerate(S3_READ_LENGTHS)]
    reads += LIFECYCLE_READS
    revisions = [product_arn("ecs", "us-east-2", "task-definition/", f"r{index}-", 85) for index in range(3)]
    roles = [product_arn("iam", "", "role/", f"p{index}-", 64) for index in range(4)]
    permissions = [{"actions": ["ecs:RegisterTaskDefinition", "ecs:TagResource"], "resources": revisions},
                   {"actions": ["iam:PutRolePolicy"], "resources": roles[:2]}]
    permissions += [{"actions": actions, "resources": list(resources)} for actions, resources in LIFECYCLE_WRITES]
    passes = [{"arn": arn, "service": "ecs-tasks.amazonaws.com"} for arn in roles]
    passes += [{"arn": f"arn:aws:iam::111122223333:role/cnesdata-prod-{name}", "service": service}
               for name, service in LIFECYCLE_PASS_ROLES]
    return reads, permissions, passes


def prod_values(key_length):
    """Prod-length names (state 48, evidence 45, cnesdata-prod roles), W2b scope and activation keys of key_length."""
    values = activation_input(application_values())
    values["audit"] = {"role_name": "cnesdata-prod-audit", "workflow_sha": "e" * 40}
    values["delivery_register_task_definitions"] = True
    values["application_promotion"]["predecessor_read"] = {"protocol": "legacy-infra", "source_sha": "e" * 40,
        "run_id": 19876543210, "run_attempt": 1, "status": "applied", "purpose": "phase-a"}
    reads, permissions, pass_roles = product_scope()
    settings = values["github_delivery"]
    settings.update(plan_role_name="cnesdata-prod-plan", deploy_role_name="cnesdata-prod-deploy",
                    state_bucket_arn=PROD_STATE_BUCKET, evidence_bucket_arn=PROD_EVIDENCE_BUCKET,
                    read_resource_arns=reads, product_permissions=permissions, pass_roles=pass_roles)
    settings["activation_read"]["bucket_arn"] = PROD_EVIDENCE_BUCKET
    for slot in settings["activation_read"]["keys"]:
        settings["activation_read"]["keys"][slot] = EXT2_PREFIX + slot[0] * (key_length - len(EXT2_PREFIX))
    return values


def prod_documents(native, key_length):
    resources, _ = render(native, prod_values(key_length), f"prod-documents-{key_length}")
    return resources


def quota_margins(resources):
    return {address: limit - len("".join(resources[address]["policy"].split())) if address in resources else None
            for address, limit in IAM_QUOTAS.items()}


def test_native_reads_without_iam_resource_type_are_global_reads(native):
    """W2b host path: the Phase A refresh reads task definitions, the pool domain and alarm tags with no ARN list."""
    from fixtures.cnesdata_iam_evaluation import decision
    resources, _ = render(native, variables(), "global-reads")
    for role in ("plan", "deploy"):
        identity, managed = rendered_policies(resources, role)
        for action, resource in GLOBAL_ONLY_READS:
            assert decision(identity, action, resource) == "Allow", (role, action)
            assert decision(managed, action, resource) == "Allow", (role, action)



VALIDATE_MACHINE = ("states:ValidateStateMachineDefinition", "arn:aws:states:us-east-2:111122223333:stateMachine:*")


def test_native_plano_e_deploy_validam_a_definicao_da_maquina_sem_arn_de_maquina(native):
    """X24: o provider valida a definicao alterada da state machine no plan (S28 phase-b, AccessDenied em stateMachine:*)."""
    from fixtures.cnesdata_iam_evaluation import decision
    resources, _ = render(native, variables(), "validate-machine")
    action, resource = VALIDATE_MACHINE
    for role in ("plan", "deploy"):
        identity, managed = rendered_policies(resources, role)
        assert decision(identity, action, resource) == "Allow", role
        assert decision(managed, action, resource) == "Allow", role

@pytest.mark.parametrize("listed", ["mixed", "without-bucket"])
def test_native_session_object_lock_statement_holds_only_s3_bucket_arns(native, listed):
    data = variables()
    reads, _, _ = product_scope()
    buckets = [arn for arn in reads if arn.startswith("arn:aws:s3:::")]
    data["github_delivery"]["read_resource_arns"] = reads if listed == "mixed" else [arn for arn in reads if arn not in buckets]
    resources, _ = render(native, data, "object-lock-" + listed)
    for role in ("plan", "deploy"):
        _, managed = rendered_policies(resources, role)
        locks = [statement["Resource"] for statement in managed["Statement"]
                 if statement.get("Action") == ["s3:GetBucketObjectLockConfiguration", "s3:PutBucketObjectLockConfiguration"]]
        assert locks == ([buckets] if listed == "mixed" else []), role


def test_native_documents_keep_a_positive_quota_margin_at_prod_names_with_keys_at_the_limit(native):
    from tools.cnesdata_delivery.session_policy import ACTIVATION_KEY_LIMIT
    margins = quota_margins(prod_documents(native, ACTIVATION_KEY_LIMIT))
    assert {address: margin for address, margin in margins.items() if margin is None or margin <= 0} == {}


def root_list(name):
    import re
    from fixtures.cnesdata_delivery_oidc_native import ROOT
    text = "".join(path.read_text() for path in sorted(ROOT.glob("*.tf")))
    return re.findall(r'"([a-z0-9-]+:[A-Za-z]+)"', re.search(rf"\n  {name}\s*=\s*\[(.*?)\]", text, re.S).group(1))


def previous_read_actions():
    """The former inline read statement: product reads minus global reads, plus bucket reads, on every listed ARN."""
    global_reads = root_list("delivery_global_reads")
    return [a for a in root_list("delivery_product_reads") if a not in global_reads] + root_list("delivery_bucket_reads")


def test_native_leituras_de_produto_ficam_em_duas_politicas_gerenciadas_anexadas_so_a_plan_e_deploy(native):
    resources = prod_documents(native, 128)
    names = {address: value["name"] for address, value in resources.items()
             if address.startswith("aws_iam_policy.delivery_product_read")}
    assert names == {READ_POLICIES[group]: f"cnesdata-prod-product-read-{group}" for group in "ab"}
    attachments = sorted((value["role"], value["policy_arn"]) for address, value in resources.items() if "attachment" in address)
    assert attachments == sorted((f"cnesdata-prod-{role}", f"arn:aws:iam::111122223333:policy/cnesdata-prod-product-read-{group}")
                                 for role in ("plan", "deploy") for group in "ab")


def test_native_cada_politica_de_leitura_cabe_em_6144_com_folga(native):
    margins = quota_margins(prod_documents(native, 128))
    assert {address: margins[address] for address in READ_POLICIES.values()
            if margins[address] is None or margins[address] < READ_POLICY_HEADROOM} == {}


def test_native_identidade_concede_as_leituras_anteriores_so_no_proprio_servico_de_cada_arn(native):
    from fixtures.cnesdata_iam_evaluation import decision
    resources, reads = prod_documents(native, 128), prod_values(128)["github_delivery"]["read_resource_arns"]
    previous = previous_read_actions()
    same_service = {(action, arn) for action in previous for arn in reads if action.split(":")[0] == arn.split(":")[2]}
    for role in ("plan", "deploy"):
        identity, _ = rendered_policies(resources, role)
        assert {(action, arn) for action in previous for arn in reads if decision(identity, action, arn) == "Allow"} == same_service
        for statement in [s for document in attached_documents(resources, role) for s in document["Statement"]]:
            services = {a.split(":")[0] for a in statement["Action"]} | {arn.split(":")[2] for arn in statement["Resource"]}
            assert statement["Effect"] == "Allow" and set(statement) == {"Effect", "Action", "Resource"} and len(services) == 1
            assert set(statement["Action"]) <= set(previous) and set(statement["Resource"]) <= set(reads)
        inline = json.loads(resources[f'aws_iam_role_policy.delivery["{role}"]']["policy"])
        assert [arn for arn in LIFECYCLE_ROLES if decision(inline, "iam:GetRole", arn) == "Allow"] == [], role


def test_native_sessao_de_ciclo_de_vida_le_os_recursos_novos_pela_identidade_anexada(native):
    from fixtures.cnesdata_iam_evaluation import effective
    from tools.cnesdata_delivery.session_policy import lifecycle_request
    values, resources = prod_values(128), prod_documents(native, 128)
    settings = values["github_delivery"]
    governance = {"account_id": values["account_id"], "state_bucket": PROD_STATE_BUCKET.split(":::")[1],
                  "evidence_bucket": PROD_EVIDENCE_BUCKET.split(":::")[1], "evidence_prefix": settings["evidence_prefix"],
                  "evidence_kms_key_arn": settings["evidence_kms_arn"],
                  "roles": {role: f"arn:aws:iam::111122223333:role/cnesdata-prod-{role}" for role in ("plan", "deploy")}}
    reads = {"iam:GetRole": LIFECYCLE_ROLES[0], "states:DescribeStateMachine": LIFECYCLE_MACHINE,
             "scheduler:GetScheduleGroup": LIFECYCLE_GROUPS[0], "scheduler:GetSchedule": LIFECYCLE_SCHEDULES[1],
             "events:DescribeRule": LIFECYCLE_RULES[2]}
    for role in ("plan", "deploy"):
        identity, managed = rendered_policies(resources, role)
        inline = json.loads(resources[f'aws_iam_role_policy.delivery["{role}"]']["policy"])
        session = json.loads(lifecycle_request(governance, "a" * 40, 123, 1, role, "phase-c-audit", direction="advance")["Policy"])
        for action, resource in reads.items():
            assert effective(identity, managed, session, action, resource), (role, action)
            assert not effective(inline, managed, session, action, resource), (role, action)
        assert effective(identity, managed, session, "iam:CreateRole", LIFECYCLE_ROLES[0]) is (role == "deploy")


def test_native_politicas_de_leitura_ficam_fora_dos_pins_de_sessao(native):
    from tools.cnesdata_delivery import session_policy as sp
    resources = prod_documents(native, 128)
    gov = {"account_id": "111122223333", "roles": {role: f"arn:aws:iam::111122223333:role/cnesdata-prod-{role}"
                                                   for role in ("plan", "deploy", "audit", "application")}}
    pinned = {sp.managed_arn(gov, role) for role in ("plan", "deploy", "audit", "application", sp.OPS_ROLE, sp.ACTIVATION_ROLE)}
    attached = {value["policy_arn"] for address, value in resources.items() if address.startswith("aws_iam_role_policy_attachment.")}
    assert len(attached) == 2 and not attached & pinned


@pytest.mark.parametrize("mutation", [None, "table-output", "two-tables", "prefix-exact", "prefix-two-wildcards", "coordination"])
def test_native_prepared_scope_and_documents_come_from_protected_sources(native, mutation):
    """Amendment 2026-11-13 items 2/3: synthetic fence policy, native shared documents."""
    import copy
    from tools.cnesdata_delivery import contract as c, iam_boundary, lifecycle_contract as lc, lifecycle_runtime as lr
    from tools.cnesdata_delivery.session_owner import _terraform_document_digest
    data = application_values()
    resources, outputs = render(native, data, "application-prepared-scope")
    coordination = resources["aws_iam_role_policy.application[0]"]["policy"]
    managed = json.loads(resources["aws_iam_policy.application_ops_session[0]"]["policy"])
    settings, roles = data["github_delivery"], data["application_promotion"]["delegations"]
    gov = {"account_id": data["account_id"], "state_bucket": "synthetic-state", "evidence_bucket": "synthetic-evidence",
           "evidence_prefix": settings["evidence_prefix"], "evidence_kms_key_arn": settings["evidence_kms_arn"],
           "roles": {"application": "arn:aws:iam::111122223333:role/cnesdata-prod-application"}, "application_delegations": roles,
           "application_coordination_policy": coordination}
    if mutation == "coordination": gov["application_coordination_policy"] = coordination.replace("s3:GetObject", "s3:GetObjectAcl", 1)
    fragment = {"policy_sha256": _terraform_document_digest(coordination), "enabled_until": "2030-01-01T00:00:00Z"}
    pin = {"document": managed, "document_sha256": c.sha(c.canonical(managed)), "frozen_until": "2029-12-31T23:59:00Z"}
    table = "arn:aws:dynamodb:us-east-2:111122223333:table/cnesdata-prod-control"
    prefix = "arn:aws:states:us-east-2:111122223333:execution:cnesdata-prod:"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table,
         "Condition": {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["ENV#prod#FENCE", "ENV#prod#SEMAPHORE"]}, "Null": {"dynamodb:LeadingKeys": "false"}}},
        {"Effect": "Allow", "Action": "states:DescribeExecution", "Resource": prefix + "*"}]}
    if mutation == "two-tables": policy["Statement"].append({"Effect": "Allow", "Action": ["dynamodb:GetItem"], "Resource": table + "-other"})
    if mutation == "prefix-exact": policy["Statement"][1]["Resource"] = prefix + "original"
    if mutation == "prefix-two-wildcards": policy["Statement"][1]["Resource"] = prefix.replace("cnesdata-prod:", "cnesdata-pro*:") + "*"
    role = {"role_arn": roles["fence_operator"], "session_name": "promotion-fence-r1", "policy": policy}
    owner = {"repository": c.REPOSITORY, "source_sha": "b" * 40, "run_id": 44, "run_attempt": 1, "release_sha256": "1" * 64,
             "generation": 3, "session_sha256": "2" * 64, "owner_sha256": "3" * 64, "application_purpose": "promotion",
             "context_kind": "promotion", "caller_binding_sha256": "4" * 64}
    shared_table = table + ("-drift" if mutation == "table-output" else "")
    observed = int(c.instant("2029-12-31T23:50:00Z"))
    def produce():
        scope, execution_prefix = lr.fence_evaluation_scope(governance=gov, role=role, control_table_arn=shared_table,
                                                            owner=owner, checkpoint_sha256="5" * 64)
        documents = lr.fence_evaluation_documents(governance=gov, pin=pin, fragment=fragment, owner=owner, role=role,
            control_table_arn=scope["control_table_arn"], execution_prefix=execution_prefix, observed_at=observed,
            api_seconds=180)
        return scope, execution_prefix, documents
    if mutation:
        with pytest.raises(ValueError):
            produce()
        return
    scope, execution_prefix, documents = produce()
    assert execution_prefix == prefix and scope["execution_arn"] == prefix + "0" * 16
    assert scope["foreign_execution_arn"] == prefix.replace(":cnesdata-prod:", ":cnesdata-prod-foreign:") + "0" * 16
    keys = lr.closed_ready_evidence_keys(gov, owner={k: owner[k] for k in [*lc.OWNER_FIELDS, "owner_sha256"]},
        caller=lc.application_identity(owner, required=True), checkpoint_sha256="5" * 64, sequence=0)
    assert scope["evidence_arn"] == "arn:aws:s3:::synthetic-evidence/" + keys["intent"]
    assert keys["intent"].startswith(settings["evidence_prefix"] + "lifecycle/" + "b" * 40 + "/44/1/closed-ready/sdk-")
    assert documents["fence_session"]["Statement"][0]["Condition"]["DateLessThan"] == {"aws:CurrentTime": "2029-12-31T23:53:00Z"}
    assert documents["freeze"]["frozen_until"] == "2029-12-31T23:59:00Z"
    assert documents["application_identity"]["Statement"] == json.loads(coordination)["Statement"]
    report = iam_boundary.fence_effective_evaluation(documents, scope, evaluator_source_sha="c" * 40, observed_at=c.utc(observed))
    assert {item["case_id"] for item in report["cases"]} == set(lc.FENCE_EVALUATION_CASES)
    assert all(item["observed"] is item["expected"] for item in report["cases"])
    late = copy.deepcopy(documents)
    late["fence_session"] = lr.fence_evaluation_documents(governance=gov, pin=pin | {"frozen_until": "2029-12-31T23:51:00Z"},
        fragment=fragment, owner=owner, role=role, control_table_arn=table, execution_prefix=prefix, observed_at=observed,
        api_seconds=180)["fence_session"]
    assert late["fence_session"]["Statement"][0]["Condition"]["DateLessThan"] == {"aws:CurrentTime": "2029-12-31T23:51:00Z"}


STATE_LISTING_REFUSED = ("env:/x", "", "env:", "env:/*")
REFRESH_READS = ("s3:GetBucketAcl", "s3:GetBucketRequestPayment", "s3:GetReplicationConfiguration",
                 "s3:ListTagsForResource", "cloudfront:GetFunction", "sns:ListSubscriptionsByTopic")


def state_listing_prefixes(document, bucket):
    return [statement["Condition"]["StringEquals"]["s3:prefix"] for statement in document["Statement"]
            if statement["Effect"] == "Allow" and statement.get("Action") == ["s3:ListBucket"]
            and statement.get("Resource") == bucket and "Condition" in statement]


def gate_session(role):
    from tools.cnesdata_delivery.session_policy import request
    settings = variables()["github_delivery"]
    governance = {"account_id": variables()["account_id"], "state_bucket": "synthetic-state",
        "evidence_bucket": "synthetic-evidence", "state_kms_key_arn": settings["state_kms_arn"],
        "evidence_kms_key_arn": settings["evidence_kms_arn"], "evidence_prefix": settings["evidence_prefix"],
        "roles": {kind: f"arn:aws:iam::111122223333:role/cnesdata-test-{kind}" for kind in ("plan", "deploy")}}
    return json.loads(request(governance, "d" * 40, 10, 1, role, [])["Policy"])


def test_native_plan_e_deploy_listam_o_estado_so_em_env_para_o_init(native):
    from fixtures.cnesdata_iam_evaluation import effective
    from tools.cnesdata_delivery.session_policy import STATE_KEYS
    resources, _ = render(native, variables(), "state-workspace-listing")
    bucket = variables()["github_delivery"]["state_bucket_arn"]
    for role in ("plan", "deploy"):
        identity, managed = rendered_policies(resources, role)
        for document in (identity, managed):
            assert state_listing_prefixes(document, bucket) == [list(STATE_KEYS) + ["env:/"]], role
        session = gate_session(role)
        assert effective(identity, managed, session, "s3:ListBucket", bucket, {"s3:prefix": "env:/"}), role
        for prefix in STATE_LISTING_REFUSED:
            assert not effective(identity, managed, session, "s3:ListBucket", bucket, {"s3:prefix": prefix}), prefix


def test_native_identidade_le_o_que_o_refresh_do_provider_le_nos_recursos_listados(native):
    from fixtures.cnesdata_iam_evaluation import decision
    reads, _, _ = product_scope()
    data = variables()
    data["github_delivery"]["read_resource_arns"] = reads
    resources, _ = render(native, data, "provider-refresh-reads")
    bucket = next(arn for arn in reads if arn.startswith("arn:aws:s3:::"))
    function = next(arn for arn in reads if arn.startswith("arn:aws:cloudfront::") and ":function/" in arn)
    topic = next(arn for arn in reads if arn.startswith("arn:aws:sns:"))
    targets = dict.fromkeys(REFRESH_READS[:4], bucket) | {REFRESH_READS[4]: function, REFRESH_READS[5]: topic}
    for role in ("plan", "deploy"):
        identity, managed = rendered_policies(resources, role)
        for action, resource in targets.items():
            assert decision(identity, action, resource) == "Allow", (role, action)
            assert decision(managed, action, resource) == "Allow", (role, action)
            assert decision(identity, action, resource + "-other") is None, (role, action)


POOL_AND_MACHINE_REFRESH_READS = (
    "cognito-idp:GetUserPoolMfaConfig", "cognito-idp:ListUserPoolClients",
    "cognito-idp:DescribeManagedLoginBrandingByClient", "states:ListStateMachineVersions")


def test_native_identidade_le_mfa_clientes_branding_e_versoes_no_refresh(native):
    from fixtures.cnesdata_iam_evaluation import decision
    reads, _, _ = product_scope()
    machine = "arn:aws:states:us-east-2:111122223333:stateMachine:cnesdata-prod-processor"
    data = variables()
    data["github_delivery"]["read_resource_arns"] = reads + [machine]
    resources, _ = render(native, data, "provider-refresh-pool-machine")
    pool = next(arn for arn in reads if arn.startswith("arn:aws:cognito-idp:"))
    targets = dict.fromkeys(POOL_AND_MACHINE_REFRESH_READS[:3], pool) | {POOL_AND_MACHINE_REFRESH_READS[3]: machine}
    for role in ("plan", "deploy"):
        identity, managed = rendered_policies(resources, role)
        for action, resource in targets.items():
            assert decision(identity, action, resource) == "Allow", (role, action)
            assert decision(managed, action, resource) == "Allow", (role, action)
            assert decision(identity, action, resource + "-other") is None, (role, action)
