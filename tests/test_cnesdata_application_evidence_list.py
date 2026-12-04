"""X17: application sessions list only their own run under the lifecycle prefix of the evidence bucket."""
import json

import pytest

from test_cnesdata_delivery_oidc import application_values, native, render  # noqa: F401
from tools.cnesdata_delivery import contract as c

ACCOUNT, SOURCE, RUN, ATTEMPT = "111122223333", "d" * 40, 10, 1
BUCKET, PREFIX = "synthetic-evidence", "cnesdata/prod/evidence/"
BUCKET_ARN = "arn:aws:s3:::" + BUCKET
OWN = PREFIX + f"lifecycle/{SOURCE}/{RUN}/{ATTEMPT}/*"
NAMES = {"observer": "sp-i-" + "a" * 40, "normal": "sp-publish-" + "a" * 40, "fence_operator": "promotion-fence-r1"}
CASES = {"keeper": ("keeper", ()), "closed-ready": ("closed-ready", ()),
         "publish-static": ("publish-static", ("normal", "observer")), "close-drain": ("close-drain", ("fence_operator",))}
OWNER = {"repository": c.REPOSITORY, "source_sha": SOURCE, "run_id": RUN, "run_attempt": ATTEMPT,
         "release_sha256": "e" * 64, "generation": 1, "session_sha256": "f" * 64, "owner_sha256": "a" * 64}
CALLER = {"application_purpose": "promotion"}
OPS_MANAGED = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": "*"}]}
BROAD = {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": BUCKET_ARN,
         "Condition": {"StringLike": {"s3:prefix": PREFIX + "lifecycle/*"}}}


def governance():
    from tools.cnesdata_delivery import lifecycle_contract as lc
    return {"account_id": ACCOUNT, "evidence_bucket": BUCKET, "evidence_prefix": PREFIX, "state_bucket": "synthetic-state",
            "evidence_kms_key_arn": f"arn:aws:kms:us-east-2:{ACCOUNT}:key/00000000-0000-4000-8000-000000000002",
            "roles": {"application": f"arn:aws:iam::{ACCOUNT}:role/cnesdata-prod-application"},
            "application_delegations": {alias: f"arn:aws:iam::{ACCOUNT}:role/cnesdata-prod-{suffix}"
                                        for alias, suffix in lc.APPLICATION_DELEGATIONS.items()}}


def fragment():
    from tools.cnesdata_delivery.session_policy import APPLICATION_SESSION_PATTERNS
    gov = governance()
    return {"account_id": ACCOUNT, "application_role_arn": gov["roles"]["application"],
            "application_role_name": "cnesdata-prod-application",
            "lease": {"bucket_arn": "arn:aws:s3:::synthetic-state",
                      "key": "shared/cnesdata-delivery/prod/coordination/cnesdata-prod.lease.json",
                      "kms_key_arn": f"arn:aws:kms:us-east-2:{ACCOUNT}:key/00000000-0000-4000-8000-000000000001"},
            "evidence": {"bucket_arn": BUCKET_ARN, "prefix": PREFIX + "lifecycle/", "kms_key_arn": gov["evidence_kms_key_arn"]},
            "delegations": {alias: gov["application_delegations"][alias] for alias in APPLICATION_SESSION_PATTERNS}}


def inline(gov, case):
    from tools.cnesdata_delivery.session_policy import application_request
    step, aliases = CASES[case]
    request = application_request(gov, SOURCE, RUN, ATTEMPT, step, application_purpose="promotion", delegations=aliases,
                                  sessions={alias: NAMES[alias] for alias in aliases})
    return request, json.loads(request["Policy"])


def listing(policy):
    def actions(statement):
        value = statement.get("Action", [])
        return [value] if type(value) is str else value
    return [item for item in policy["Statement"] if any(action.startswith("s3:List") for action in actions(item))]


def intent(gov, operation, owner=OWNER):
    from tools.cnesdata_delivery import lifecycle_runtime as lr
    return lr.closed_ready_evidence_keys(gov, owner=owner, caller=CALLER, checkpoint_sha256="c" * 64, sequence=0,
                                         operation=operation)["intent"]


@pytest.mark.parametrize("case", sorted(CASES))
def test_sessao_inline_da_aplicacao_lista_so_o_prefixo_do_proprio_run(case):
    request, policy = inline(governance(), case)
    assert listing(policy) == [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": BUCKET_ARN,
                                "Condition": {"StringLike": {"s3:prefix": OWN}}}]
    step, aliases = CASES[case]
    assert len(policy["Statement"]) == 3 + len(aliases) + (step == "keeper") + 1
    assert len(request["Policy"]) + sum(len(item["arn"]) for item in request["PolicyArns"]) <= 2048


def test_politica_de_coordenacao_derivada_lista_o_prefixo_lifecycle_do_bucket_de_evidencia():
    from tools.cnesdata_delivery.session_policy import coordination_policy
    assert listing(coordination_policy(fragment())) == [
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": BUCKET_ARN,
         "Condition": {"StringLike": {"s3:prefix": PREFIX + "lifecycle/*"}}}]


def test_papel_nativo_da_aplicacao_e_sessoes_listam_so_a_intencao_ausente_do_proprio_run(native):  # noqa: F811
    from tools.cnesdata_delivery.iam_boundary import effective_iam
    from tools.cnesdata_delivery.session_policy import coordination_policy
    resources, outputs = render(native, application_values(), "x17-application-evidence-list")
    identity = json.loads(resources["aws_iam_role_policy.application[0]"]["policy"])
    assert listing(identity) == [{"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": BUCKET_ARN,
                                  "Condition": {"StringLike": {"s3:prefix": PREFIX + "lifecycle/*"}}}]
    assert coordination_policy(outputs["application_promotion"]["value"]) == identity
    managed = {"keeper": json.loads(resources["aws_iam_policy.application_session[0]"]["policy"]),
               "ops": json.loads(resources["aws_iam_policy.application_ops_session[0]"]["policy"])}
    assert listing(managed["keeper"]) == listing(managed["ops"]) == []
    gov = governance()
    for case, (step, _) in CASES.items():
        _, session = inline(gov, case)
        documents = [managed["keeper" if step == "keeper" else "ops"], session]

        def allowed(context):
            return effective_iam(identity, documents, "s3:ListBucket", BUCKET_ARN, context)
        own = intent(gov, "inventory" if step == "keeper" else step)
        foreign = intent(gov, "inventory" if step == "keeper" else step, OWNER | {"run_id": RUN + 1})
        assert allowed({"s3:prefix": own}), case
        assert not allowed({"s3:prefix": foreign}), case
        assert not allowed({"s3:prefix": PREFIX + "lifecycle/"}), case
        assert not allowed({}), case


def _broad(original):
    def application_request(*args, **kwargs):
        request = original(*args, **kwargs)
        policy = json.loads(request["Policy"])
        policy["Statement"] = [item for item in policy["Statement"] if item not in listing(policy)] + [BROAD]
        return request | {"Policy": c.canonical(policy).decode().strip()}
    return application_request


@pytest.mark.parametrize("mutation", [None, "identidade-sem-listagem", "inline-lista-outro-run"])
def test_sessao_de_operacao_do_fence_exige_listagem_so_do_proprio_run(monkeypatch, mutation):
    from types import SimpleNamespace
    from tools.cnesdata_delivery import application_gate as ag, session_policy
    from tools.cnesdata_delivery.session_owner import Authority, _terraform_document_digest
    source = fragment()
    identity = session_policy.coordination_policy(source)
    if mutation == "identidade-sem-listagem":
        identity["Statement"] = [item for item in identity["Statement"] if item not in listing(identity)]
    if mutation == "inline-lista-outro-run":
        monkeypatch.setattr(session_policy, "application_request", _broad(session_policy.application_request))
    source["policy_sha256"] = _terraform_document_digest(identity)
    gov = governance() | {"role": "application", "application_coordination_policy": c.canonical(identity).decode().strip()}
    authority = Authority(pin={}, expires_at=0.0, namespace=None, application_fragment=source,
                          ops_pin={"document": OPS_MANAGED})
    journal = SimpleNamespace(_request={"owner": OWNER, "operation": "close-drain", "checkpoint_sha256": "c" * 64},
                              _identity=CALLER)
    role = {"role_arn": gov["application_delegations"]["fence_operator"], "session_name": NAMES["fence_operator"]}

    def check():
        return ag._fence_operation_iam(gov, authority, journal, role, lambda: 1_900_000_000.0)
    if mutation is None:
        assert check() is None
        return
    with pytest.raises(ValueError, match="^close-drain operation session effective IAM$"):
        check()
