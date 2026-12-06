"""X17: application sessions list only their own run under the lifecycle prefix of the evidence bucket."""
import json

import pytest

from test_cnesdata_delivery_oidc import application_values, native, render  # noqa: F401
from tools.cnesdata_delivery import contract as c

ACCOUNT, SOURCE, RUN, ATTEMPT = "111122223333", "d" * 40, 10, 1
BUCKET, PREFIX = "synthetic-evidence", "cnesdata/prod/evidence/"
BUCKET_ARN = "arn:aws:s3:::" + BUCKET
OWN = PREFIX + f"lifecycle/*/{RUN}/{ATTEMPT}/*"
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


def _writer_rows():
    from tools.cnesdata_delivery import application_gate as ag, lifecycle_contract as lc, mode_broker as mb
    from tools.cnesdata_delivery.session_policy import PLAN_INPUTS_MEMBER, PLAN_INPUTS_PREFIX
    sdk = "sdk-" + "e" * 40 + "-intent.json"
    rows = [("keeper", "keeper", "checkpoint.json"), ("terminal", "keeper", "terminal.json"),
            (PLAN_INPUTS_PREFIX + "operational", "keeper", PLAN_INPUTS_MEMBER)]
    rows += [(step, "fence", sdk) for step in sorted(lc.FENCE_SDK_OPERATIONS)]
    rows += [(step, "static", sdk) for step in ag.STATIC_OPERATIONS]
    rows += [(step, "mode", sdk) for step in mb.MODE_EFFECTS]
    return rows + [(step, "readbacks", sdk) for step in sorted(lc.MODE_READBACK_OPERATIONS.values())]


WRITER_ROWS = _writer_rows()


def _writer_sessions(kind, step):
    from tools.cnesdata_delivery import lifecycle_contract as lc
    if kind == "fence":
        return {"fence_operator": NAMES["fence_operator"]}
    if kind == "static":
        names = {"observer": NAMES["observer"], "normal": NAMES["normal"], "recovery": "sp-rollback-" + "a" * 40}
        return {alias: names[alias] for alias in ("observer", "normal", "recovery")
                if alias in lc.STATIC_SESSION_OPERATIONS[step]}
    code, alias = lc.MODE_SESSION_OPERATIONS[step][:2]
    return {alias: "mc-" + code + "-" + "a" * 40}


class _Stop(Exception):
    pass


def _recorder(seen):
    def record(aws, *args, **kwargs):
        seen.append(aws)
        raise _Stop
    return record


def _broker_clients(monkeypatch):
    from types import SimpleNamespace
    from tools.cnesdata_delivery import application_gate as ag
    from tools.cnesdata_delivery import lifecycle_contract as lc
    from tools.cnesdata_delivery import mode_broker as mb
    seen, effect = [], SimpleNamespace(evidence="operation")
    owner = {key: key for key in [*lc.OWNER_FIELDS, "owner_sha256"]}
    monkeypatch.setattr(lc, "owner_binding", lambda record: owner)
    stubs = {"mode_prepared_authority": lambda *_, **__: SimpleNamespace(scope={"resources": {}}),
             "_start_reads": lambda keeper, operation: None, "unit_start_plan": lambda *_, **__: "plan",
             "assume_mode_session": lambda **_: effect,
             "assume_unit_start_sessions": lambda **_: (effect, SimpleNamespace(evidence="wait")),
             "ModeBroker": _recorder(seen)}
    for name, value in stubs.items():
        monkeypatch.setattr(mb, name, value)
    context = ag.ModeContext({}, None, {"fence-prepared.json": b"{}"}, 0, None, lambda: 0, "keeper", "a", None)
    keeper = object.__new__(ag.Keeper)
    keeper.lease, keeper.attach = SimpleNamespace(check=lambda: {"lifecycle": None}), lambda _: None
    for operation in mb.MODE_EFFECTS:
        journal = object.__new__(ag.AdapterJournal)
        journal._request = {"operation": operation, "activation_sha256": "a", "owner": owner}
        with pytest.raises(_Stop):
            mb.mode_effect_capability(journal=journal, keeper=keeper, context=context)
    assert len(seen) == len(mb.MODE_EFFECTS)
    return set(seen)


def _mode_ledger_writer(monkeypatch):
    from types import SimpleNamespace
    from tools.cnesdata_delivery import mode_broker as mb
    broker_type = mb.ModeBroker
    (writer,) = _broker_clients(monkeypatch)
    seen = []
    monkeypatch.setattr(mb, "ModeEvidence", _recorder(seen))
    broker = object.__new__(broker_type)
    broker.aws, broker.governance, broker.journal = writer, {}, None
    broker.session = SimpleNamespace(evidence=writer, commitment="0" * 64)
    broker.prepared_sha256, broker.evidence, broker._call_scope = "0" * 64, [], dict
    for session in (None, SimpleNamespace(evidence="reads", commitment="1" * 64)):
        with pytest.raises(_Stop):
            broker._native_call(b"{}", "dynamodb", "get_item", {}, session=session)
    assert seen == [writer, writer]
    return writer


@pytest.fixture(scope="module")
def rendered(native):  # noqa: F811
    resources, _ = render(native, application_values(), "x17-writer-coverage")
    return (json.loads(resources["aws_iam_role_policy.application[0]"]["policy"]),
            {"keeper": json.loads(resources["aws_iam_policy.application_session[0]"]["policy"]),
             "operation": json.loads(resources["aws_iam_policy.application_ops_session[0]"]["policy"])})


@pytest.mark.parametrize("step,kind,member", WRITER_ROWS, ids=[kind + ":" + step for step, kind, _ in WRITER_ROWS])
def test_cada_namespace_de_evidencia_e_gravavel_listavel_e_cifravel_pela_sessao_que_o_grava(rendered, monkeypatch, step,
                                                                                            kind, member):
    from tools.cnesdata_delivery import lifecycle_runtime as lr
    from tools.cnesdata_delivery.iam_boundary import effective_iam
    from tools.cnesdata_delivery.session_policy import application_request
    identity, managed = rendered
    gov = governance()
    writer = {"keeper": "keeper", "readbacks": "keeper", "fence": "operation", "static": "operation"}.get(kind)
    writer = writer or _mode_ledger_writer(monkeypatch)
    sessions = _writer_sessions(kind, step) if writer == "operation" else {}
    request = application_request(gov, SOURCE, RUN, ATTEMPT, step if writer == "operation" else "keeper",
                                  application_purpose="promotion", delegations=tuple(sessions), sessions=sessions)
    documents = [managed[writer], json.loads(request["Policy"])]

    def key(run):
        return lr.namespace(gov, {"source_sha": SOURCE, "step": step}, {"id": run, "run_attempt": ATTEMPT}) + member

    def allowed(action, resource, context):
        return effective_iam(identity, documents, action, resource, context)
    own, other_run = key(RUN), key(RUN + 1)
    via = {"kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:EncryptionContext:aws:s3:arn": BUCKET_ARN + "/" + own}
    assert allowed("s3:PutObject", BUCKET_ARN + "/" + own, {}), (writer, "put")
    assert allowed("s3:GetObject", BUCKET_ARN + "/" + own, {}), (writer, "get")
    assert allowed("s3:ListBucket", BUCKET_ARN, {"s3:prefix": own}), (writer, "list")
    assert allowed("kms:GenerateDataKey", gov["evidence_kms_key_arn"], via), (writer, "kms")
    assert other_run.startswith(PREFIX + "lifecycle/" + SOURCE + "/")
    assert not allowed("s3:PutObject", BUCKET_ARN + "/" + other_run, {})
    assert not allowed("s3:ListBucket", BUCKET_ARN, {"s3:prefix": other_run})
    assert not allowed("s3:ListBucket", BUCKET_ARN, {})
