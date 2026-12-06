"""X21: IAM GetRole returns a single-element trust condition list as a scalar; mode readers compare IAM-normalized."""
import copy
import json

import pytest

from test_cnesdata_mode_oracle import ACCOUNT, _applied, _Iam, _runtime_case, _Window
from test_cnesdata_mode_session_sts import NAMES, _case, _mb
from tools.cnesdata_delivery import lifecycle_contract as lc
from tools.cnesdata_delivery import lifecycle_runtime as lr

ARN = f"arn:aws:iam::{ACCOUNT}:role/cnesdata-prod-mode-audit-launch"
PRINCIPAL = f"arn:aws:iam::{ACCOUNT}:role/cnesdata-prod-application"


def _collapse(value):
    if type(value) is dict:
        return {key: _collapse(item) for key, item in value.items()}
    if type(value) is list:
        items = [_collapse(item) for item in value]
        return items[0] if len(items) == 1 and type(items[0]) not in (dict, list) else items
    return value


def _trust(sessions):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": PRINCIPAL}, "Action": "sts:AssumeRole",
        "Condition": {"DateLessThan": {"aws:CurrentTime": "2026-12-05T22:39:05Z"},
                      "StringEquals": {"sts:RoleSessionName": sessions}}}]}


def _role(sessions):
    return {"RoleName": "cnesdata-prod-mode-audit-launch", "Arn": ARN, "AssumeRolePolicyDocument": _trust(sessions),
            "MaxSessionDuration": 3600}


def _observed(document):
    return {"Role": {"Path": "/", "RoleName": "cnesdata-prod-mode-audit-launch", "RoleId": "AROAMODEAUDITLAUNCH",
                     "Arn": ARN, "CreateDate": "2026-12-05T16:46:50Z", "AssumeRolePolicyDocument": document,
                     "MaxSessionDuration": 3600, "RoleLastUsed": {}}}


ATTRIBUTES = {"unique_id": "AROAMODEAUDITLAUNCH", "path": "/"}
ONE, OTHER = "mc-ax-" + "1" * 40, "mc-ax-" + "2" * 40


@pytest.mark.parametrize("state, observed", [
    ([ONE], ONE), ([ONE], [ONE]), ([ONE, OTHER], [ONE, OTHER])])
def test_role_observado_aceita_o_trust_na_forma_que_o_iam_devolve(state, observed):
    response = _observed(_trust(observed))
    assert lc.mode_observed_role(response, _role(state), ATTRIBUTES) is response


@pytest.mark.parametrize("state, observed", [
    ([ONE], OTHER), ([ONE], [OTHER]), ([ONE, OTHER], ONE), ([ONE, OTHER], [ONE]), ([ONE], [ONE, OTHER])])
def test_role_observado_recusa_sessao_diferente_mesmo_com_a_lista_colapsada(state, observed):
    with pytest.raises(ValueError, match="^mode output role identity$"):
        lc.mode_observed_role(_observed(_trust(observed)), _role(state), ATTRIBUTES)


class _CollapsingIam(_Iam):
    def __init__(self, resources, session=None):
        super().__init__(resources)
        self.session = session

    def call(self, service, operation, **parameters):
        response = super().call(service, operation, **parameters)
        if operation == "get_role":
            trust = _collapse(response["Role"]["AssumeRolePolicyDocument"])
            condition = trust["Statement"][0].get("Condition", {}).get("StringEquals", {})
            if self.session and type(condition.get("sts:RoleSessionName")) is str:
                condition["sts:RoleSessionName"] = self.session
            response["Role"]["AssumeRolePolicyDocument"] = trust
        return response


def _single_session_aliases(resources):
    found = []
    for alias in lc.MODE_ALIASES:
        trust = json.loads(resources[f"module.runtime_iam.aws_iam_role.{alias}[0]"]["assume_role_policy"])
        sessions = trust["Statement"][0].get("Condition", {}).get("StringEquals", {}).get("sts:RoleSessionName")
        if type(sessions) is list and len(sessions) == 1:
            found.append(alias)
    return found


def test_saida_de_modo_aceita_a_sessao_unica_devolvida_como_texto_e_guarda_a_resposta_crua():
    _, _, rows = _runtime_case()
    resources, state = _applied(rows)
    assert _single_session_aliases(resources) == ["mode_audit_launch"]
    aws, now = _CollapsingIam(resources), [1100.0]
    proof = lr.mode_canary_output(aws, state=state, account=ACCOUNT, guard=_Window(), clock=lambda: now[0],
                                  sleep=lambda seconds: now.__setitem__(0, now[0] + seconds))
    roles = lc.mode_prepared_roles(proof, account=ACCOUNT, preparation={"admitted_at": 1000, "deadline": 1900})
    trust = roles["mode_audit_launch"]["role"]["Role"]["AssumeRolePolicyDocument"]
    assert type(trust["Statement"][0]["Condition"]["StringEquals"]["sts:RoleSessionName"]) is str


def test_saida_de_modo_recusa_sessao_unica_colapsada_com_outro_nome():
    _, _, rows = _runtime_case()
    resources, state = _applied(rows)
    with pytest.raises(ValueError, match="^mode output role identity$"):
        lr.mode_canary_output(_CollapsingIam(resources, session=OTHER), state=state, account=ACCOUNT, guard=_Window(),
                              clock=lambda: 1100.0, sleep=lambda seconds: None)


def _audit_condition(args):
    trust = args["authority"].roles["mode_audit_launch"]["role"]["Role"]["AssumeRolePolicyDocument"]
    return trust["Statement"][0]["Condition"]["StringEquals"]


def test_sessao_mc_aceita_o_trust_de_sessao_unica_colapsado_pelo_iam(monkeypatch):
    args, calls, _ = _case(monkeypatch, "audit-start")
    condition = _audit_condition(args)
    assert condition["sts:RoleSessionName"] == [NAMES["ax"]]
    condition["sts:RoleSessionName"] = NAMES["ax"]
    session = _mb().assume_mode_session(**args)
    assert session.alias == "mode_audit_launch" and len(calls) == 1


@pytest.mark.parametrize("value", ["mc-ax-" + "1" * 40, ["mc-ax-" + "1" * 40], 7, {"name": "x"}])
def test_sessao_mc_recusa_trust_sem_o_nome_da_sessao_em_qualquer_forma(monkeypatch, value):
    args, calls, _ = _case(monkeypatch, "audit-start")
    _audit_condition(args)["sts:RoleSessionName"] = copy.deepcopy(value)
    with pytest.raises(ValueError, match="^mode session role readback$"):
        _mb().assume_mode_session(**args)
    assert calls == []
