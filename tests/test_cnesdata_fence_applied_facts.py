"""X21: fence readers accept the provider default tags IAM returns and read the control table from the applied state."""
import copy

import pytest

from test_cnesdata_application_gate import _current_fence_projection_case, _fence_contract_case
from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import lifecycle_contract as lc
from tools.cnesdata_delivery import lifecycle_runtime as lr

TABLE = "arn:aws:dynamodb:us-east-2:111122223333:table/cnesdata-prod-control-plane"


@pytest.mark.parametrize("value, expected", [
    ([{"Key": "ReleaseId", "Value": "r1"}], {"ReleaseId": "r1"}),
    ([{"Key": "ReleaseId", "Value": "r1"}, {"Key": "Project", "Value": "cnesdata"}], {"ReleaseId": "r1", "Project": "cnesdata"}),
    ([], {}),
    ([{"Key": "ReleaseId", "Value": "r1"}, {"Key": "ReleaseId", "Value": "r2"}], None),
    ([{"Key": "ReleaseId"}], None), ([{"Key": "ReleaseId", "Value": "r1", "Other": "x"}], None),
    ({"ReleaseId": "r1"}, None), (None, None), ([{"Key": 1, "Value": "r1"}], None)])
def test_tags_do_iam_viram_mapa_so_na_forma_exata(value, expected):
    assert lc.iam_tags(value) == expected


def test_projecao_do_fence_aceita_as_tags_padrao_do_provedor_iguais_ao_tags_all_aplicado():
    measured = lr.fence_current_role_projection(**_current_fence_projection_case())
    assert measured["role"]["tags"] == {"ReleaseId": "r1"}


@pytest.mark.parametrize("mutation", ["state-tags-all", "state-tag-extra", "state-release-tag", "state-no-tags-all"])
def test_projecao_do_fence_recusa_tags_do_iam_diferentes_do_tags_all_aplicado(mutation):
    with pytest.raises(ValueError, match="^fence original/current applied role projection$"):
        lr.fence_current_role_projection(**_current_fence_projection_case(mutation))


@pytest.mark.parametrize("release", ["r2", None])
def test_pacote_do_fence_recusa_leitura_sem_o_release_id_do_papel(release):
    payloads, _, kwargs, encode = _fence_contract_case()
    for round in payloads["fence-readbacks.json"]["readbacks"]:
        role = next(item for item in round["observations"] if item["operation"] == "get_role")["response"]["Role"]
        role["Tags"] = [tag for tag in role["Tags"] if tag["Key"] != "ReleaseId"] + (
            [{"Key": "ReleaseId", "Value": release}] if release else [])
    files, originals = encode()
    with pytest.raises(ValueError, match="^fence original role projection$"):
        lc.validate_fence_prepared_package(files, originals=originals, **kwargs)


def _state(resources):
    return c.canonical({"version": 4, "serial": 2, "lineage": "l", "resources": resources})


def _table_row(attributes):
    return {"module": "module.control_plane", "mode": "managed", "type": "aws_dynamodb_table", "name": "control_plane",
            "provider": 'provider["registry.opentofu.org/hashicorp/aws"]', "instances": [{"schema_version": 0, "attributes": attributes}]}


def test_tabela_de_controle_vem_do_estado_aplicado():
    assert lr.applied_control_table_arn(_state([_table_row({"arn": TABLE, "name": "cnesdata-prod-control-plane"})])) == TABLE


@pytest.mark.parametrize("resources", [[], [_table_row({"name": "cnesdata-prod-control-plane"})], [_table_row({"arn": 7})]])
def test_tabela_de_controle_ausente_do_estado_aplicado_e_recusada(resources):
    with pytest.raises(ValueError, match="^fence applied control-plane table$"):
        lr.applied_control_table_arn(_state(resources))


def _fence_trust_principal(payloads, principal):
    for round in payloads["fence-readbacks.json"]["readbacks"]:
        role = next(item for item in round["observations"] if item["operation"] == "get_role")["response"]["Role"]
        role["AssumeRolePolicyDocument"] = copy.deepcopy(role["AssumeRolePolicyDocument"])
        role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"]["AWS"] = principal


def test_pacote_do_fence_compara_o_trust_lido_pela_forma_do_iam():
    payloads, _, kwargs, encode = _fence_contract_case()
    arn = payloads["fence-role.json"]["trust"]["Statement"][0]["Principal"]["AWS"]
    _fence_trust_principal(payloads, [arn])
    files, originals = encode()
    assert lc.validate_fence_prepared_package(files, originals=originals, **kwargs)["outcome"] == "observed"


def test_pacote_do_fence_recusa_trust_lido_com_outro_principal_mesmo_em_lista():
    payloads, _, kwargs, encode = _fence_contract_case()
    arn = payloads["fence-role.json"]["trust"]["Statement"][0]["Principal"]["AWS"]
    _fence_trust_principal(payloads, [arn + "-other"])
    files, originals = encode()
    with pytest.raises(ValueError, match="^fence original role projection$"):
        lc.validate_fence_prepared_package(files, originals=originals, **kwargs)
