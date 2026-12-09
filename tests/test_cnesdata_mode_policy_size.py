"""Mode session policies fit the 2048-character STS limit on the product's real raw object layout.

promote-production 48380914121 (X31) failed unit-seed with "mode STS policy limit": each seed granted every raw
object of both seeds (2116 characters for unit-seed, 2285 for recovery-seed on this scope).
"""
import json
import pathlib

import pytest

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import lifecycle_contract as lc
from tools.cnesdata_delivery import session_policy as sp

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
PRODUCT = json.loads((FIXTURES / "cnesdata_mode_scope_product.json").read_text())
RESOURCES = json.loads((FIXTURES / "cnesdata_mode_roles.json").read_text())["fields"]["resources"] | {"scope": PRODUCT["scope"]}
OWNER = PRODUCT["owner_sha256"]
DEADLINE = 2_000_000_000
OPERATIONS = [name for name, entry in lc.MODE_SESSION_OPERATIONS.items() if entry[2] == "promotion"]


def _size(policy):
    return len(c.canonical(policy).decode().strip())


@pytest.mark.parametrize("operation", OPERATIONS)
def test_sessao_de_cada_operacao_cabe_no_limite_do_sts_com_o_layout_do_produto(operation):
    policy = sp.mode_session_policy(operation, resources=RESOURCES, owner_sha256=OWNER, deadline=DEADLINE)
    assert _size(policy) <= 2048, (operation, _size(policy))


def test_parte_de_espera_do_ux_cabe_no_limite_do_sts_com_o_layout_do_produto():
    assert _size(sp.mode_unit_wait_policy(resources=RESOURCES, owner_sha256=OWNER, deadline=DEADLINE)) <= 2048


def test_cada_raw_do_produto_pertence_a_um_unico_seed():
    unit, recovery = (sp.mode_seed_raw_keys(phase, RESOURCES, OWNER) for phase in ("unit", "recovery"))
    assert len(unit) == len(recovery) == 4 and not set(unit) & set(recovery)
    assert sorted(unit + recovery) == sorted(PRODUCT["scope"]["raw_object_keys"])
    assert all("-unit-" + OWNER[:16] + "/" in key for key in unit)
    assert all("-recovery-b-" + OWNER[:16] + "/" in key for key in recovery)


@pytest.mark.parametrize("keys", [
    ["raw/orphan/data.parquet"],
    ["raw/unit-{o}/recovery-a-{o}/data.parquet"],
], ids=["sem-run", "dois-seeds"])
def test_raw_sem_seed_unico_recusa_antes_do_sts(keys):
    scope = PRODUCT["scope"] | {"raw_object_keys": sorted(PRODUCT["scope"]["raw_object_keys"]
                                                          + [key.format(o=OWNER[:16]) for key in keys])}
    with pytest.raises(ValueError, match="^mode seed raw keys$"):
        sp.mode_seed_raw_keys("unit", RESOURCES | {"scope": scope}, OWNER)


def test_seed_sem_raw_proprio_recusa_antes_do_sts():
    scope = PRODUCT["scope"] | {"raw_object_keys": sp.mode_seed_raw_keys("unit", RESOURCES, OWNER)}
    with pytest.raises(ValueError, match="^mode seed raw keys$"):
        sp.mode_seed_raw_keys("unit", RESOURCES | {"scope": scope}, OWNER)
