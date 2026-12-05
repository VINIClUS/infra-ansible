"""Segredo de governança gz64: um decodificador, limites sobre os bytes decodificados e todos os leitores."""

import base64
import gzip
import hashlib
import json
import os

import pytest

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import ext2_transport as t
from tools.cnesdata_delivery.producers import governance_assembly as ga

DOCUMENT = {"activation_enabled": True, "lifecycle_enabled": True, "region": "us-east-2"}


def gz64(raw):
    return b"gz64:" + base64.b64encode(gzip.compress(raw, 9, mtime=0))


def _hex(size):
    seed, chunks = b"x7b", []
    while sum(len(chunk) for chunk in chunks) < size:
        seed = hashlib.sha256(seed).hexdigest().encode()
        chunks.append(seed.decode())
    return "".join(chunks)[:size]


def test_gz64_decodifica_para_os_bytes_canonicos_originais():
    raw = c.canonical(DOCUMENT)
    assert t.governance_bytes(gz64(raw), 65536) == raw
    assert c.governance_bytes(gz64(raw), 65536) == raw
    assert c.governance(gz64(raw), 65536) == DOCUMENT


def test_json_canonico_puro_segue_aceito_sem_mudanca():
    raw = c.canonical(DOCUMENT)
    assert c.governance_bytes(raw, 65536) == raw
    assert c.governance(raw, 65536) == DOCUMENT


@pytest.mark.parametrize(
    "value",
    [
        b"gz64:@@@@",
        b"gz64:" + base64.b64encode(b"not a gzip stream"),
        b"gz64:" + base64.b64encode(gzip.compress(b"{}", 9, mtime=0) + b"trailing"),
        b"zz64:" + base64.b64encode(gzip.compress(b"{}", 9, mtime=0)),
        b" {}",
        b"",
    ],
    ids=["base64-malformado", "gzip-corrompido", "dados-apos-o-gzip", "prefixo-desconhecido", "prefixo-espaco", "vazio"],
)
def test_recusa_valor_de_governanca_invalido(value):
    with pytest.raises(ValueError, match="governance"):
        c.governance_bytes(value, 65536)


def test_recusa_bomba_de_descompressao_acima_do_teto_antes_do_parse():
    bomb = gz64(b"{" + b" " * 2_000_000 + b"}")
    assert len(bomb) < 65536
    with pytest.raises(ValueError, match="governance_size"):
        c.governance_bytes(bomb, 65536)


def test_recusa_json_puro_acima_do_teto():
    with pytest.raises(ValueError, match="governance_size"):
        c.governance_bytes(b"{" + b" " * 70000 + b"}", 65536)


def test_recusa_bytes_decodificados_nao_canonicos():
    raw = json.dumps(DOCUMENT, indent=1).encode()
    with pytest.raises(ValueError):
        c.governance(gz64(raw), 65536)


def test_render_gz64_aplica_o_teto_ao_valor_codificado():
    document = DOCUMENT | {"padding": "a" * 60000}
    raw = ga.render(document, ceiling=ga.SECRET_CEILING, encoding="gz64")
    assert raw.startswith(b"gz64:") and len(raw) <= ga.SECRET_CEILING
    assert c.governance_bytes(raw, 262144) == c.canonical(document)
    with pytest.raises(ValueError, match="above the write ceiling"):
        ga.render(document, ceiling=ga.SECRET_CEILING)
    with pytest.raises(ValueError, match="above the write ceiling"):
        ga.render(DOCUMENT | {"padding": _hex(120000)}, ceiling=ga.SECRET_CEILING, encoding="gz64")


def test_render_sem_codificacao_mantem_os_bytes_canonicos_e_recusa_codificacao_desconhecida():
    assert ga.render(DOCUMENT) == c.canonical(DOCUMENT)
    with pytest.raises(ValueError, match="governance encoding"):
        ga.render(DOCUMENT, encoding="zip")


def test_escrita_3_de_tamanho_real_mesmo_incompressivel_codifica_em_ate_45000():
    document = DOCUMENT | {"session_policy_pins": _hex(54300)}
    assert len(c.canonical(document)) >= 54300
    encoded = ga.render(document, ceiling=45000, encoding="gz64")
    assert len(encoded) <= 45000
    assert c.governance(encoded, 65536) == document


def test_preflight_da_aplicacao_admite_governanca_gz64(monkeypatch, tmp_path):
    from test_cnesdata_application_gate import _application_entry_case
    from tools.cnesdata_delivery import application_gate as ag
    gov, request, run, job, configure, store, reads = _application_entry_case(monkeypatch, tmp_path)
    configure()
    monkeypatch.setenv("CNESDATA_DELIVERY_GOVERNANCE", gz64(c.canonical(gov, limit=262144)).decode())
    admitted = ag.main(["preflight"])
    assert admitted[1]["source_sha"] == "b" * 40 and admitted[4]["id"] == 44


def test_runtime_admite_deploy_com_governanca_gz64(monkeypatch, tmp_path):
    from fixtures.cnesdata_session_chain import OwnerChain as Chain
    from tools.cnesdata_delivery import runtime
    chain = Chain(monkeypatch, tmp_path)
    runtime.execute("plan")
    chain.configure("deploy", 2, chain.planned())
    plain = os.environ["CNESDATA_DELIVERY_GOVERNANCE"].encode()
    monkeypatch.setenv("CNESDATA_DELIVERY_GOVERNANCE", gz64(plain).decode())
    _, _, _, _, current, _, index = runtime.admission("deploy")
    assert current["plan_binding_sha256"] == index["plan_binding_sha256"]


def test_espera_de_estagio_le_a_governanca_gz64(monkeypatch, tmp_path):
    from test_cnesdata_stage_wait import WINDOWS
    from test_cnesdata_stage_wait_pins import Pins
    from tools.cnesdata_delivery import lifecycle_contract as lc
    from tools.cnesdata_delivery import stage_wait
    pins = Pins(monkeypatch, tmp_path)
    seen = []
    monkeypatch.setattr(lc, "stage_windows", lambda governance: seen.append(governance) or WINDOWS)
    monkeypatch.setattr(stage_wait, "_producers", lambda api, run, governance, request: seen.append(governance)
                        or pins.producers)
    monkeypatch.setenv("CNESDATA_DELIVERY_GOVERNANCE", gz64(c.canonical(DOCUMENT)).decode())
    stage_wait.main()
    assert seen == [DOCUMENT]
    monkeypatch.setenv("STAGE_OPEN_OWNER_SHA256", "4" * 64)
    stage_wait.main("payloads")
    assert seen == [DOCUMENT, DOCUMENT, DOCUMENT]


def test_signing_gate_le_a_governanca_gz64_e_segue_para_o_contexto(monkeypatch):
    from tools.cnesdata_delivery import signing_gate
    sections = ("storage", "provenance", "authorization", "signing", "crypto", "consumer", "history")
    gov = {name: {} for name in sections} | {
        "authority": "infra-ansible#29/6727502727", "activation_enabled": True, "session_duration_seconds": 900}
    for name in ("GITHUB_REPOSITORY", "GITHUB_EVENT_NAME", "GITHUB_REF"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CNESDATA_DELIVERY_GOVERNANCE", gz64(t.canonical({"ext2": gov})).decode())
    with pytest.raises(ValueError, match="ext2=runtime_context"):
        signing_gate._configuration()
