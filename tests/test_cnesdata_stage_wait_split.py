"""X20: the credential exchange follows the stage-open marker; the producer-payload wait follows the exchange."""
import pytest
import yaml

from test_cnesdata_stage_wait import INDEX, WINDOWS, WORKFLOWS
from test_cnesdata_stage_wait_pins import Pins
from tools.cnesdata_delivery import lifecycle_runtime as lr
from tools.cnesdata_delivery import stage_wait

STAGE_STEP = "Wait for the stage-open marker without credentials"
CREDENTIALS = "Repeat source gate then request exact OIDC role"
PAYLOAD_STEP = "Wait for producer payloads before any AWS call"
EXECUTE = "Execute under CAS watchdog and verify final publication"


def _steps(role):
    document = yaml.safe_load((WORKFLOWS / f"reusable-cnesdata-infra-{role}-gate.yml").read_text())
    return {step.get("name"): step for step in document["jobs"]["execute"]["steps"]}, \
        [step.get("name") for step in document["jobs"]["execute"]["steps"]]


@pytest.mark.parametrize("role", ["plan", "audit", "deploy"])
def test_espera_dos_payloads_roda_entre_as_credenciais_e_a_execucao(role):
    steps, names = _steps(role)
    assert names.index(STAGE_STEP) + 1 == names.index(CREDENTIALS)
    assert names.index(CREDENTIALS) + 1 == names.index(PAYLOAD_STEP)
    assert names.index(PAYLOAD_STEP) + 1 == names.index(EXECUTE)
    assert steps[STAGE_STEP]["run"] == "python3 -m tools.cnesdata_delivery.stage_wait"
    assert steps[PAYLOAD_STEP]["run"] == "python3 -m tools.cnesdata_delivery.stage_wait payloads"


def test_espera_do_marcador_exporta_o_owner_sem_esperar_os_payloads(monkeypatch, tmp_path):
    pins = Pins(monkeypatch, tmp_path, steps=("prepared", "audited"))
    stage_wait.main()
    assert pins.calls == []
    assert pins.env.read_text() == f"STAGE_OPEN_OWNER_SHA256={INDEX['owner_sha256']}\nSTAGE_OPEN_GENERATION=7\n"


def _payload_pins(monkeypatch, tmp_path, **kwargs):
    pins = Pins(monkeypatch, tmp_path, **kwargs)
    monkeypatch.setenv("STAGE_OPEN_OWNER_SHA256", INDEX["owner_sha256"])
    def marker(*args, **kwargs):
        raise AssertionError("payload mode waited for the marker again")
    monkeypatch.setattr(stage_wait, "wait_for_stage", marker)
    return pins


def test_espera_dos_payloads_espera_os_produtores_sem_reescrever_o_github_env(monkeypatch, tmp_path):
    pins = _payload_pins(monkeypatch, tmp_path, steps=("prepared", "audited"))
    stage_wait.main("payloads")
    (call,) = pins.calls
    assert call["producers"] == pins.producers and 0 <= call["ceiling"] <= stage_wait.MAX_WAIT_SECONDS
    assert not pins.env.exists()


def test_teto_dos_payloads_desconta_o_tempo_desde_o_inicio_do_job(monkeypatch, tmp_path):
    pins = _payload_pins(monkeypatch, tmp_path)
    monkeypatch.setattr(stage_wait, "time", type("T", (), {"time": staticmethod(lambda: 1600.0)}))
    stage_wait.main("payloads")
    (call,) = pins.calls
    assert call["ceiling"] == stage_wait.wait_ceiling("phase-b", WINDOWS) - 600


def test_espera_dos_payloads_sem_owner_exportado_recusa_antes_de_esperar(monkeypatch, tmp_path):
    pins = _payload_pins(monkeypatch, tmp_path)
    monkeypatch.delenv("STAGE_OPEN_OWNER_SHA256")
    with pytest.raises(ValueError, match="stage_wait=payloads marker absent"):
        stage_wait.main("payloads")
    assert pins.calls == []


def test_modo_desconhecido_e_recusado(monkeypatch, tmp_path):
    pins = Pins(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="stage_wait=mode value=other"):
        stage_wait.main("other")
    assert pins.calls == [] and not pins.env.exists()


@pytest.mark.parametrize("mode", ["stage", "payloads"])
def test_os_dois_modos_ignoram_estagio_sem_primeiro_job_externo(monkeypatch, tmp_path, mode):
    pins = _payload_pins(monkeypatch, tmp_path)
    monkeypatch.setenv("PURPOSE", "api")
    stage_wait.main(mode)
    assert pins.calls == [] and not pins.env.exists()


def test_linha_de_tempo_da_espera_dos_payloads_leva_o_modo(monkeypatch, tmp_path, capsys):
    _payload_pins(monkeypatch, tmp_path)
    stage_wait.main("payloads")
    line = capsys.readouterr().out.strip().splitlines()[-1]
    assert line.startswith("stage_wait stage=phase-b mode=payloads setup_seconds=")
    assert line.endswith("x_ratelimit_limit=5000 x_ratelimit_used=12 x_ratelimit_remaining=4988")


def test_linha_de_tempo_sai_tambem_na_recusa_da_espera_dos_payloads(monkeypatch, tmp_path, capsys):
    _payload_pins(monkeypatch, tmp_path)
    def refuse(*args, **kwargs):
        raise ValueError("stage_wait=ceiling")
    monkeypatch.setattr(stage_wait, "wait_for_payloads", refuse)
    with pytest.raises(ValueError, match="stage_wait=ceiling"):
        stage_wait.main("payloads")
    assert "mode=payloads" in capsys.readouterr().out


@pytest.mark.parametrize("role", ["plan", "audit", "deploy"])
def test_credenciais_admitem_sem_resolver_payloads(monkeypatch, role):
    seen = []
    def admission(name, **options):
        seen.append((name, options))
        raise ValueError("admission stop")
    monkeypatch.setattr(lr, "admission", admission)
    with pytest.raises(ValueError, match="admission stop"):
        lr.credentials(role)
    assert seen == [(role, {"resolve_payloads": False})]
