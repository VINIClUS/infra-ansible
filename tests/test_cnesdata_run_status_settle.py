"""X11: os gates toleram o status transitorio waiting do run logo apos a aprovacao do production."""
import ast
import base64
import copy
import io
import json
import re
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import lifecycle_contract as lc
from tools.cnesdata_delivery import lifecycle_runtime, provenance, stage_wait

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools/cnesdata_delivery"
GATE = ROOT / ".github/workflows/reusable-cnesdata-application-gate.yml"
RUN_URL = "https://api.github.com/repos/VINIClUS/CnesData/actions/runs/44/attempts/2"
RUN_PATH = RUN_URL.removeprefix("https://api.github.com/")
ACEITAS = [["waiting", "waiting", "in_progress"], ["queued", "waiting", "in_progress"], ["in_progress"]]
RECUSADAS = {
    "waiting-alem-do-limite": ["waiting"],
    "queued-alem-do-limite": ["queued"],
    "completed": ["completed"],
    "queued-depois-completed": ["queued", "completed"],
}
VAZIA = {"total_count": 0, "workflow_runs": []}


class Relogio:
    def __init__(self):
        self.agora, self.dormiu = 1000.0, []

    def monotonic(self):
        return self.agora

    def sleep(self, seconds):
        self.dormiu.append(seconds)
        self.agora += seconds


def tempo_falso(relogio):
    falso = SimpleNamespace(**{n: getattr(time, n) for n in dir(time) if not n.startswith("_")})
    falso.sleep, falso.monotonic = relogio.sleep, relogio.monotonic
    return falso


class Sequencia:
    def __init__(self, api, regras):
        self.api, self.regras, self.leituras = api, regras, [0] * len(regras)

    def read(self, path, **kwargs):
        value = self.api.read(path, **kwargs)
        for indice, (chave, passos) in enumerate(self.regras):
            if chave(path):
                posicao, self.leituras[indice] = self.leituras[indice], self.leituras[indice] + 1
                value = passos[min(posicao, len(passos) - 1)](copy.deepcopy(value))
        return value


def com_status(nome):
    def aplica(run):
        run["status"] = nome
        return run
    return aplica


def passos_de(sequencia, final=None):
    passos = [com_status(nome) for nome in sequencia]
    if final:
        passos[-1] = lambda run, ultimo=passos[-1]: final(ultimo(run))
    return passos


def troca(campo, valor):
    def aplica(run):
        run[campo] = valor
        return run
    return aplica


def lista_vazia(_):
    return dict(VAZIA)


def leitura_unica(sequencia):
    leituras = []

    def read(path, **_):
        leituras.append(path)
        return {"status": sequencia[min(len(leituras) - 1, len(sequencia) - 1)]}
    return SimpleNamespace(read=read), leituras


INICIO = Relogio().agora
POLL = provenance.RUN_SETTLE_POLL_SECONDS


def status_no_tempo(relogio, aprovacao):
    return "in_progress" if relogio.agora - INICIO >= aprovacao else "waiting"


def leitura_no_tempo(relogio, aprovacao):
    leituras = []

    def read(path, **_):
        leituras.append(path)
        return {"status": status_no_tempo(relogio, aprovacao)}
    return SimpleNamespace(read=read), leituras


def test_limite_e_intervalo_da_releitura_sao_600_e_30_segundos_na_admissao_e_no_modelo():
    assert (provenance.RUN_SETTLE_SECONDS, provenance.RUN_SETTLE_POLL_SECONDS) == (600, 30)
    assert stage_wait.RUN_SETTLE_REREADS == 600 // 30 == 20


def test_host_gate_mantem_30_e_3_segundos_porque_so_le_o_run_depois_do_boot_do_keeper():
    from test_personal_platform_dispatcher import runtime
    g = runtime()
    assert (g.RUN_SETTLE_SECONDS, g.RUN_SETTLE_POLL_SECONDS) == (30, 3)


@pytest.mark.parametrize("aprovacao", [45, 330, 590])
def test_releitura_do_run_espera_a_aprovacao_do_lote_tardio_ate_600_segundos(aprovacao):
    relogio = Relogio()
    api, leituras = leitura_no_tempo(relogio, aprovacao)
    run = provenance.read_caller_run(api, RUN_PATH, sleep=relogio.sleep, clock=relogio.monotonic)
    assert run["status"] == "in_progress"
    assert relogio.dormiu == [POLL] * len(relogio.dormiu) and 0 <= sum(relogio.dormiu) - aprovacao < POLL
    assert len(leituras) == len(relogio.dormiu) + 1


def test_releitura_do_run_desiste_quando_o_lote_tardio_passa_de_600_segundos():
    relogio = Relogio()
    api, leituras = leitura_no_tempo(relogio, 610)
    run = provenance.read_caller_run(api, RUN_PATH, sleep=relogio.sleep, clock=relogio.monotonic)
    assert run["status"] == "waiting"
    assert sum(relogio.dormiu) == 600 and len(leituras) == 1 + stage_wait.RUN_SETTLE_REREADS


@pytest.mark.parametrize("sequencia", ACEITAS)
def test_releitura_do_run_devolve_a_leitura_in_progress_depois_de_waiting_ou_queued(sequencia):
    relogio = Relogio()
    api, leituras = leitura_unica(sequencia)
    run = provenance.read_caller_run(api, RUN_PATH, sleep=relogio.sleep, clock=relogio.monotonic)
    assert run["status"] == "in_progress"
    assert relogio.dormiu == [POLL] * (len(sequencia) - 1)
    assert leituras == [RUN_PATH] * len(sequencia)


@pytest.mark.parametrize("nome", ["waiting", "queued"])
def test_releitura_do_run_para_no_limite_e_devolve_a_ultima_leitura(nome):
    relogio = Relogio()
    api, leituras = leitura_unica([nome])
    run = provenance.read_caller_run(api, RUN_PATH, sleep=relogio.sleep, clock=relogio.monotonic)
    assert run["status"] == nome
    assert sum(relogio.dormiu) == provenance.RUN_SETTLE_SECONDS
    assert len(leituras) == 1 + stage_wait.RUN_SETTLE_REREADS


@pytest.mark.parametrize("nome", ["completed", "cancelled", "in_progress", "pending"])
def test_releitura_do_run_nao_espera_por_outro_status(nome):
    relogio = Relogio()
    api, leituras = leitura_unica([nome])
    assert provenance.read_caller_run(api, RUN_PATH, sleep=relogio.sleep, clock=relogio.monotonic)["status"] == nome
    assert relogio.dormiu == [] and len(leituras) == 1


@pytest.fixture
def admissao(monkeypatch):
    from test_cnesdata_application_gate import _application_caller_fixture

    def monta(role, sequencia, final=None, aprovacao=None):
        relogio = Relogio()
        monkeypatch.setattr(provenance, "time", tempo_falso(relogio))
        governance, api, *_ = _application_caller_fixture(monkeypatch, "promotion", role)
        passos = passos_de(sequencia, final)
        if aprovacao is not None:
            passos = [lambda run: com_status(status_no_tempo(relogio, aprovacao))(run)]
        api = Sequencia(api, [(lambda path: path == RUN_PATH, passos)])
        return governance, api, relogio
    return monta


@pytest.mark.parametrize("role", ["application", "plan"])
@pytest.mark.parametrize("sequencia", ACEITAS)
def test_admissao_aceita_o_run_que_sai_de_waiting_dentro_do_limite(admissao, role, sequencia):
    governance, api, relogio = admissao(role, sequencia)
    run = lifecycle_runtime.source_admission(governance, api, role, "b" * 40, 44, 2)
    assert run["status"] == "in_progress" and api.leituras == [len(sequencia)]
    assert relogio.dormiu == [POLL] * (len(sequencia) - 1)


@pytest.mark.parametrize("role", ["application", "plan"])
def test_admissao_aceita_o_run_waiting_por_45_segundos_enquanto_falta_o_segundo_lote_de_aprovacao(admissao, role):
    governance, api, relogio = admissao(role, [], aprovacao=45)
    run = lifecycle_runtime.source_admission(governance, api, role, "b" * 40, 44, 2)
    assert run["status"] == "in_progress" and sum(relogio.dormiu) == 60


@pytest.mark.parametrize("role", ["application", "plan"])
def test_admissao_recusa_quando_o_segundo_lote_de_aprovacao_passa_de_600_segundos(admissao, role):
    governance, api, relogio = admissao(role, [], aprovacao=610)
    with pytest.raises(ValueError, match="^original live manual attempt$"):
        lifecycle_runtime.source_admission(governance, api, role, "b" * 40, 44, 2)
    assert sum(relogio.dormiu) == 600 and api.leituras == [1 + stage_wait.RUN_SETTLE_REREADS]


@pytest.mark.parametrize("role", ["application", "plan"])
@pytest.mark.parametrize("caso", sorted(RECUSADAS))
def test_admissao_recusa_run_que_nunca_chega_a_in_progress_com_o_mesmo_codigo(admissao, role, caso):
    governance, api, relogio = admissao(role, RECUSADAS[caso])
    with pytest.raises(ValueError, match="^original live manual attempt$"):
        lifecycle_runtime.source_admission(governance, api, role, "b" * 40, 44, 2)
    assert sum(relogio.dormiu) <= provenance.RUN_SETTLE_SECONDS


@pytest.mark.parametrize("campo,valor", [("head_sha", "c" * 40), ("head_branch", "develop"), ("event", "push"), ("run_attempt", 3)])
def test_admissao_confere_a_identidade_na_leitura_final(admissao, campo, valor):
    governance, api, _ = admissao("plan", ["waiting", "in_progress"], final=troca(campo, valor))
    with pytest.raises(ValueError, match="^original live manual attempt$"):
        lifecycle_runtime.source_admission(governance, api, "plan", "b" * 40, 44, 2)


class Boot:
    def __init__(self, monkeypatch, tmp_path, sequencia, final=None, aprovacao=None):
        from test_cnesdata_application_gate import _governance_secret
        pin, self.product = "a" * 40, "b" * 40
        path = "VINIClUS/infra-ansible/.github/workflows/reusable-cnesdata-application-gate.yml"
        self.run = {"head_sha": self.product, "run_attempt": 2, "repository": {"full_name": c.REPOSITORY},
                    "event": "workflow_dispatch", "path": lc.APPLICATION_CALLERS["promotion"]["workflow_path"],
                    "head_branch": "main", "referenced_workflows": [{"path": path + "@" + pin, "sha": pin}]}
        gov = {"activation_enabled": True, "lifecycle_enabled": True, "application_purpose": "promotion",
               "context_kind": lc.APPLICATION_CONTEXTS["promotion"], "application_configuration": {"fixture": True},
               "application_fragment": {"fragment_version": 4}, "gate_shas": {"application": pin}}
        env = {"DELIVERY_ROLE": "application", "GITHUB_REPOSITORY": c.REPOSITORY, "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REF": "refs/heads/main", "EXPECTED_SOURCE_SHA": self.product, "GITHUB_RUN_ID": "44",
               "GITHUB_RUN_ATTEMPT": "2", "GITHUB_TOKEN": "synthetic-http-token",
               "CNESDATA_DELIVERY_GOVERNANCE": _governance_secret(gov, False)}
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        self.relogio, self.leituras, self.baixados = Relogio(), [], {}
        self.sequencia, self.final, self.aprovacao = sequencia, final, aprovacao
        monkeypatch.setattr(time, "sleep", self.relogio.sleep)
        monkeypatch.setattr(time, "monotonic", self.relogio.monotonic)
        monkeypatch.setattr(urllib.request, "urlopen", self.urlopen)
        monkeypatch.chdir(tmp_path)

    def urlopen(self, request, timeout):
        if request.full_url == RUN_URL:
            self.leituras.append(request.full_url)
            if self.aprovacao is None:
                nome = self.sequencia[min(len(self.leituras) - 1, len(self.sequencia) - 1)]
            else:
                nome = status_no_tempo(self.relogio, self.aprovacao)
            corpo = dict(self.run, status=nome)
            if self.final and nome == "in_progress":
                corpo = self.final(corpo)
        else:
            nome = request.full_url.split("/tools/cnesdata_delivery/", 1)[1].split("?", 1)[0]
            raw = ("# source " + nome + "\n").encode()
            self.baixados[nome] = raw
            corpo = {"type": "file", "size": len(raw), "encoding": "base64", "content": base64.b64encode(raw).decode()}
        return io.BytesIO(json.dumps(corpo).encode())

    def executa(self):
        workflow = yaml.safe_load(GATE.read_text())
        script = workflow["jobs"]["execute"]["steps"][0]["run"]
        fonte = script.split("<<'PYBOOT'\n", 1)[1].rsplit("\nPYBOOT", 1)[0]
        exec(compile(fonte, "application-workflow-bootstrap", "exec"), {})


@pytest.mark.parametrize("sequencia", ACEITAS)
def test_boot_do_reusable_da_aplicacao_aceita_waiting_seguido_de_in_progress(monkeypatch, tmp_path, sequencia):
    boot = Boot(monkeypatch, tmp_path, sequencia)
    boot.executa()
    assert len(boot.leituras) == len(sequencia) and boot.relogio.dormiu == [POLL] * (len(sequencia) - 1)
    assert "application_gate.py" in boot.baixados


@pytest.mark.parametrize("aprovacao", [45, 330, 590])
def test_boot_do_reusable_da_aplicacao_espera_o_segundo_lote_de_aprovacao_ate_600_segundos(
        monkeypatch, tmp_path, aprovacao):
    boot = Boot(monkeypatch, tmp_path, [], aprovacao=aprovacao)
    boot.executa()
    assert boot.relogio.dormiu == [POLL] * len(boot.relogio.dormiu)
    assert 0 <= sum(boot.relogio.dormiu) - aprovacao < POLL and len(boot.leituras) == len(boot.relogio.dormiu) + 1
    assert "application_gate.py" in boot.baixados


def test_boot_do_reusable_da_aplicacao_recusa_o_segundo_lote_de_aprovacao_depois_de_600_segundos(monkeypatch, tmp_path):
    boot = Boot(monkeypatch, tmp_path, [], aprovacao=610)
    with pytest.raises(AssertionError):
        boot.executa()
    assert not boot.baixados and sum(boot.relogio.dormiu) == 600


@pytest.mark.parametrize("caso", sorted(RECUSADAS))
def test_boot_do_reusable_da_aplicacao_recusa_run_que_nunca_chega_a_in_progress(monkeypatch, tmp_path, caso):
    boot = Boot(monkeypatch, tmp_path, RECUSADAS[caso])
    with pytest.raises(AssertionError):
        boot.executa()
    assert not boot.baixados and sum(boot.relogio.dormiu) <= provenance.RUN_SETTLE_SECONDS


def test_boot_do_reusable_da_aplicacao_usa_o_limite_e_o_intervalo_da_admissao(monkeypatch, tmp_path):
    boot = Boot(monkeypatch, tmp_path, ["waiting"])
    with pytest.raises(AssertionError):
        boot.executa()
    assert sum(boot.relogio.dormiu) == provenance.RUN_SETTLE_SECONDS
    assert boot.relogio.dormiu == [POLL] * stage_wait.RUN_SETTLE_REREADS
    assert len(boot.leituras) == 1 + stage_wait.RUN_SETTLE_REREADS


def test_boot_do_reusable_da_aplicacao_confere_a_identidade_na_leitura_final(monkeypatch, tmp_path):
    boot = Boot(monkeypatch, tmp_path, ["waiting", "in_progress"], final=troca("head_sha", "c" * 40))
    with pytest.raises(AssertionError):
        boot.executa()
    assert not boot.baixados


def host():
    from test_personal_platform_dispatcher import runtime
    return runtime()


def host_com_relogio(monkeypatch):
    g, relogio = host(), Relogio()
    monkeypatch.setattr(g, "time", tempo_falso(relogio))
    return g, relogio


@pytest.mark.parametrize("sequencia", ACEITAS)
def test_host_gate_releitura_do_run_devolve_in_progress_depois_de_waiting(sequencia):
    g, relogio = host(), Relogio()
    api, leituras = leitura_unica(sequencia)
    assert g.read_caller_run(api, RUN_PATH, sleep=relogio.sleep, clock=relogio.monotonic)["status"] == "in_progress"
    assert relogio.dormiu == [3] * (len(sequencia) - 1) and len(leituras) == len(sequencia)


def test_host_gate_releitura_do_run_para_no_limite_e_devolve_a_ultima_leitura():
    g, relogio = host(), Relogio()
    api, leituras = leitura_unica(["waiting"])
    assert g.read_caller_run(api, RUN_PATH, sleep=relogio.sleep, clock=relogio.monotonic)["status"] == "waiting"
    assert sum(relogio.dormiu) == 30 and len(leituras) == 11


def test_host_gate_live_caller_espera_a_listagem_in_progress_sair_de_zero():
    g, relogio = host(), Relogio()
    caller = {"workflow_path": ".github/workflows/promote-production.yml", "source_sha": "b" * 40}
    listagens = [dict(VAZIA), dict(VAZIA), {"total_count": 1, "workflow_runs": [{"id": 7, "run_attempt": 1}]}]
    lidas = []
    api = SimpleNamespace(read=lambda path, **_: lidas.append(path) or listagens[min(len(lidas) - 1, 2)])
    vivo = g.live_caller(caller, api, sleep=relogio.sleep, clock=relogio.monotonic)
    assert (vivo["run_id"], vivo["run_attempt"]) == (7, 1) and relogio.dormiu == [3, 3]


@pytest.mark.parametrize("listagem", [dict(VAZIA), {"total_count": 2, "workflow_runs": [{"id": 1, "run_attempt": 1}, {"id": 2, "run_attempt": 1}]}])
def test_host_gate_live_caller_recusa_listagem_sem_run_unico_apos_o_limite(listagem):
    g, relogio = host(), Relogio()
    caller = {"workflow_path": ".github/workflows/promote-production.yml", "source_sha": "b" * 40}
    api = SimpleNamespace(read=lambda path, **_: listagem)
    with pytest.raises(ValueError, match="unique live caller run"):
        g.live_caller(caller, api, sleep=relogio.sleep, clock=relogio.monotonic)
    assert sum(relogio.dormiu) == (30 if not listagem["total_count"] else 0)


CALLER_RUN = "repos/VINIClUS/CnesData/actions/runs/11/attempts/1"
CALLER_LISTA = "repos/VINIClUS/CnesData/actions/workflows/deploy.yml/runs"


def autentica(tmp_path, monkeypatch, run, lista=None):
    from test_personal_platform_dispatcher import authenticated_fixture
    g, relogio = host_com_relogio(monkeypatch)
    request, gov, api, _ = authenticated_fixture(tmp_path, monkeypatch)
    regras = [(lambda path: path == CALLER_RUN, run), (lambda path: path.startswith(CALLER_LISTA), lista or [lambda v: v])]
    api = Sequencia(api, regras)
    return lambda: g.authenticate_request(request, gov, api, g.instant("2029-12-31T23:03:00Z")), relogio


@pytest.mark.parametrize("sequencia", ACEITAS)
def test_host_gate_autentica_o_pedido_com_o_run_saindo_de_waiting(tmp_path, monkeypatch, sequencia):
    chama, relogio = autentica(tmp_path, monkeypatch, passos_de(sequencia))
    binding, _ = chama()
    assert binding["caller"]["run_id"] == 11 and relogio.dormiu == [3] * (len(sequencia) - 1)


def test_host_gate_autentica_o_pedido_com_a_listagem_in_progress_atrasada(tmp_path, monkeypatch):
    chama, relogio = autentica(tmp_path, monkeypatch, passos_de(["in_progress"]), [lista_vazia, lista_vazia, lambda v: v])
    chama()
    assert relogio.dormiu == [3, 3]


@pytest.mark.parametrize("caso", sorted(RECUSADAS))
def test_host_gate_recusa_o_pedido_com_run_que_nunca_chega_a_in_progress(tmp_path, monkeypatch, caso):
    chama, relogio = autentica(tmp_path, monkeypatch, passos_de(RECUSADAS[caso]))
    with pytest.raises(ValueError, match="manual current caller"):
        chama()
    assert sum(relogio.dormiu) <= 30


def test_host_gate_confere_a_identidade_do_run_na_leitura_final(tmp_path, monkeypatch):
    chama, _ = autentica(tmp_path, monkeypatch, passos_de(["waiting", "in_progress"], final=troca("head_sha", "c" * 40)))
    with pytest.raises(ValueError, match="live run/source/attempt"):
        chama()


CLOSED_READY_RUN = "repos/VINIClUS/CnesData/actions/runs/12/attempts/1"


def admite(monkeypatch, run):
    from test_personal_platform_dispatcher import closed_ready_fixture
    g, relogio = host_com_relogio(monkeypatch)
    _, clock, gov, api, *_ = closed_ready_fixture()
    api = Sequencia(api, [(lambda path: path == CLOSED_READY_RUN, run)])
    return lambda: g.admit_physical_action(gov["binding"], gov, api, clock), relogio


@pytest.mark.parametrize("sequencia", ACEITAS)
def test_host_gate_admite_a_acao_fisica_com_o_run_saindo_de_waiting(monkeypatch, sequencia):
    chama, relogio = admite(monkeypatch, passos_de(sequencia))
    assert chama() is not None and relogio.dormiu == [3] * (len(sequencia) - 1)


@pytest.mark.parametrize("caso", sorted(RECUSADAS))
def test_host_gate_recusa_a_acao_fisica_com_run_que_nunca_chega_a_in_progress(monkeypatch, caso):
    chama, relogio = admite(monkeypatch, passos_de(RECUSADAS[caso]))
    with pytest.raises(ValueError, match="manual current caller"):
        chama()
    assert sum(relogio.dormiu) <= 30


def test_host_gate_confere_a_identidade_do_run_da_acao_fisica_na_leitura_final(monkeypatch):
    chama, _ = admite(monkeypatch, passos_de(["waiting", "in_progress"], final=troca("head_sha", "c" * 40)))
    with pytest.raises(ValueError, match="live run/source/attempt"):
        chama()


ASSERCAO_DE_STATUS = re.compile(r'\brun\["status"\]\s*==\s*"in_progress"|verify_run\(\s*[^)]*caller=True')
LEITURA_DE_RUN = re.compile(r"/attempts/\{[^}]*\}(?!/)")


def funcoes_com_leitura_unica():
    achados = []
    for caminho in sorted(TOOLS.rglob("*.py")):
        fonte = caminho.read_text(encoding="utf-8")
        for no in ast.walk(ast.parse(fonte)):
            if not isinstance(no, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            texto = ast.get_source_segment(fonte, no)
            if LEITURA_DE_RUN.search(texto) and ASSERCAO_DE_STATUS.search(texto) and "read_caller_run(" not in texto:
                achados.append(f"{caminho.name}:{no.name}")
    return achados


def test_nenhum_caminho_de_gate_afirma_o_status_do_run_em_uma_unica_leitura():
    assert funcoes_com_leitura_unica() == []


def test_o_detector_estatico_pega_a_leitura_unica_antiga(tmp_path):
    antigo = tmp_path / "gate.py"
    antigo.write_text('def admite(api, run_id, attempt):\n    run = api.read(f"repos/x/actions/runs/{run_id}/attempts/{attempt}")\n    require(run["status"] == "in_progress", "x")\n')
    fonte = antigo.read_text()
    (funcao,) = [n for n in ast.walk(ast.parse(fonte)) if isinstance(n, ast.FunctionDef)]
    texto = ast.get_source_segment(fonte, funcao)
    assert LEITURA_DE_RUN.search(texto) and ASSERCAO_DE_STATUS.search(texto) and "read_caller_run(" not in texto


def test_o_modelo_de_leituras_conta_as_releituras_do_run_no_instante_da_aprovacao():
    esperado = stage_wait.RUN_SETTLE_REREADS * (sum(stage_wait.G_JOBS.values()) + 2)
    modelo = stage_wait.rest_model(windows={n: lo for n, (lo, _) in lc.STAGES.items()})
    assert esperado == 340 and modelo["components"]["run_settle"] == esperado


def test_espera_do_lote_tardio_antes_do_marcador_cabe_no_teto_dos_gates_de_infra():
    longest = stage_wait.PREPARATION_ALLOWANCE_SECONDS + lc.STAGE_SUM_CEILING
    assert provenance.RUN_SETTLE_SECONDS + longest <= stage_wait.MAX_WAIT_SECONDS
