"""X27: transient GitHub reads (API 5xx/network, listed-artifact 404, upload readback, host gate) retry; permanent errors do not."""
import email.message
import io
import time
import urllib.error
import urllib.request
import zipfile
from email.utils import formatdate

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import host_gate, lifecycle_contract as lc, provenance, runtime, stage_wait

RUNS = "repos/VINIClUS/CnesData/actions/runs/1"
BLOB = "https://productionresultssa1.blob.core.windows.net/controlled?signature=synthetic"


def _headers(**values):
    message = email.message.Message()
    message["Date"] = formatdate(usegmt=True)
    for key, value in values.items():
        message[key] = value
    return message


def _http(code, **headers):
    return urllib.error.HTTPError("https://x", code, "x", _headers(**headers), io.BytesIO(b""))


class Response:
    def __init__(self, body):
        self.body, self.headers = body, _headers()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, limit=None):
        return self.body


class Opener:
    def __init__(self, *steps):
        self.steps = list(steps)

    def open(self, request, timeout=None):
        step = self.steps.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step


def test_leitura_condicional_do_keeper_repete_502_transitorio_da_api(monkeypatch):
    opener = Opener(_http(502), Response(b'{"ok":true}'))
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    assert provenance.GitHub("synthetic-token").read_conditional(RUNS) == {"ok": True}


def test_poll_do_stage_wait_trata_503_da_api_como_poll_perdido():
    def read():
        raise provenance.GitHubHTTPFailure(503)

    assert stage_wait._poll(read) is None


def _archive():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(zipfile.ZipInfo("index.json", date_time=(2026, 1, 1, 0, 0, 0)), b"{}")
    return buffer.getvalue()


class Lagging:
    def __init__(self):
        self.misses, self.raw = 1, _archive()

    def read(self, path, raw=False, maximum=None):
        source = "b" * 40
        if "/runs/" in path:
            return {"id": 1, "run_attempt": 1, "head_sha": source, "event": "workflow_dispatch",
                    "repository": {"full_name": c.REPOSITORY},
                    "path": ".github/workflows/promote-production.yml"}
        if "/jobs/" in path:
            return {"run_id": 1, "run_attempt": 1, "head_sha": source, "name": "p / execute",
                    "status": "completed", "conclusion": "success",
                    "started_at": c.utc(1000), "completed_at": c.utc(1100)}
        if self.misses:
            self.misses -= 1
            raise provenance.GitHubHTTPFailure(404)
        if raw:
            return self.raw
        return {"id": 7, "digest": "sha256:" + c.sha(self.raw), "name": "lifecycle-p",
                "workflow_run": {"id": 1, "head_sha": source}, "expired": False,
                "expires_at": c.utc(9999), "created_at": c.utc(1050)}


def test_consumidor_rele_artefato_listado_que_responde_404_por_atraso(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    api = Lagging()
    reference = {"job_id": 5, "artifact_id": 7, "artifact_digest": "sha256:" + c.sha(api.raw)}
    files = provenance.lifecycle_artifact(api, reference, 1200, source="b" * 40, run_id=1, attempt=1,
                                          producer_name="p / execute", artifact_name="lifecycle-p")
    assert files == {"index.json": b"{}"}


def test_leitura_de_volta_do_artefato_cobre_o_atraso_medido_de_tres_minutos():
    assert sum(runtime.VERIFY_RETRY_DELAYS) >= 180


class _Clock:
    def mono(self):
        return time.monotonic()

    def wall(self):
        return time.time()

    def observe(self, *args):
        return None


def test_host_gate_repete_503_do_blob_do_artefato(monkeypatch):
    redirect = _http(302, Location=BLOB)
    opener = Opener(redirect, _http(503), _http(302, Location=BLOB), Response(b"zip"))
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    client = host_gate.GitHub(b"synthetic-token", _Clock())
    assert client.read("repos/VINIClUS/CnesData/actions/artifacts/456/zip", raw=True) == b"zip"


def test_leitura_da_api_desiste_depois_de_quatro_tentativas_de_5xx(monkeypatch):
    opener = Opener(*[_http(503) for _ in range(4)])
    sleeps = []
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", sleeps.append)
    try:
        provenance.GitHub("synthetic-token").read(RUNS)
    except provenance.GitHubHTTPFailure as error:
        assert error.status == 503
    else:
        raise AssertionError("expected GitHubHTTPFailure")
    assert sleeps == [2, 4, 8] and opener.steps == []


def test_leitura_da_api_repete_falha_de_rede(monkeypatch):
    opener = Opener(urllib.error.URLError("reset"), Response(b'{"ok":true}'))
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    assert provenance.GitHub("synthetic-token").read(RUNS) == {"ok": True}


def test_404_da_api_nao_e_repetido_pela_leitura(monkeypatch):
    opener = Opener(_http(404), Response(b'{"ok":true}'))
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    try:
        provenance.GitHub("synthetic-token").read(RUNS)
    except provenance.GitHubHTTPFailure as error:
        assert error.status == 404
    else:
        raise AssertionError("expected GitHubHTTPFailure")


def test_leitura_listada_desiste_do_404_depois_do_horizonte(monkeypatch):
    sleeps = []
    monkeypatch.setattr(time, "sleep", sleeps.append)

    class Missing:
        def read(self, path, raw=False):
            raise provenance.GitHubHTTPFailure(404)

    try:
        provenance.read_listed(Missing(), RUNS)
    except provenance.GitHubHTTPFailure as error:
        assert error.status == 404
    else:
        raise AssertionError("expected GitHubHTTPFailure")
    assert sleeps == list(provenance.LISTED_DELAYS) and sum(sleeps) <= 120


def test_poll_do_stage_wait_nao_engole_404_da_api():
    def read():
        raise provenance.GitHubHTTPFailure(404)

    try:
        stage_wait._poll(read)
    except provenance.GitHubHTTPFailure as error:
        assert error.status == 404
    else:
        raise AssertionError("expected GitHubHTTPFailure")


def test_host_gate_nao_repete_403_do_blob(monkeypatch):
    opener = Opener(_http(302, Location=BLOB), _http(403))
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    client = host_gate.GitHub(b"synthetic-token", _Clock())
    try:
        client.read("repos/VINIClUS/CnesData/actions/artifacts/456/zip", raw=True)
    except (urllib.error.HTTPError, ValueError):
        pass
    else:
        raise AssertionError("expected refusal")
    assert opener.steps == []


def test_host_gate_esgota_5xx_da_api_com_o_mesmo_valueerror_de_antes(monkeypatch):
    opener = Opener(*[_http(502) for _ in range(4)])
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    try:
        host_gate.GitHub(b"synthetic-token", _Clock()).read(RUNS)
    except ValueError as error:
        assert str(error) == "GitHub response"
    else:
        raise AssertionError("expected ValueError")
    assert opener.steps == []


def test_apply_e_admitido_a_200_segundos_numa_janela_de_330():
    import inspect
    from tools.cnesdata_delivery import lifecycle_runtime as lr
    source = inspect.getsource(lr)
    apply_timeout = int(source.split('output=temp / "apply.log", timeout=')[1].split(")")[0])
    stages = {"phase-b": 360, "api": 300, "static": 180, "unit": 150, "phase-c-recovery": 375,
              "phase-c-audit": 330, "final": 90}
    windows = {"stages": stages, "fixed_deadline_seconds": sum(stages.values()) + lc.FINAL_RESERVE}
    window = {"close": 1000, "input_deadline": 9000, "fixed_deadline": 1000 + windows["fixed_deadline_seconds"],
              "stage": "phase-c-audit", "admitted_at": 2000, "deadline": 2330, "decision": None, "windows": windows}
    lc.phase_capacity(window, now=2200, credential_deadline=9000, operation_seconds=apply_timeout)


def test_guarda_do_keeper_roda_entre_as_tentativas_de_leitura(monkeypatch):
    opener = Opener(_http(503), _http(503), Response(b'{"ok":true}'))
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    ticks = []
    api = provenance.GitHub("synthetic-token")
    api.between_retries = lambda: ticks.append(1)
    assert api.read_conditional(RUNS) == {"ok": True}
    assert len(ticks) == 4


def test_guarda_que_falha_entre_tentativas_interrompe_a_leitura(monkeypatch):
    opener = Opener(_http(503), Response(b'{"ok":true}'))
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    api = provenance.GitHub("synthetic-token")

    def lost():
        raise ValueError("lease safety margin")

    api.between_retries = lost
    try:
        api.read(RUNS)
    except ValueError as error:
        assert str(error) == "lease safety margin"
    else:
        raise AssertionError("expected ValueError")


def test_keeper_registra_o_tick_entre_tentativas_no_leitor_interno():
    import inspect
    from tools.cnesdata_delivery import application_gate
    source = inspect.getsource(application_gate)
    assert 'getattr(api, "_inner", api).between_retries = getattr(keeper, "retry_tick", None)' in source
    assert callable(application_gate.Keeper.retry_tick)


def test_leitura_listada_roda_a_guarda_do_keeper_registrada_no_leitor(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    ticks = []

    class Inner:
        between_retries = staticmethod(lambda: ticks.append(1))

        def __init__(self):
            self.misses = 2

        def read(self, path, raw=False):
            if self.misses:
                self.misses -= 1
                raise provenance.GitHubHTTPFailure(404)
            return {"ok": True}

    class Wrapper:
        def __init__(self, inner):
            self._inner = inner

        def read(self, path, raw=False):
            return self._inner.read(path, raw=raw)

    assert provenance.read_listed(Wrapper(Inner()), RUNS) == {"ok": True}
    assert len(ticks) == 4


def test_tick_das_tentativas_e_inerte_depois_de_liberar_o_lease():
    from types import SimpleNamespace
    from tools.cnesdata_delivery import application_gate

    def boom():
        raise ValueError("foreign/expired lease")

    application_gate.Keeper.retry_tick(SimpleNamespace(released=True, tick=boom))
    ticks = []
    application_gate.Keeper.retry_tick(SimpleNamespace(released=False, tick=lambda: ticks.append(1)))
    assert ticks == [1]


def test_keeper_marca_liberado_logo_depois_de_liberar_o_lease():
    import inspect
    from tools.cnesdata_delivery import application_gate
    source = inspect.getsource(application_gate.Keeper.finish)
    assert "self.lease.release(digest)\n            self.released = True" in source
    assert "self.released = False" in inspect.getsource(application_gate.Keeper.__init__)
