"""Host gate readiness: the candidate API needs time to boot after `compose up -d`."""

import types
import urllib.error

import pytest
from test_personal_platform_dispatcher import runtime

READY = b'{"status":"ready"}'


class Response:
    status = 200

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def read(self, _):
        return self.body


class Opener:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def open(self, *_a, **_kw):
        self.calls += 1
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(outcome, BaseException):
            raise outcome
        return Response(outcome)


class FakeTime:
    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def driver(g, ticks=None):
    config = {"port": 18081, "public_hostname": "api.example.test",
              "tunnel_health_url": "https://api.example.test/health/ready",
              "readiness_sha256": g.sha(READY)}
    watchdog = types.SimpleNamespace(tick=ticks or (lambda: None))
    return types.SimpleNamespace(config=config, watchdog=watchdog)


def patched(monkeypatch, g, outcomes):
    opener, clock = Opener(outcomes), FakeTime()
    monkeypatch.setattr(g.urllib.request, "build_opener", lambda *_: opener)
    monkeypatch.setattr(g.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(g.time, "sleep", clock.sleep)
    return opener, clock


def refused():
    return urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))


@pytest.mark.parametrize("tunnel", [False, True])
def test_prontidao_espera_a_api_candidata_subir(monkeypatch, tunnel):
    g = runtime()
    opener, clock = patched(monkeypatch, g, [refused(), refused(), READY])
    assert g.HostDriver.health(driver(g), tunnel=tunnel) == READY
    assert opener.calls == 3 and clock.slept == [g.HEALTH_RETRY_SECONDS] * 2


def test_prontidao_repete_503_not_ready_enquanto_o_sts_aquece(monkeypatch):
    g = runtime()
    busy = urllib.error.HTTPError("http://127.0.0.1:18081/health/ready", 503, "x", {}, None)
    opener, _ = patched(monkeypatch, g, [busy, READY])
    assert g.HostDriver.health(driver(g)) == READY and opener.calls == 2


def test_prontidao_desiste_no_teto_e_sobe_o_ultimo_erro(monkeypatch):
    g = runtime()
    opener, clock = patched(monkeypatch, g, [refused()])
    with pytest.raises(urllib.error.URLError):
        g.HostDriver.health(driver(g))
    assert sum(clock.slept) <= g.HEALTH_POLL_SECONDS
    assert opener.calls == g.HEALTH_POLL_SECONDS // g.HEALTH_RETRY_SECONDS + 1


def test_prontidao_com_corpo_errado_falha_no_teto(monkeypatch):
    g = runtime()
    patched(monkeypatch, g, [b'{"status":"other"}'])
    with pytest.raises(ValueError, match="readiness readback"):
        g.HostDriver.health(driver(g))


def test_janela_vencida_nao_e_engolida_pela_espera(monkeypatch):
    g = runtime()
    opener, _ = patched(monkeypatch, g, [refused(), READY])
    calls = []

    def tick():
        calls.append(1)
        if len(calls) > 1:
            raise ValueError("window expired")

    with pytest.raises(ValueError, match="window expired"):
        g.HostDriver.health(driver(g, tick))
    assert opener.calls == 1
