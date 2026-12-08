"""X19: a transient transport failure of a credential-free poll is a missed poll, never a refusal."""
import socket
import urllib.error

import pytest

from test_cnesdata_payload_wait import ARTIFACT, DONE, PRODUCER, Rounds
from test_cnesdata_payload_wait import Clock as PayloadClock
from test_cnesdata_stage_wait import INDEX, OWN, RUN, WINDOWS, Api, Clock
from tools.cnesdata_delivery import stage_wait
from tools.cnesdata_delivery.provenance import GitHubHTTPFailure


def _dns():
    return urllib.error.URLError(socket.gaierror(-5, "No address associated with hostname"))


TRANSIENT = (_dns, lambda: TimeoutError("timed out"), lambda: ConnectionResetError(104, "reset"))


class Failing:
    """Wraps a double: the first `failures` conditional reads raise the given error, then reads pass through."""
    def __init__(self, inner, failures, error):
        self.inner, self.failures, self.error, self.raised = inner, failures, error, 0

    def read(self, path, raw=False):
        return self.inner.read(path, raw=raw)

    def read_conditional(self, path):
        if self.raised < self.failures:
            self.raised += 1
            raise self.error()
        return self.inner.read_conditional(path)


def _stage(api, clock):
    return stage_wait.wait_for_stage(api, RUN, job=OWN, stage="phase-b", windows=WINDOWS, clock=clock,
                                     sleep=clock.sleep)


@pytest.mark.parametrize("error", TRANSIENT)
def test_espera_do_marcador_tolera_falha_de_rede_transitoria_e_acha_o_marcador(error, capsys):
    clock = Clock()
    api = Failing(Api(), 2, error)
    assert _stage(api, clock) == INDEX
    assert api.raised == 2 and clock.now == 1020 + 2 * stage_wait.POLL_SECONDS
    assert capsys.readouterr().out.count("stage_wait=transient_network kind=") == 2


@pytest.mark.parametrize("error", TRANSIENT)
def test_espera_dos_payloads_tolera_falha_de_rede_transitoria_e_conclui(error):
    clock = PayloadClock()
    api = Failing(Rounds(([DONE], [ARTIFACT])), 1, error)
    stage_wait.wait_for_payloads(api, RUN, producers=[PRODUCER], ceiling=300, clock=clock, sleep=clock.sleep)
    assert api.raised == 1 and clock.now == 1000 + stage_wait.POLL_SECONDS


def test_falha_de_rede_persistente_no_marcador_falha_fechado_no_teto():
    clock = Clock()
    with pytest.raises(ValueError, match="stage_wait=ceiling stage=phase-b"):
        _stage(Failing(Api(), 10**6, _dns), clock)
    ceiling = stage_wait.wait_ceiling("phase-b", WINDOWS)
    assert ceiling <= clock.now - 1020 <= ceiling + stage_wait.POLL_SECONDS


def test_falha_de_rede_persistente_nos_payloads_falha_fechado_no_teto():
    clock = PayloadClock()
    with pytest.raises(ValueError, match="stage_wait=ceiling payloads seconds=300"):
        stage_wait.wait_for_payloads(Failing(Rounds(([DONE], [ARTIFACT])), 10**6, _dns), RUN, producers=[PRODUCER],
                                     ceiling=300, clock=clock, sleep=clock.sleep)


@pytest.mark.parametrize("error", (lambda: GitHubHTTPFailure(404),
                                   lambda: urllib.error.HTTPError("https://api.github.com/x", 502, "bad", {}, None),
                                   lambda: ValueError("stage-open marker metadata")))
def test_status_http_permanente_e_recusa_nao_sao_transitorios_e_recusam_na_hora(error):
    clock = Clock()
    with pytest.raises((GitHubHTTPFailure, urllib.error.HTTPError, ValueError)):
        _stage(Failing(Api(), 1, error), clock)
    assert clock.now == 1020


@pytest.mark.parametrize("error", (lambda: GitHubHTTPFailure(500),
                                   lambda: ValueError("hard SDK/DNS deadline; recovery_required")))
def test_5xx_da_api_e_prazo_duro_sao_poll_perdido_e_falham_fechado_no_teto(error):
    clock = Clock()
    with pytest.raises(ValueError, match="stage_wait=ceiling stage=phase-b"):
        _stage(Failing(Api(), 10**6, error), clock)


@pytest.mark.parametrize("error", (lambda: GitHubHTTPFailure(503),
                                   lambda: ValueError("hard SDK/DNS deadline; recovery_required")))
def test_5xx_da_api_e_prazo_duro_isolados_nao_derrubam_a_espera(error):
    assert _stage(Failing(Api(), 1, error), Clock()) is not None
