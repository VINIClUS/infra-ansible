"""X23: a listed stage-open marker whose artifact GET still answers 404 (GitHub read-after-list) is a missed poll."""
import pytest

from test_cnesdata_stage_wait import INDEX, OWN, ROOT, RUN, WINDOWS, Api, Clock
from tools.cnesdata_delivery import stage_wait
from tools.cnesdata_delivery.provenance import GitHubHTTPFailure


class Lagging:
    """Lists the marker; the first `misses` reads of its artifact path (metadata, or only the zip) answer `status`."""
    def __init__(self, inner, misses, *, status=404, zip_only=False):
        self.inner, self.misses, self.status, self.zip_only, self.raised = inner, misses, status, zip_only, 0

    def read_conditional(self, path):
        return self.inner.read_conditional(path)

    def read(self, path, raw=False):
        artifact = path.startswith(ROOT + "/artifacts/") and (path.endswith("/zip") or not self.zip_only)
        if artifact and self.raised < self.misses:
            self.raised += 1
            raise GitHubHTTPFailure(self.status)
        return self.inner.read(path, raw=raw)


def _stage(api, clock):
    return stage_wait.wait_for_stage(api, RUN, job=OWN, stage="phase-b", windows=WINDOWS, clock=clock,
                                     sleep=clock.sleep)


def test_marcador_listado_com_404_nos_metadados_e_poll_perdido_e_acha_o_marcador(capsys):
    clock = Clock()
    api = Lagging(Api(), 2)
    assert _stage(api, clock) == INDEX
    assert api.raised == 2 and clock.now == 1020 + 2 * stage_wait.POLL_SECONDS
    assert capsys.readouterr().out.count("stage_wait=marker_not_readable status=404") == 2


def test_marcador_listado_com_404_no_zip_e_poll_perdido_e_acha_o_marcador(capsys):
    clock = Clock()
    api = Lagging(Api(), 1, zip_only=True)
    assert _stage(api, clock) == INDEX
    assert api.raised == 1 and clock.now == 1020 + stage_wait.POLL_SECONDS
    assert capsys.readouterr().out.count("stage_wait=marker_not_readable status=404") == 1


def test_404_persistente_no_marcador_listado_falha_fechado_no_teto():
    clock = Clock()
    with pytest.raises(ValueError, match="stage_wait=ceiling stage=phase-b"):
        _stage(Lagging(Api(), 10**6), clock)
    ceiling = stage_wait.wait_ceiling("phase-b", WINDOWS)
    assert ceiling <= clock.now - 1020 <= ceiling + stage_wait.POLL_SECONDS


@pytest.mark.parametrize("status", (403, 410))
@pytest.mark.parametrize("zip_only", (False, True))
def test_outro_status_no_artefato_do_marcador_listado_recusa_na_hora(status, zip_only):
    clock = Clock()
    with pytest.raises(GitHubHTTPFailure):
        _stage(Lagging(Api(), 1, status=status, zip_only=zip_only), clock)
    assert clock.now == 1020


@pytest.mark.parametrize("zip_only", (False, True))
def test_5xx_isolado_no_artefato_do_marcador_listado_e_poll_perdido(zip_only):
    assert _stage(Lagging(Api(), 1, status=500, zip_only=zip_only), Clock()) is not None
