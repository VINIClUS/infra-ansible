"""X15: listagens do run em andamento com total_count transitoriamente diferente da página."""
import pytest

import test_cnesdata_application_gate as ag_tests
import test_cnesdata_payload_wait as pw
import test_cnesdata_plan_inputs as pi
import test_cnesdata_plan_inputs_wait as piw
import test_cnesdata_stage_wait as sw
from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import lifecycle_runtime as lr
from tools.cnesdata_delivery import stage_wait

HOST_ROOT = f"repos/{c.REPOSITORY}/actions/runs/44"
HOST_ARTIFACTS = HOST_ROOT + "/artifacts?per_page=100&page=1"
PLAN_ARTIFACTS = f"repos/{c.REPOSITORY}/actions/runs/{pi.RUN}/artifacts?per_page=100&page=1"
KEEPER_JOBS = f"repos/{c.REPOSITORY}/actions/runs/4242/attempts/1/jobs?per_page=100&page=1"


class Unsettled:
    """Fake GitHub: as primeiras `times` leituras de `path` trazem total_count + 1 (ou `total`)."""
    def __init__(self, inner, path, times, total=None):
        self.inner, self.path, self.times, self.total, self.listings = inner, path, times, total, 0

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def _shift(self, path, value):
        if path != self.path:
            return value
        self.listings += 1
        if self.listings > self.times:
            return value
        return value | {"total_count": value["total_count"] + 1 if self.total is None else self.total}

    def read(self, path, *args, **kwargs):
        return self._shift(path, self.inner.read(path, *args, **kwargs))

    def read_conditional(self, path, *args, **kwargs):
        return self._shift(path, self.inner.read_conditional(path, *args, **kwargs))


@pytest.fixture
def pauses(monkeypatch):
    found = []
    monkeypatch.setattr(stage_wait, "_pause", found.append, raising=False)
    return found


def _own_job(wrap, monkeypatch):
    return stage_wait.own_job(wrap(sw.Api()), sw.RUN, "GitHub Actions 9") == sw.OWN


def _plan_inputs(wrap, monkeypatch):
    s3, api = pi.FakeS3(), pi.FakeApi()
    pi._published(s3, api)
    return pi._read(s3, wrap(api)) == pi.INPUTS


def _payload_references(wrap, monkeypatch):
    found = lr.payload_references(wrap(pw.Plain(([pw.DONE], [pw.ARTIFACT]))), pw.RUN, {"plan": {"step": "prepared"}},
                                  {"plan": pw.PRODUCER})
    return found == {"plan": {"job_id": 77, "artifact_id": 9, "artifact_digest": pw.ARTIFACT["digest"]}}


def _job_artifact(wrap, monkeypatch):
    from tools.cnesdata_delivery import application_gate as ag
    from tools.cnesdata_delivery import provenance
    monkeypatch.setattr(provenance, "lifecycle_artifact", lambda *args, **kwargs: {"index.json": b"{}"})
    owner = {"source_sha": "b" * 40, "run_id": 4242, "run_attempt": 1}
    api = wrap(pw.Plain(([pw.DONE], [pw.ARTIFACT])))
    reference, _, _ = ag._job_artifact(api, pw.RUN, owner, pw.DONE, kind="payload", name="lifecycle-prepared",
                                       guard=stage_wait.NoReservation(), now=2000)
    return reference["artifact_id"] == 9


def _host_handoff(wrap, monkeypatch):
    from tools.cnesdata_delivery import application_gate as ag
    world = ag_tests._HostWorld()
    return ag.authenticate_host_handoff(wrap(world), dict(ag_tests.HOST_OWNER), guard=ag_tests._NoGuard()) == world.raw


SITES = {
    "own_job": (_own_job, sw.JOBS, "complete own job inventory"),
    "plan_inputs_publication": (_plan_inputs, PLAN_ARTIFACTS, "plan_inputs=publication_inventory"),
    "payload_references_artifacts": (_payload_references, pw.ARTIFACTS, "complete payload publication inventory"),
    "same_run_job": (_payload_references, pw.JOBS, "complete payload publication inventory"),
    "job_artifact": (_job_artifact, pw.ARTIFACTS, "complete payload publication inventory"),
    "host_job": (_host_handoff, HOST_ROOT + "/attempts/1/jobs?per_page=100&page=1", "host handoff job inventory"),
    "host_handoff_archive": (_host_handoff, HOST_ARTIFACTS, "host handoff artifact inventory"),
}


def _wrapper(path, times, total=None):
    made = []

    def wrap(inner):
        made.append(Unsettled(inner, path, times, total))
        return made[-1]
    return wrap, made


@pytest.mark.parametrize("site", sorted(SITES))
def test_leitura_unica_rele_listagem_ainda_nao_fechada_e_segue(site, pauses, monkeypatch):
    call, path, _ = SITES[site]
    wrap, made = _wrapper(path, 1)
    assert call(wrap, monkeypatch)
    assert made[0].listings == 2 and pauses == [stage_wait.SETTLE_PAUSE_SECONDS]


@pytest.mark.parametrize("site", sorted(SITES))
def test_leitura_unica_recusa_listagem_que_nunca_fecha_depois_das_releituras(site, pauses, monkeypatch):
    call, path, message = SITES[site]
    wrap, made = _wrapper(path, 99)
    with pytest.raises(ValueError, match=message):
        call(wrap, monkeypatch)
    assert made[0].listings == 5 and pauses == [2] * 4


@pytest.mark.parametrize("site", sorted(SITES))
def test_leitura_unica_recusa_de_imediato_listagem_acima_de_uma_pagina(site, pauses, monkeypatch):
    call, path, message = SITES[site]
    wrap, made = _wrapper(path, 99, total=101)
    with pytest.raises(ValueError, match=message):
        call(wrap, monkeypatch)
    assert made[0].listings == 1 and pauses == []


def test_releitura_do_handoff_reserva_o_guard_antes_de_cada_leitura(pauses):
    from tools.cnesdata_delivery import application_gate as ag
    world = ag_tests._HostWorld()
    path = HOST_ARTIFACTS
    guard = ag_tests._NoGuard(world.log)
    assert ag.authenticate_host_handoff(Unsettled(world, path, 1), dict(ag_tests.HOST_OWNER), guard=guard) == world.raw
    reads = [index for index, entry in enumerate(world.log) if entry == ("read", path)]
    assert len(reads) == 2 and all(world.log[index - 1] == ("check", 20) and world.log[index + 1] == ("check", 0)
                                   for index in reads)


def test_espera_do_marcador_sonda_de_novo_quando_a_listagem_ainda_nao_fechou():
    api, clock = Unsettled(sw.Api(), sw.ARTIFACTS, 1), sw.Clock()
    assert sw._wait(api, clock=clock) == sw.INDEX
    assert api.listings == 2 and clock.now == 1020 + stage_wait.POLL_SECONDS


def test_espera_do_marcador_recusa_de_imediato_listagem_acima_de_uma_pagina():
    api, clock = Unsettled(sw.Api(), sw.ARTIFACTS, 99, total=101), sw.Clock()
    with pytest.raises(ValueError, match="complete stage-open inventory"):
        sw._wait(api, clock=clock)
    assert api.listings == 1 and clock.now == 1020


def test_espera_de_payloads_rele_a_listagem_de_artefatos_ainda_nao_fechada(pauses):
    api, clock = Unsettled(pw.Rounds(([pw.DONE], [pw.ARTIFACT])), pw.ARTIFACTS, 1), pw.Clock()
    pw._wait(api, clock)
    assert api.listings == 2 and pauses == [stage_wait.SETTLE_PAUSE_SECONDS] and clock.now == 1000


def test_espera_de_payloads_recusa_de_imediato_listagem_acima_de_uma_pagina():
    api, clock = Unsettled(pw.Rounds(([pw.DONE], [pw.ARTIFACT])), pw.ARTIFACTS, 99, total=101), pw.Clock()
    with pytest.raises(ValueError, match="complete payload publication inventory"):
        pw._wait(api, clock)
    assert api.listings == 1 and clock.now == 1000


def test_espera_de_payloads_rele_a_listagem_de_jobs_ainda_nao_fechada(pauses):
    api, clock = Unsettled(pw.Rounds(([pw.DONE], [pw.ARTIFACT])), pw.JOBS, 1), pw.Clock()
    pw._wait(api, clock)
    assert api.listings == 2 and pauses == [stage_wait.SETTLE_PAUSE_SECONDS] and clock.now == 1000


def test_espera_operacional_do_keeper_rele_a_listagem_de_jobs_ainda_nao_fechada(monkeypatch, pauses):
    gate, keeper, _ = piw._gate(monkeypatch)
    clock = piw.Clock()
    api = Unsettled(piw.Jobs([[piw.PROBE_DONE, piw.CONSUMER_RUNNING]]), KEEPER_JOBS, 1)
    piw._wait(gate, keeper, api, clock)
    assert api.listings == 2 and pauses == [stage_wait.SETTLE_PAUSE_SECONDS] and clock.sleeps == []
