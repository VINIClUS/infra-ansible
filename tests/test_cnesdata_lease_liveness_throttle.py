"""X15: liveness-only lease reads at most every 15 s per process (owner decision 2026-12-03)."""
import copy

import pytest

from tools.cnesdata_delivery import contract as c
from tools.cnesdata_delivery import coordination_lease as cl
from tools.cnesdata_delivery import lifecycle_contract as lc

BINDING = {"repository": c.REPOSITORY, "run_id": 41, "run_attempt": 1, "session_sha256": "a" * 64,
           "source_sha": "b" * 40, "release_sha256": "c" * 64, "lifecycle_version": 1}


class Store:
    def __init__(self):
        self.value, self.etag, self.writes, self.gets = None, None, 0, 0

    def get(self):
        self.gets += 1
        return copy.deepcopy(self.value), self.etag

    def put(self, value, etag):
        if etag != self.etag:
            raise ValueError("CAS conflict")
        self.writes += 1
        self.etag = str(self.writes)
        self.value = copy.deepcopy(value)
        return self.etag


class Time:
    def __init__(self, now):
        self.now = now

    def time(self):
        return self.now[0]

    def monotonic(self):
        return self.now[0]

    def sleep(self, seconds):
        self.now[0] += seconds


class Child:
    """Fake process group: alive until `end`; `hook(now)` runs on every poll."""
    def __init__(self, now, end, hook=None):
        self.now, self.end, self.hook = now, end, hook
        self.pid, self.returncode, self.terminated = 4242, None, False

    def poll(self):
        if self.hook:
            self.hook(self.now[0])
        if self.terminated or self.now[0] >= self.end:
            self.returncode = 0
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    @property
    def gone(self):
        return self.terminated or self.now[0] >= self.end


def held(now):
    store = Store()
    lease = cl.Lease(store, dict(BINDING), clock=lambda: now[0], monotonic=lambda: now[0], token="private-owner").acquire()
    return store, lease


def run_child(monkeypatch, tmp_path, seconds, hook=None):
    now = [1000.0]
    store, lease = held(now)
    child = Child(now, now[0] + seconds, hook)
    monkeypatch.setattr(cl, "time", Time(now))
    monkeypatch.setattr(cl.subprocess, "Popen", lambda *args, **kwargs: child)
    monkeypatch.setattr(cl.Watchdog, "_empty", staticmethod(lambda pid: child.gone))
    monkeypatch.setattr(cl.Watchdog, "_terminate", classmethod(lambda cls, process: setattr(process, "terminated", True)))
    watchdog = cl.Watchdog(lease, fixed_deadline=now[0] + 4000, credential_deadline=now[0] + 4000, monotonic=lambda: now[0])
    store.gets = 0
    return now, store, lease, child, lambda: watchdog.run(["child"], cwd=tmp_path, env={}, output=tmp_path / "child.log")


def test_watchdog_de_900_s_le_o_lease_no_maximo_a_cada_15_s_alem_das_renovacoes(monkeypatch, tmp_path):
    now, store, lease, child, run = run_child(monkeypatch, tmp_path, 900)
    result = run()
    assert result["child_exit_code"] == 0 and result["process_group_empty"] is True
    renewals = len(lease.renewals)
    assert renewals == 900 // 39 and store.writes == 1 + renewals
    assert store.gets <= 900 // 15 + 2 * renewals + 5, store.gets


def test_watchdog_detecta_lease_alheio_em_ate_15_s_e_encerra_o_filho(monkeypatch, tmp_path):
    stolen = []

    def steal(moment):
        if moment >= 1100 and not stolen:
            store.value["owner"] = "thief"
            stolen.append(moment)
    now, store, lease, child, run = run_child(monkeypatch, tmp_path, 900, steal)
    with pytest.raises(ValueError, match="foreign/expired lease"):
        run()
    assert child.terminated and 0 <= now[0] - stolen[0] <= cl.LIVENESS_READ_SECONDS + 0.25
    assert store.value["status"] == "held" and store.value["owner"] == "thief"


def test_guard_do_dono_le_o_lease_no_maximo_a_cada_15_s_e_mantem_os_prazos_locais():
    now = [1000.0]
    store, lease = held(now)
    store.gets = 0
    for _ in range(100):
        assert lease.alive()["lifecycle_version"] == 1
        now[0] += 0.6
    assert store.gets <= 60 // 15 + 1, store.gets
    lease.deadline = now[0] + 157
    with pytest.raises(ValueError, match="lease safety margin"):
        lease.alive()
    assert store.gets <= 60 // 15 + 1


def test_check_do_dono_continua_lendo_fresco_a_cada_chamada():
    now = [1000.0]
    store, lease = held(now)
    store.gets = 0
    for _ in range(10):
        lease.check()
        now[0] += 0.5
    assert store.gets == 10
    store.value["lifecycle_version"] = 2
    with pytest.raises(ValueError, match="foreign/expired lease"):
        lease.check()


def test_cache_so_vale_para_o_etag_atual_do_lease():
    now = [1000.0]
    store, lease = held(now)
    value, etag = store.get()
    lease.etag = store.put(value | {"lifecycle": {"sequence": 1}}, etag)
    store.gets = 0
    assert lease.alive()["lifecycle"] == {"sequence": 1} and store.gets == 1


def test_valor_em_cache_e_copia_e_checkpoint_renovacao_contam_como_leitura_fresca(monkeypatch):
    now = [1000.0]
    store, lease = held(now)
    store.gets = 0
    lease.alive()["owner"] = "mutated"
    assert lease.alive()["owner"] == "private-owner" and store.gets == 0
    now[0] += 40
    lease.renew()
    renewed = store.gets
    assert renewed == 2 and lease.alive()["expires_at"] == store.value["expires_at"] and store.gets == renewed
    lifecycle = {"sequence": 0}
    monkeypatch.setattr(lc, "checkpoint_transition", lambda before, after: None)
    lease.checkpoint(lifecycle)
    assert store.gets == renewed + 2 and lease.alive()["lifecycle"] == lifecycle and store.gets == renewed + 2


@pytest.mark.parametrize("write", ["renew", "checkpoint", "release"])
def test_escritas_leem_fresco_e_fazem_cas_mesmo_com_cache_valido(write):
    now = [1000.0]
    store, lease = held(now)
    lease.alive()
    store.value["owner"] = "thief"
    store.gets = 0
    action = {"renew": lease.renew, "checkpoint": lambda: lease.checkpoint({"sequence": 0}),
              "release": lambda: lease.release("d" * 64)}[write]
    with pytest.raises(ValueError, match="foreign/expired lease"):
        action()
    assert store.gets == 1 and store.writes == 1


def test_lease_liberado_falha_na_verificacao_seguinte_sem_esperar_15_s():
    now = [1000.0]
    store, lease = held(now)
    lease.release("d" * 64)
    gets = store.gets
    with pytest.raises(ValueError, match="foreign/expired lease"):
        lease.alive()
    assert store.gets == gets


def test_visao_delegada_le_no_maximo_a_cada_15_s_e_detecta_troca_de_dono_em_ate_15_s():
    now = [1000.0]
    store, keeper = held(now)
    view = lc.DelegatedLeaseView(store, lc.owner_binding(store.value), clock=lambda: now[0], monotonic=lambda: now[0])
    store.gets = 0
    for _ in range(100):
        assert view.alive()["generation"] == 1
        now[0] += 0.6
    assert store.gets <= 60 // 15 + 1, store.gets
    store.value["run_attempt"] = 2
    changed = now[0]
    while now[0] - changed <= cl.LIVENESS_READ_SECONDS:
        try:
            view.alive()
        except ValueError as error:
            assert "owner" in str(error)
            break
        now[0] += 0.6
    else:
        pytest.fail("delegated owner change not detected within 15 s")
    with pytest.raises(ValueError, match="previously uncertain"):
        view.alive()


def test_check_da_visao_delegada_continua_lendo_fresco():
    now = [1000.0]
    store, keeper = held(now)
    view = lc.DelegatedLeaseView(store, lc.owner_binding(store.value), clock=lambda: now[0], monotonic=lambda: now[0])
    view.alive()
    store.gets = 0
    view.check()
    store.value["run_attempt"] = 2
    with pytest.raises(ValueError, match="owner"):
        view.check()
    assert store.gets == 2


def test_visao_delegada_reavalia_a_expiracao_local_a_cada_verificacao():
    now = [1000.0]
    store, keeper = held(now)
    view = lc.DelegatedLeaseView(store, lc.owner_binding(store.value), clock=lambda: now[0], monotonic=lambda: now[0])
    view.alive()
    gets = store.gets
    now[0] = store.value["expires_at"] - 157
    with pytest.raises(ValueError, match="delegated owner expiry"):
        view.alive()
    assert store.gets <= gets + 1


def _delegated_guard(monkeypatch):
    from tools.cnesdata_delivery.lifecycle_runtime import LifecycleWatchdog
    now = [1000.0]
    store, keeper = held(now)
    window = {"sequence": 0}
    store.value["lifecycle"] = window
    view = lc.DelegatedLeaseView(store, lc.owner_binding(store.value), clock=lambda: now[0], monotonic=lambda: now[0])
    guard = LifecycleWatchdog(view, window, now[0] + 3600, clock=lambda: now[0], monotonic=lambda: now[0])
    monkeypatch.setattr(lc, "phase_capacity", lambda *args, **kwargs: None)
    store.gets = 0
    return now, store, guard


def test_rajada_de_400_itens_do_plan_deploy_le_o_lease_no_maximo_ceil_90_15_mais_1_vezes(monkeypatch):
    now, store, guard = _delegated_guard(monkeypatch)
    for _ in range(400):
        guard.check(20)
        guard.check()
        now[0] += 0.2
    assert now[0] - 1000 < 90 and store.gets <= -(-90 // 15) + 1, store.gets


def test_rajada_de_400_itens_do_plan_deploy_detecta_lease_alheio_em_ate_15_s(monkeypatch):
    now, store, guard = _delegated_guard(monkeypatch)
    changed = None
    with pytest.raises(ValueError, match="delegated owner changed/released"):
        for item in range(400):
            if item == 200:
                store.value["owner"], changed = "thief", now[0]
            guard.check(20)
            guard.check()
            now[0] += 0.2
    assert changed is not None and now[0] - changed <= cl.LIVENESS_READ_SECONDS, now[0] - changed


def test_keeper_loop_le_o_lease_no_maximo_a_cada_15_s_alem_das_renovacoes():
    from test_cnesdata_application_gate import _prepare_stage_keeper
    from tools.cnesdata_delivery import application_gate as ag
    keeper, store = _prepare_stage_keeper()
    now = [keeper.lease.monotonic()]
    keeper.clock = keeper.lease.clock = keeper.monotonic = keeper.lease.monotonic = lambda: now[0]
    keeper.lease.check()
    keeper.last_renewed, started = now[0], now[0]
    gets, original = [], store.get
    store.get = lambda: gets.append(now[0]) or original()
    renewals = len(keeper.lease.renewals)

    class Done(Exception):
        pass

    def sleep(seconds):
        now[0] += seconds
        if now[0] - started >= 900:
            raise Done()
    with pytest.raises(Done):
        ag.keeper_loop(keeper, next_event=lambda window: None, handlers=dict.fromkeys(ag.KEEPER_EVENTS),
                       terminal=None, poll=5, sleep=sleep)
    renewed = len(keeper.lease.renewals) - renewals
    assert renewed == 900 // 30 - 1 and len(gets) <= 900 // 15 + 2 * renewed + 2, len(gets)


def test_rajada_de_400_itens_na_guarda_do_keeper_le_o_lease_no_maximo_a_cada_15_s_alem_das_renovacoes():
    from test_cnesdata_application_gate import _prepare_stage_keeper
    from tools.cnesdata_delivery.application_gate import KeeperGuard
    keeper, store = _prepare_stage_keeper()
    now = [keeper.lease.monotonic()]
    keeper.clock = keeper.lease.clock = keeper.monotonic = keeper.lease.monotonic = lambda: now[0]
    keeper.lease.check()
    keeper.last_renewed = now[0]
    gets, original = [], store.get
    store.get = lambda: gets.append(now[0]) or original()
    guard, renewals = KeeperGuard(keeper), len(keeper.lease.renewals)
    for _ in range(400):
        guard.check(20)
        guard.check()
        now[0] += 0.2
    renewed = len(keeper.lease.renewals) - renewals
    assert renewed == 2 and len(gets) <= -(-90 // 15) + 1 + 2 * renewed, gets


def test_rajada_de_400_leituras_de_modo_compara_o_checkpoint_lendo_o_lease_no_maximo_a_cada_15_s():
    from types import SimpleNamespace

    from test_cnesdata_application_gate import _prepare_stage_keeper
    from tools.cnesdata_delivery.mode_broker import ModeReadback
    keeper, store = _prepare_stage_keeper()
    now = [keeper.lease.monotonic()]
    keeper.clock = keeper.lease.clock = keeper.monotonic = keeper.lease.monotonic = lambda: now[0]
    held_sha = keeper.lease.check()["lifecycle"]["checkpoint_sha256"]
    gets, original = [], store.get
    store.get = lambda: gets.append(now[0]) or original()
    readback = SimpleNamespace(keeper=keeper, _request={"checkpoint_sha256": held_sha})
    for _ in range(400):
        ModeReadback._checkpoint(readback)
        ModeReadback._checkpoint(readback)
        now[0] += 0.2
    assert len(gets) <= -(-90 // 15) + 1, len(gets)
    readback._request = {"checkpoint_sha256": "0" * 64}
    with pytest.raises(ValueError, match="mode readback original checkpoint"):
        ModeReadback._checkpoint(readback)
