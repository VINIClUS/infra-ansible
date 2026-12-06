"""Entradas -m dos gates: a cópia __main__ só despacha para o módulo do pacote, como a produção executa."""
import contextlib
import importlib
import re
import runpy
import sys
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "tools.cnesdata_delivery."
ENTRIES = {
    "application_gate": ("application_gate", ()),
    "apply_gate": ("runtime", ("deploy",)),
    "audit_gate": ("runtime", ("audit",)),
    "plan_gate": ("runtime", ("plan",)),
    "signing_gate": ("signing_gate", ()),
    "stage_wait": ("stage_wait", ()),
    "producers.assembler": ("producers.assembler", ()),
    "producers.baseline_commitments": ("producers.baseline_commitments", ([],)),
    "producers.observer": ("producers.observer", ()),
}


def _run_as_main(name):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        runpy.run_module(PACKAGE + name, run_name="__main__")


def test_entradas_m_dos_workflows_sao_exatamente_as_cobertas():
    found = set()
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        found |= set(re.findall(r"python3? -m tools\.cnesdata_delivery\.([\w.]+)", path.read_text()))
    assert found == set(ENTRIES)


@pytest.mark.parametrize("entry", sorted(ENTRIES))
def test_entrada_m_executa_o_main_do_modulo_do_pacote(monkeypatch, entry):
    module, expected = ENTRIES[entry]
    target = importlib.import_module(PACKAGE + module)
    calls = []
    monkeypatch.setattr(target, "main", lambda *args: calls.append(args) or 0)
    monkeypatch.setattr(sys, "argv", [entry])
    for name in ("PURPOSE", "BASELINE_OUT"):
        monkeypatch.delenv(name, raising=False)
    with contextlib.suppress(SystemExit, KeyError):
        _run_as_main(entry)
    assert calls == [expected]


class _Accepted(Exception):
    pass


def test_keeper_da_entrada_m_do_application_gate_e_aceito_pelo_keeperguard_do_pacote(monkeypatch):
    from tools.cnesdata_delivery import application_gate as ag, lifecycle_runtime as lr

    def admission(role):
        running = sys._getframe(1).f_globals
        keeper = running["Keeper"](None, {"lifecycle_version": 1}, None, api=None, governance=None)
        ag.KeeperGuard(keeper)
        raise _Accepted(running["__name__"])
    monkeypatch.setattr(lr, "admission", admission)
    monkeypatch.setattr(sys, "argv", ["application_gate", "execute"])
    with pytest.raises(_Accepted, match=r"^tools\.cnesdata_delivery\.application_gate$"):
        _run_as_main("application_gate")


def _main_execute(monkeypatch, admitted):
    from tools.cnesdata_delivery import application_gate as ag, lifecycle_runtime as lr, session_owner
    monkeypatch.setattr(lr, "admission", lambda role: admitted)
    monkeypatch.setattr(ag, "verify_source_closure", lambda governance, api: None)
    monkeypatch.setattr(session_owner, "application_fragment", lambda governance, now: None)
    monkeypatch.setattr(sys, "argv", ["application_gate", "execute"])


def _admitted_lease(keeper, store, historical, carrier, windows):
    from tools.cnesdata_delivery import contract as c, lifecycle_contract as lc
    keeper.predecessor = {"lease": store.get()[0], "checkpoint": historical, "raw": c.canonical(historical)}
    keeper.lease.previous_success = lambda previous: True
    keeper.lease.acquire()
    now = int(keeper.clock())
    keeper.lease.checkpoint({"sequence": 0, "preparation_deadline": now + 900, "close": None, "fixed_deadline": None,
                             "input_deadline": None, "stage": "application-prepare", "admitted_at": now, "deadline": now + 900,
                             "decision": None, "checkpoint_sha256": c.sha(keeper.predecessor["raw"]), "predecessor_sha256": "a" * 64,
                             "windows": windows, **lc.application_identity(keeper.lease.binding)})
    keeper.last_renewed = keeper.monotonic()
    keeper.phase_a_originals = carrier
    keeper.predecessor_reference = carrier["origin"]
    return lc.owner_binding(keeper.lease.check())


def test_ensaio_main_execute_pela_entrada_m_publica_inputs_do_plano_e_marcador_do_estagio_com_o_keeper_real(monkeypatch):
    from test_cnesdata_application_gate import MINIMUM_WINDOWS, _execute_case, _MemoryStore, _phase_a_carrier_case, _Stop
    from test_cnesdata_plan_inputs_wiring import _static_args, _vec
    from tools.cnesdata_delivery import application_gate as ag, contract as c, lifecycle_contract as lc, lifecycle_runtime as lr
    from tools.cnesdata_delivery import plan_inputs, runtime, stage_wait
    real_keeper = ag.Keeper
    _, admitted, calls, world = _execute_case(monkeypatch)
    monkeypatch.setattr(ag, "Keeper", real_keeper)
    governance, run = admitted[0], admitted[4]
    vector, job = _vec(), "observer-bootstrap-plan / execute"
    governance.update(evidence_bucket="evidence", evidence_prefix="cnesdata/prod/evidence/", gate_shas={"application": "a" * 40},
                      product_inputs={k: v for k, v in vector["base"].items() if k not in plan_inputs.PHASE_A_KEYS},
                      lifecycle_steps={plan_inputs.BOOTSTRAP_PLAN: {"role": "plan", "purpose": "application-prepare",
                                                                   "direction": "advance", "mode": "observer-bootstrap", "job_name": job}})
    historical = {"state_after": {"lineage": "original-lineage", "serial": 1, "state_sha256": "a" * 64}, "state_object": {}}
    store = _MemoryStore()
    store.put({"status": "released", "checkpoint_sha256": c.sha(c.canonical(historical)), "run_id": 1}, None)
    monkeypatch.setattr(lr, "S3LeaseStore", lambda aws: store)
    carrier = _phase_a_carrier_case()[0]
    acquired = []
    monkeypatch.setattr(real_keeper, "acquire", lambda self, **kwargs: acquired.append(self) or _admitted_lease(
        self, store, historical, carrier, MINIMUM_WINDOWS))
    objects, uploads, guards = {}, [], []
    world.aws.put = lambda bucket, key, raw: objects.__setitem__((bucket, key), raw)
    world.aws.get = lambda bucket, key, maximum=None: (objects[(bucket, key)], {})
    started = c.utc(int(world.now) - 30)
    jobs = {"total_count": 1, "jobs": [{"name": job, "status": "in_progress", "conclusion": None, "id": 9, "started_at": started}]}
    world.api.read = lambda path, **kwargs: jobs if "/jobs?" in path else pytest.fail("unexpected read " + path)
    monkeypatch.setattr(ag, "_static_candidate", lambda api, run_, gov, owner, guard, now: guards.append(guard) or {"fixture": 1})
    monkeypatch.setattr(ag, "_static_promotion_args", lambda gov, owner, candidate, now: _static_args(vector))

    def upload(public, name, watchdog, temp):
        watchdog.check(20)
        uploads.append((name, {item.name: item.read_bytes() for item in public.iterdir()}))
        return {"artifact_id": len(uploads), "name": name}
    monkeypatch.setattr(runtime, "_upload", upload)
    monkeypatch.setattr(runtime, "_verify_current_artifact", lambda api, receipt, files, run_id, guard=None: guard())
    _main_execute(monkeypatch, admitted)
    with pytest.raises(_Stop, match="loop reached"):
        _run_as_main("application_gate")
    (keeper,) = acquired
    assert type(keeper) is ag.Keeper and [type(guard) for guard in guards] == [ag.KeeperGuard]
    assert [name for name, _ in uploads] == [plan_inputs.artifact_name(plan_inputs.BOOTSTRAP_PLAN, 4242, 1),
                                             stage_wait.stage_open_name("application-prepare", 4242, 1)]
    ((bucket, key), raw), = objects.items()
    assert bucket == "evidence" and key.endswith("/" + plan_inputs.MEMBER)
    base = plan_inputs.base_inputs(governance, lc.phase_a_originals(carrier))
    assert raw == plan_inputs.compose(plan_inputs.BOOTSTRAP_PLAN, base, _static_args(vector), {})
    marker = c.loads(uploads[1][1]["index.json"], canonical=True)
    assert marker["stage"] == "application-prepare" and marker["generation"] == keeper.lease.check()["generation"]
    names = [name for name, _, _ in calls]
    assert names[:4] == ["closure", "runtime", "authority", "aws"] and names[-3:] == ["register", "handlers", "loop"]
    handler_kwargs = next(kwargs for name, _, kwargs in calls if name == "handlers")
    assert handler_kwargs["keeper"] is keeper and type(next(a for n, a, _ in calls if n == "loop")[0]) is ag.Keeper


def _execute_world(monkeypatch, world, next_event):
    """Boundaries of main -> execute over a _stage_world: execute builds a real Keeper that adopts the world's admitted lease."""
    import time
    from test_cnesdata_application_gate import GOVERNANCE_RELEASE
    from test_cnesdata_stage_events import RUN
    from tools.cnesdata_delivery import application_gate as ag, contract as c, lifecycle_runtime as lr, session_owner
    from tools.cnesdata_delivery.session_owner import Authority
    role = "arn:aws:iam::111122223333:role/cnesdata-prod-application"
    caller = {"application_purpose": "promotion", "context_kind": "promotion", "repository": c.REPOSITORY,
              "source_sha": world.owner["source_sha"]}
    world.governance.setdefault("release", dict(GOVERNANCE_RELEASE))
    world.governance.update(authenticated_application_caller=caller, account_id="111122223333")
    world.authority = Authority({"role_arn": role, "frozen_until": c.utc(5500)}, 5000.0, None,
                                {"application_role_arn": role, "enabled_until": c.utc(5200)}, "3" * 64)
    name = f"cnesdata-{RUN['id']}-{RUN['run_attempt']}"
    world.aws.identity = {"Account": "111122223333", "UserId": "AROAFIXTURE:" + name,
                          "Arn": "arn:aws:sts::111122223333:assumed-role/cnesdata-prod-application/" + name}
    world.api.rate = {"limit": 5000, "used": 10, "remaining": 4990}
    monkeypatch.setenv("AWS_CREDENTIAL_EXPIRATION", c.utc(int(time.time()) + 7000))
    monkeypatch.setattr(ag, "authenticate_adapter_closure", lambda *args: None)
    monkeypatch.setattr(lr, "phase_c_runtime", lambda environ: world.phase_c_runtime)
    monkeypatch.setattr(session_owner, "authenticate_lifecycle", lambda *args: world.authority)
    monkeypatch.setattr(session_owner, "verify_application", lambda *args, **kwargs: {"role_id": "AROAFIXTURE"})
    monkeypatch.setattr(lr, "AWS", lambda governance: world.aws)
    monkeypatch.setattr(lr, "S3LeaseStore", lambda aws: world.store)
    world.opened, world.acquired = [], []
    monkeypatch.setattr(ag, "_publish_stage_open", lambda keeper, *rest: world.opened.append(keeper.lease.check()["lifecycle"]["stage"]))

    def adopt(self, **kwargs):
        self.__dict__.update(world.keeper.__dict__)
        world.acquired.append(self)
        world.keeper = self
        return world.owner
    monkeypatch.setattr(ag.Keeper, "acquire", adopt)
    monkeypatch.setattr(ag, "KEEPER_EVENT_SOURCE", lambda **kwargs: next_event(ag.stage_event_source(**kwargs)))
    loop = ag.keeper_loop
    monkeypatch.setattr(ag, "keeper_loop", lambda keeper, **kw: loop(keeper, **kw, sleep=lambda s: pytest.fail("idle poll")))
    _main_execute(monkeypatch, (world.governance, world.request, {}, world.api, dict(RUN), {}))


def test_ensaio_main_execute_pela_entrada_m_roda_o_laco_do_keeper_ate_o_estagio_unit(monkeypatch):
    from test_cnesdata_stage_events import B_REFERENCE, HOST_REFERENCE, PREPARED_REFERENCE, _stage_world
    from test_cnesdata_static_stage import _install_static, _static_carrier
    from tools.cnesdata_delivery import application_gate as ag
    world = _install_static(monkeypatch, _stage_world(monkeypatch, carrier=_static_carrier()), {"unit": "real"})
    for name in ("publish_terminal", "published_terminal"):
        monkeypatch.setattr(ag, name, lambda *a, _name=name, **kw: pytest.fail(_name + " reached before the unit stage ends the slice"))
    world.keeper.finish = lambda reference: pytest.fail("finish reached before the unit stage ends the slice")
    statuses = []
    put = world.store.put
    world.store.put = lambda value, etag: statuses.append(value["status"]) or put(value, etag)
    triggers = {"application-prepare": {"kind": "prepared", "reference": dict(PREPARED_REFERENCE)},
                "phase-b": {"kind": "phase-b", "reference": dict(B_REFERENCE)},
                "api": {"kind": "host", "reference": dict(HOST_REFERENCE)}}
    _execute_world(monkeypatch, world, lambda real: lambda window: triggers.get(window["stage"]) or real(window))
    with pytest.raises(ValueError, match="^mode fixture original$"):
        _run_as_main("application_gate")
    (keeper,) = world.acquired
    record = world.store.get()[0]
    assert type(keeper) is ag.Keeper and world.opened == ["application-prepare", "phase-b"]
    assert record["status"] == "held" and set(statuses) == {"held"} and record["lifecycle"]["stage"] == "unit"
    assert [item["journal"]._request["operation"] for item in world.invoke] == ["close-drain", "closed-ready", "publish-static"]
    assert all(type(item["journal"]) is ag.AdapterJournal and item["journal"]._guard.keeper is keeper for item in world.invoke)
    assert len(world.capability) == len(world.ready_capability) == len(world.uploads) == len(world.host) == 1


def test_ensaio_main_execute_pela_entrada_m_roda_o_inventario_do_observer_bootstrap(monkeypatch):
    from test_cnesdata_application_gate import _Stop
    from test_cnesdata_static_inputs import _inventory_world
    from tools.cnesdata_delivery import application_gate as ag, terminal_gate
    world = _inventory_world(monkeypatch)
    operational = []
    monkeypatch.setattr(ag, "_await_operational_inputs", lambda *args: operational.append("await"))
    monkeypatch.setattr(ag, "_publish_operational_plan_inputs", lambda *args: operational.append("publish"))
    monkeypatch.setattr(terminal_gate.TerminalSteps, "prepare_failure", lambda self, keeper, error: (_ for _ in ()).throw(error))
    reference = dict(world.github.reference)
    replies = iter([{"kind": "observer-bootstrap", "reference": reference}])
    _execute_world(monkeypatch, world, lambda real: lambda window: next(replies, None) or (_ for _ in ()).throw(_Stop("next")))
    with pytest.raises(_Stop, match="^next$"):
        _run_as_main("application_gate")
    (keeper,) = world.acquired
    assert type(keeper) is ag.Keeper and world.opened == ["application-prepare"] and operational == ["await", "publish"]
    assert world.events == ["inventory_inputs", "observer_publication", "inventory_capability", "invoke_adapter", "upload",
                            "verify_upload"]
    assert world.uploads == [("cnesdata-inventory-4242-1", {"inventory.json": world.values.inventory})]
    assert keeper.static_inventory == world.values.inventory and world.store.get()[0]["lifecycle"]["stage"] == "application-prepare"
    (journal,) = [item for item in keeper._contexts if type(item) is ag.AdapterJournal and item._request["operation"] == "inventory"]
    assert journal._guard.keeper is keeper
