"""Credential-free wait for the stage-open marker, the later producer-payload wait, and the keeper-side marker (E1, DD-2)."""
import functools
import http.client
import os
import time
import urllib.error

from tools.cnesdata_delivery import contract as c

POLL_SECONDS = 5
ASSUMED_RATE_LIMIT = 5000
MARKER_UPLOAD_SECONDS = 30
STAGE_OPEN_LATENCY_SECONDS = MARKER_UPLOAD_SECONDS + POLL_SECONDS
TIMEOUT_MINUTES = 90
CEILING_MARGIN_SECONDS = 900
MAX_WAIT_SECONDS = TIMEOUT_MINUTES * 60 - CEILING_MARGIN_SECONDS
PREPARATION_ALLOWANCE_SECONDS = 1800
STAGES_WITH_EXTERNAL_FIRST_JOB = ("application-prepare", "phase-b", "phase-c-recovery", "phase-c-audit")
WINDOW_ORDER = ("phase-b", "api", "static", "unit", "phase-c-recovery", "phase-c-audit", "final")
INDEX_FIELDS = "version owner_sha256 generation run_attempt stage sequence checkpoint_sha256 admitted_at deadline"
SETTLE_READS = 5
SETTLE_PAUSE_SECONDS = 2


class NoReservation:
    """Guard for same-run reads made before a lease is held."""
    def check(self, seconds=0):
        return None


def stage_open_name(stage, run_id, attempt):
    return f"cnesdata-stage-open-{stage}-{run_id}-{attempt}"


def wait_ceiling(stage, windows):
    """Seconds a job may wait: preparation allowance plus every governed window up to its own stage."""
    c.require(stage in STAGES_WITH_EXTERNAL_FIRST_JOB, f"stage_wait=stage value={stage}")
    if stage == "application-prepare":
        return min(MAX_WAIT_SECONDS, PREPARATION_ALLOWANCE_SECONDS)
    through = WINDOW_ORDER[:WINDOW_ORDER.index(stage) + 1]
    return min(MAX_WAIT_SECONDS, PREPARATION_ALLOWANCE_SECONDS + sum(windows["stages"][name] for name in through))


def timing_line(stage, *, setup_seconds, wait_seconds, rate=None, mode=None):
    line = f"stage_wait stage={stage}{f' mode={mode}' if mode else ''} setup_seconds={setup_seconds} wait_seconds={wait_seconds}"
    if rate:
        line += f" x_ratelimit_limit={rate['limit']} x_ratelimit_used={rate['used']} x_ratelimit_remaining={rate['remaining']}"
    return line


def require_rate_limit(api):
    """Fail closed unless the first REST response reported at least the assumed GITHUB_TOKEN limit."""
    rate = getattr(api, "rate", None)
    c.require(rate is not None and rate["limit"] >= ASSUMED_RATE_LIMIT,
              f"github=rate_limit value={rate['limit'] if rate else 'na'}")


def _pause(seconds):
    time.sleep(seconds)


def _transient(error):
    """A missed poll: transport failure, an API 5xx left after the reader's own retries, or a stalled read."""
    from tools.cnesdata_delivery.provenance import BOUNDED_DEADLINE, GitHubHTTPFailure
    if isinstance(error, GitHubHTTPFailure):
        return error.status >= 500
    if isinstance(error, ValueError):
        return str(error) == BOUNDED_DEADLINE
    return isinstance(error, (OSError, http.client.HTTPException)) and not isinstance(error, urllib.error.HTTPError)


def _poll(read):
    """One credential-free poll: a transient transport failure is a missed poll (None), anything else propagates."""
    try:
        return read()
    except Exception as error:
        if not _transient(error):
            raise
        print(f"stage_wait=transient_network kind={type(error).__name__}", flush=True)
        return None


def settled(listing, key, message):
    """In-flight run listing page: False while total_count disagrees with it; over one page is refused."""
    count = listing["total_count"]
    c.require(type(count) is int and count <= 100 and len(listing[key]) <= 100, message)
    return count == len(listing[key])


def settled_read(read, key, message):
    """One-shot in-flight run listing: re-read until settled, SETTLE_READS reads at most, then refused."""
    for attempt in range(SETTLE_READS):
        if attempt:
            _pause(SETTLE_PAUSE_SECONDS)
        listing = read()
        if settled(listing, key, message):
            return listing
    raise ValueError(message)


def own_job(api, run, runner_name):
    """The unique in-progress job of this run attempt that runs on this runner."""
    path = f"{_root()}/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100&page=1"
    jobs = settled_read(lambda: api.read(path), "jobs", "complete own job inventory")
    found = [job for job in jobs["jobs"] if job["status"] == "in_progress" and job.get("runner_name") == runner_name]
    c.require(len(found) == 1, "own in-progress job")
    return found[0]


def _root():
    return f"repos/{c.REPOSITORY}/actions"


def _index(raw_index, *, stage, run):
    try:
        return _checked_index(raw_index, stage=stage, run=run)
    except ValueError as error:
        raise ValueError(f"stage-open marker index: {error}") from error


def _checked_index(raw_index, *, stage, run):
    index = c.closed(raw_index, INDEX_FIELDS)
    c.require(type(index["version"]) is int and index["version"] == 1 and index["stage"] == stage
              and type(index["run_attempt"]) is int and index["run_attempt"] == run["run_attempt"], "binding")
    c.digest(index["owner_sha256"])
    c.digest(index["checkpoint_sha256"])
    c.integer(index["generation"])
    c.integer(index["sequence"], 0)
    c.integer(index["admitted_at"])
    c.require(c.integer(index["deadline"]) > index["admitted_at"], "deadline")
    return index


def _listed_read(api, path, raw=False):
    """GET of an artifact the listing already shows: GitHub may answer 404 for seconds after it (read-after-list), so
    that 404 is a missed poll (None); any other status propagates."""
    from tools.cnesdata_delivery.provenance import GitHubHTTPFailure
    try:
        return api.read(path, raw=raw)
    except GitHubHTTPFailure as error:
        if error.status != 404:
            raise
        print("stage_wait=marker_not_readable status=404", flush=True)
        return None


def _marker(api, run, job, *, stage, clock):
    """The unique marker inside this job's interval: None while it is not listed or newer than the clock
    read after the listing (created during this poll, up to one poll ahead), ValueError on anything else."""
    from tools.cnesdata_delivery.provenance import unzip
    name = stage_open_name(stage, run["id"], run["run_attempt"])
    listing = api.read_conditional(f"{_root()}/runs/{run['id']}/artifacts?per_page=100&page=1")
    if not settled(listing, "artifacts", "complete stage-open inventory"):
        return None
    found = [item for item in listing["artifacts"] if item["name"] == name]
    c.require(len(found) <= 1, "unique stage-open marker")
    if not found:
        return None
    path = f"{_root()}/artifacts/{found[0]['id']}"
    metadata = _listed_read(api, path)
    if metadata is None:
        return None
    c.require(metadata["id"] == found[0]["id"] and metadata["name"] == name and metadata["digest"] == found[0]["digest"]
              and metadata["workflow_run"]["id"] == run["id"] and metadata["workflow_run"]["head_sha"] == run["head_sha"]
              and metadata.get("expired") is False, "stage-open marker metadata")
    created, now = c.instant(metadata["created_at"]), int(clock())
    c.require(c.instant(job["started_at"]) <= created <= now + POLL_SECONDS, "stage-open marker interval")
    if created > now:
        return None
    raw = _listed_read(api, path + "/zip", raw=True)
    if raw is None:
        return None
    c.require("sha256:" + c.sha(raw) == metadata["digest"], "stage-open marker archive bytes")
    files = unzip(raw)
    c.require(set(files) == {"index.json"}, "stage-open marker members")
    return _index(c.loads(files["index.json"], canonical=True), stage=stage, run=run)


def wait_for_stage(api, run, *, job, stage, windows, clock=time.time, sleep=time.sleep):
    """Poll for the stage-open marker without any AWS credential; fail closed at the ceiling.

    Args: GitHub reader, run, own in-progress job, stage, governed windows, clock and sleep.
    Returns: the authenticated closed index. Raises: ValueError.
    """
    ceiling = wait_ceiling(stage, windows)
    started = clock()
    while True:
        index = _poll(lambda: _marker(api, run, job, stage=stage, clock=clock))
        if index is not None:
            return index
        c.require(clock() - started < ceiling, f"stage_wait=ceiling stage={stage} seconds={ceiling}")
        sleep(POLL_SECONDS)


def payload_names(payloads, input_jobs):
    """Name-only payload shape against the governed input jobs; returns the producer of each payload name."""
    c.require(set(payloads) == set(input_jobs), "complete payload inventory")
    for name, named in payloads.items():
        c.closed(named, "step")
        c.require(named["step"] == input_jobs[name]["step"], "payload producer step")
    return {name: input_jobs[name] for name in payloads}


def payload_publication(job, artifacts, step):
    """The one publication predicate: None while the producer job is missing or unfinished, ValueError on anything else.

    Args: producer job or None, run artifact listing, producer step.
    Returns: the unique lifecycle-<step> artifact created strictly inside the completed-success job interval.
    """
    if job is None or job["status"] != "completed":
        return None
    c.require(job["conclusion"] == "success", "completed payload producer")
    found = [item for item in artifacts if item["name"] == "lifecycle-" + step
             and c.instant(job["started_at"]) < c.instant(item["created_at"]) < c.instant(job["completed_at"])]
    c.require(len(found) == 1, "unique payload publication in job interval")
    return found[0]


def _jobs_by_name(api, run):
    """The run attempt's jobs listing (one conditional read), keyed by job name; a duplicated name is refused."""
    path = f"{_root()}/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100&page=1"
    listing = settled_read(lambda: api.read_conditional(path), "jobs", "complete payload publication inventory")
    names = [job["name"] for job in listing["jobs"]]
    c.require(len(names) == len(set(names)), "unique payload producer job")
    return {job["name"]: job for job in listing["jobs"]}


def plan_inputs_present(artifacts, plan_inputs):
    """DD-2 consumer-interval presence: the unique plan-inputs artifact created strictly after the plan job's own start."""
    if plan_inputs is None:
        return True
    name, started = plan_inputs
    found = [item for item in artifacts if item["name"] == name]
    c.require(len(found) <= 1, "unique plan-inputs publication")
    return bool(found) and started < c.instant(found[0]["created_at"])


def wait_for_payloads(api, run, *, producers, ceiling, plan_inputs=None, clock=time.time, sleep=time.sleep):
    """GitHub-only wait, no AWS call: poll the artifacts listing until every producer artifact (and, for a plan job, its own
    plan-inputs artifact) is listed, then decide with payload_publication over one jobs listing per poll (conditional
    GETs on both). plan_inputs is (artifact name, own job start seconds) or None."""
    started = clock()
    while True:
        if _poll(lambda: _payloads_published(api, run, producers, plan_inputs)):
            return
        c.require(clock() - started < ceiling, f"stage_wait=ceiling payloads seconds={ceiling}")
        sleep(POLL_SECONDS)


def _payloads_published(api, run, producers, plan_inputs):
    path = f"{_root()}/runs/{run['id']}/artifacts?per_page=100&page=1"
    listing = settled_read(lambda: api.read_conditional(path), "artifacts", "complete payload publication inventory")
    listed = {item["name"] for item in listing["artifacts"]}
    if not (all("lifecycle-" + producer["step"] in listed for producer in producers)
            and plan_inputs_present(listing["artifacts"], plan_inputs)):
        return False
    jobs = _jobs_by_name(api, run) if producers else {}
    published = [payload_publication(jobs.get(producer["name"]), listing["artifacts"], producer["step"])
                 for producer in producers]
    return all(item is not None for item in published)


KEEPER_POLL_SECONDS = 5
HANDLER_READS_PER_STAGE = 12
SESSION_OWNER_READS_PER_JOB = 6
ADMISSION_PREFLIGHT_READS = 9
ADMISSION_FULL_READS = 9
LIFECYCLE_ARTIFACT_READS = 4
PAYLOAD_READS_PER_ADMISSION = 2 + LIFECYCLE_ARTIFACT_READS
PRODUCERS_READS = 3
MARKER_HIT_READS = 3
UPLOAD_READBACK_SECONDS = 40
POST_STEP_ALLOWANCE_SECONDS = 60
COMPLETION_LAG_SECONDS = 60
PRODUCER_TAIL_SECONDS = UPLOAD_READBACK_SECONDS + POST_STEP_ALLOWANCE_SECONDS + COMPLETION_LAG_SECONDS
PROBE_POLL_SECONDS = 5
PROBE_ARTIFACT_READS_PER_POLL = 1
PROBE_JOBS_READS_PER_MINUTE = 1
REST_BUDGET = 60 * ASSUMED_RATE_LIMIT // 100
REST_BUDGET_NO_JOBS_CREDIT = 90 * ASSUMED_RATE_LIMIT // 100
MEASURED_HIT_RATES = {"jobs": 0.141, "artifacts": 0.929}
G_JOBS = {"application-prepare": 6, "phase-b": 3, "phase-c-recovery": 3, "phase-c-audit": 3}
PAYLOAD_CONSUMERS = {"application-prepare": 4, "phase-b": 2, "phase-c-recovery": 2, "phase-c-audit": 2}
LATE_PREPARE_OPEN_SECONDS = PREPARATION_ALLOWANCE_SECONDS - 300
GOVERNED_GRID_SECONDS = 60
OWN_JOB_READS_PER_G_JOB = 1
NON_CONSUMER_PAYLOAD_READS = 2 + PRODUCERS_READS
UNMODELED_RESIDUAL_READS = 20
RUN_SETTLE_REREADS = 20
RUN_SETTLE_FIRST_READS = sum(G_JOBS.values()) + 2
P40_PUBLISH_READS = 3
P40_CALLER_ARTIFACT_READS = 1 + LIFECYCLE_ARTIFACT_READS
P40_READER_READS = 4
P40_WAIT_READS_PER_POLL = 1
P40_GUARDED_READ_SECONDS = 20
P40_PUBLISH_RESERVE_SECONDS = UPLOAD_READBACK_SECONDS + 3 * P40_GUARDED_READ_SECONDS
P40_PREPARATION_SECONDS = 900
P40_WAIT_SECONDS = P40_PREPARATION_SECONDS - P40_PUBLISH_RESERVE_SECONDS
P40_PLAN_JOBS = {"application-prepare": 2, "phase-b": 1, "phase-c-recovery": 1, "phase-c-audit": 1}
P40_KEEPER_STAGE_READS = {
    "application-prepare": 2 * P40_PUBLISH_READS + 4 * P40_CALLER_ARTIFACT_READS, "phase-b": P40_PUBLISH_READS,
    "phase-c-recovery": P40_PUBLISH_READS, "phase-c-audit": P40_PUBLISH_READS}
P40_POINT_READS = sum(P40_KEEPER_STAGE_READS.values()) + P40_READER_READS * sum(P40_PLAN_JOBS.values())
PROBE_END_STAGES = {"closed-ready": "api"}
HOUR_SECONDS = 3600


def _stage_opens(windows, prepare_open):
    opens, now = {"application-prepare": prepare_open}, PREPARATION_ALLOWANCE_SECONDS
    for stage in WINDOW_ORDER:
        opens[stage] = now
        now += windows[stage]
    return opens, now


def rest_model(hit_rates=None, *, windows, prepare_open=0, include_keeper=True):
    """Pure per-run GITHUB_TOKEN REST read count (one bucket per repository) over the given stage windows.

    A 304 is free only at the passed hit rate of its listing; every other read counts one. Counted constants come
    from fixtures and the code. Estimates: HANDLER_READS_PER_STAGE, SESSION_OWNER_READS_PER_JOB, POST_STEP_ALLOWANCE_SECONDS,
    COMPLETION_LAG_SECONDS, LATE_PREPARE_OPEN_SECONDS and UNMODELED_RESIDUAL_READS (counted as one block in the worst hour).

    Args: 304 hit rate per listing (jobs, artifacts; 0 unless measured), stage windows, application-prepare open, keeper term.
    Returns: dict with the worst rolling-hour count and the per-component totals.
    """
    rates = {"jobs": 0.0, "artifacts": 0.0} | (hit_rates or {})
    jobs, artifacts = 1 - rates["jobs"], 1 - rates["artifacts"]
    opens, end = _stage_opens(windows, prepare_open)
    seconds = [0.0] * (end + 1)
    names = ("keeper", "marker_waiters", "payload_waiters", "admission", "probes", "own_job", "non_consumers",
             "plan_inputs_keeper", "plan_inputs_reader", "run_settle")
    totals = dict.fromkeys(names, 0.0) | {"residual": UNMODELED_RESIDUAL_READS}

    def add(component, start, stop, cost, every=POLL_SECONDS):
        for second in range(int(start), min(int(stop), end), every):
            seconds[second] += cost
            totals[component] += cost

    def point(component, at, cost):
        seconds[min(int(at), end)] += cost
        totals[component] += cost

    if include_keeper:
        add("keeper", 0, end, jobs, KEEPER_POLL_SECONDS)
        add("keeper", 0, P40_WAIT_SECONDS, P40_WAIT_READS_PER_POLL * jobs, POLL_SECONDS)
        for stage in opens:
            point("keeper", opens[stage], HANDLER_READS_PER_STAGE)
    point("run_settle", 0, RUN_SETTLE_REREADS * RUN_SETTLE_FIRST_READS)
    for stage, count in G_JOBS.items():
        point("plan_inputs_keeper", opens[stage], P40_KEEPER_STAGE_READS[stage])
        point("plan_inputs_reader", opens[stage], P40_READER_READS * P40_PLAN_JOBS[stage])
        for _ in range(count):
            add("marker_waiters", 0, opens[stage], artifacts)
            point("marker_waiters", opens[stage], MARKER_HIT_READS)
            point("own_job", opens[stage], OWN_JOB_READS_PER_G_JOB)
            point("admission", opens[stage], ADMISSION_PREFLIGHT_READS + 2 * ADMISSION_FULL_READS + SESSION_OWNER_READS_PER_JOB)
        window = PREPARATION_ALLOWANCE_SECONDS - prepare_open if stage == "application-prepare" else windows[stage]
        for _ in range(PAYLOAD_CONSUMERS[stage]):
            add("payload_waiters", opens[stage], opens[stage] + window, artifacts)
            add("payload_waiters", opens[stage] + window - PRODUCER_TAIL_SECONDS, opens[stage] + window, jobs)
            point("payload_waiters", opens[stage], PRODUCERS_READS)
            point("admission", opens[stage], 2 * PAYLOAD_READS_PER_ADMISSION)
        for _ in range(count - PAYLOAD_CONSUMERS[stage]):
            point("non_consumers", opens[stage], NON_CONSUMER_PAYLOAD_READS)
    for stage in PROBE_END_STAGES.values():
        add("probes", 0, opens[stage], PROBE_ARTIFACT_READS_PER_POLL * artifacts, PROBE_POLL_SECONDS)
        add("probes", 0, opens[stage], PROBE_JOBS_READS_PER_MINUTE * jobs, 60)
    prefix = [0.0]
    for value in seconds:
        prefix.append(prefix[-1] + value)
    worst = max(prefix[min(start + HOUR_SECONDS, len(seconds))] - prefix[start] for start in range(len(seconds)))
    return {"worst_rolling_hour": worst + UNMODELED_RESIDUAL_READS, "components": totals, "run_seconds": end}


def _governed_vectors():
    import itertools
    from tools.cnesdata_delivery import lifecycle_contract as lc
    ranges = [sorted(set(range(low, high + 1, GOVERNED_GRID_SECONDS)) | {high}) for low, high in lc.STAGES.values()]
    for combo in itertools.product(*ranges):
        if sum(combo) > lc.STAGE_SUM_CEILING:
            continue
        windows = dict(zip(lc.STAGES, combo))
        try:
            lc.governed_windows({"stages": windows, "fixed_deadline_seconds": sum(combo) + lc.FINAL_RESERVE})
        except ValueError:
            continue
        yield windows


@functools.cache
def _governed_worst(rates):
    best = {"worst_rolling_hour": -1.0}
    vectors = 0
    for windows in _governed_vectors():
        vectors += 1
        for prepare_open in (0, LATE_PREPARE_OPEN_SECONDS):
            value = rest_model(dict(rates), windows=windows, prepare_open=prepare_open)["worst_rolling_hour"]
            if value > best["worst_rolling_hour"]:
                best = {"worst_rolling_hour": value, "windows": windows, "prepare_open": prepare_open}
    return best | {"vectors": vectors}


def governed_worst(hit_rates=None):
    """Worst rolling hour over every window vector the contract admits (grid GOVERNED_GRID_SECONDS, maxima included).

    Args: 304 hit rate per listing. Returns: worst_rolling_hour, windows, prepare_open (early or late marker), vectors.
    """
    return _governed_worst(tuple(sorted((hit_rates or {}).items())))


def first_plan(governance, stage):
    """Name and catalog step of the unique governed plan step that opens the stage (observer-bootstrap for preparation)."""
    found = [(name, step) for name, step in governance["lifecycle_steps"].items()
             if step["role"] == "plan" and step["purpose"] == stage and step["direction"] == "advance"
             and (stage != "application-prepare" or step.get("mode") == "observer-bootstrap")]
    c.require(len(found) == 1, "stage-open first job unique")
    return found[0]


def first_job_name(governance, stage):
    """Job name of the unique governed plan step that opens the stage (observer-bootstrap for preparation)."""
    return first_plan(governance, stage)[1]["job_name"]


def publish_stage_open(*, keeper, guard, api, run, owner, window, first_job, credential_limit, clock=time.time):
    """DD-2 extension: upload the stage-open marker from the keeper job while the stage's first job is in progress.

    Args: original keeper, its guard, GitHub reader, run, owner binding, the just-opened window, the first job name, credential limit.
    Returns: the verified upload receipt. Raises: ValueError before any upload without that job in progress.
    """
    from tools.cnesdata_delivery import application_gate as gate
    stage = window["stage"]
    c.require(stage in STAGES_WITH_EXTERNAL_FIRST_JOB, f"stage_wait=stage value={stage}")
    job = gate._same_run_job(api, run, kind="stage-open", job_name=first_job, guard=guard)
    c.require(job is not None and job["status"] == "in_progress", "stage-open first job in progress before publication")
    index = {"version": 1, "owner_sha256": owner["owner_sha256"], "generation": owner["generation"],
             "run_attempt": owner["run_attempt"], "stage": stage, "sequence": window["sequence"],
             "checkpoint_sha256": window["checkpoint_sha256"], "admitted_at": window["admitted_at"],
             "deadline": window["deadline"]}
    _index(index, stage=stage, run=run)
    name = stage_open_name(stage, owner["run_id"], owner["run_attempt"])
    return gate._upload_keeper_artifact(keeper, api, run, name=name, files={"index.json": c.canonical(index)}, guard=guard,
                                        credential_limit=credential_limit, clock=clock)


class _Producers(list):
    role = None


def _producers(api, run, governance, request):
    """Governed producers of the request payloads, from the authenticated catalog (GITHUB_TOKEN only)."""
    from tools.cnesdata_delivery.provenance import lifecycle_objects, product_source_manifest
    manifest = product_source_manifest(api, governance, time.time())
    step = lifecycle_objects(api, governance, manifest)["lifecycle_steps"].get(request["step"])
    c.require(type(step) is dict, "governed step")
    found = _Producers(payload_names(request["payloads"], step["input_jobs"]).values())
    found.role = step["role"]
    return found


def _governance():
    import json
    return json.loads(c.governance_bytes(os.environ["CNESDATA_DELIVERY_GOVERNANCE"].encode(), 262144))


def main(mode="stage"):
    """Workflow entry. stage: wait for the marker and export the bound owner (before credentials).
    payloads: wait for the producer payloads (after credentials, before execute). One timing line each."""
    from tools.cnesdata_delivery import lifecycle_contract as lc
    from tools.cnesdata_delivery.provenance import GitHub
    c.require(mode in ("stage", "payloads"), f"stage_wait=mode value={mode}")
    stage = os.environ["PURPOSE"]
    if stage not in STAGES_WITH_EXTERNAL_FIRST_JOB:
        return
    c.require(mode == "stage" or bool(os.environ.get("STAGE_OPEN_OWNER_SHA256")), "stage_wait=payloads marker absent")
    run = {"id": int(os.environ["GITHUB_RUN_ID"]), "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
           "head_sha": os.environ["EXPECTED_SOURCE_SHA"]}
    api = GitHub()
    began = time.time()
    job = own_job(api, run, os.environ["RUNNER_NAME"])
    setup = int(began - c.instant(job["started_at"]))
    try:
        require_rate_limit(api)
        windows = lc.stage_windows(_governance())
        if mode == "stage":
            _wait_and_export(api, run, job, stage, windows)
        else:
            _wait_payloads(api, run, job, stage, windows)
    finally:
        print(timing_line(stage, setup_seconds=setup, wait_seconds=int(time.time() - began), rate=getattr(api, "rate", None),
                          mode=None if mode == "stage" else mode))


def _wait_and_export(api, run, job, stage, windows):
    index = wait_for_stage(api, run, job=job, stage=stage, windows=windows)
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as handle:
        handle.write(f"STAGE_OPEN_OWNER_SHA256={index['owner_sha256']}\nSTAGE_OPEN_GENERATION={index['generation']}\n")


def _wait_payloads(api, run, job, stage, windows):
    import json
    request = json.loads(os.environ["REQUEST_DESCRIPTOR"])
    producers = _producers(api, run, _governance(), request)
    from tools.cnesdata_delivery import plan_inputs
    started = c.instant(job["started_at"])
    own = (plan_inputs.artifact_name(request["step"], run["id"], run["run_attempt"]), started) if getattr(producers, "role", None) == "plan" else None
    wait_for_payloads(api, run, producers=producers, plan_inputs=own,
                      ceiling=max(0, wait_ceiling(stage, windows) - int(time.time() - started)))


if __name__ == "__main__":
    import sys

    from tools.cnesdata_delivery import stage_wait

    stage_wait.main(*sys.argv[1:2])
