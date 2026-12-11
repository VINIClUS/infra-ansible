"""Authenticated GitHub provenance and complete sanitized admission proof."""
import base64
import http.client
import io
import os
import re
import stat
import time
import urllib.error
import urllib.request
import zipfile
from email.utils import parsedate_to_datetime

from tools.cnesdata_delivery.contract import (
    CONTRACT_PATH, CONTRACT_SHA, PRODUCER_REPOSITORY, REPOSITORY, canonical, closed, digest, instant,
    integer, loads, require, sha,
    public_safe, refuse_account_derived,
)

BASE_CHECKS = {"source-develop-checks", "artifact-origin-attempt-expiry", "dependency-pins",
               "toolchain-lock-selections", "backend-identity-workspace", "policy-evaluation",
               "cost-ledger-purpose-scope", "drift-baseline"}
RUN_SETTLE_SECONDS = 600
RUN_SETTLE_POLL_SECONDS = 30
RUN_SETTLE_STATUSES = frozenset({"waiting", "queued"})


def read_caller_run(api, path, *, sleep=None, clock=None):
    """Re-read the caller run attempt while GitHub reports its transient waiting or queued status.

    Args: GitHub reader, run attempt path, optional sleep and monotonic clock. Returns: the last read, which the
    caller still checks for in_progress and for identity; the bound running out returns the last transient read.
    """
    sleep, clock = sleep or time.sleep, clock or time.monotonic
    deadline = clock() + RUN_SETTLE_SECONDS
    while True:
        run = api.read(path)
        if run["status"] not in RUN_SETTLE_STATUSES or clock() + RUN_SETTLE_POLL_SECONDS > deadline:
            return run
        sleep(RUN_SETTLE_POLL_SECONDS)


def lifecycle_artifact(api, reference, now, *, source, run_id, attempt, producer_name, artifact_name, application_purpose="promotion"):
    """Authenticate a completed producer job while its keeper run remains live."""
    from tools.cnesdata_delivery.lifecycle_contract import APPLICATION_CALLERS
    require(application_purpose in APPLICATION_CALLERS, "closed lifecycle artifact caller")
    closed(reference, "artifact_id artifact_digest job_id")
    integer(reference["artifact_id"])
    integer(reference["job_id"])
    digest(source, 40)
    require(reference["artifact_digest"] == "sha256:" + digest(reference["artifact_digest"].removeprefix("sha256:")), "lifecycle artifact digest")
    prefix = f"repos/{REPOSITORY}"
    run = api.read(f"{prefix}/actions/runs/{run_id}/attempts/{attempt}")
    require(run["id"] == run_id and run["run_attempt"] == attempt and run["head_sha"] == source
            and run["event"] == "workflow_dispatch" and run["repository"]["full_name"] == REPOSITORY
            and run["path"].split("@")[0] == APPLICATION_CALLERS[application_purpose]["workflow_path"], "lifecycle producer run")
    job = api.read(f"{prefix}/actions/jobs/{reference['job_id']}")
    require(job["run_id"] == run_id and job["run_attempt"] == attempt and job["head_sha"] == source
            and job["name"] == producer_name and job["status"] == "completed" and job["conclusion"] == "success",
            "completed original producer job required")
    path = f"{prefix}/actions/artifacts/{reference['artifact_id']}"
    metadata = read_listed(api, path)
    require(metadata["id"] == reference["artifact_id"] and metadata["digest"] == reference["artifact_digest"]
            and metadata["name"] == artifact_name
            and metadata["workflow_run"]["id"] == run_id and metadata["workflow_run"]["head_sha"] == source
            and metadata.get("expired") is False and instant(metadata["expires_at"]) > now
            and instant(job["started_at"]) < instant(metadata["created_at"]) < instant(job["completed_at"]),
            "artifact exact job interval/attempt")
    raw = read_listed(api, path + "/zip", raw=True)
    require("sha256:" + sha(raw) == reference["artifact_digest"], "artifact original archive bytes")
    return unzip(raw)


PRODUCT_SOURCE_MANIFEST_WORKFLOW = ".github/workflows/product-source-manifest.yml"
PRODUCT_SOURCE_MANIFEST_MEMBER = "product-source-manifest.json"
PRODUCT_SOURCE_MANIFEST_LIMIT = 4 * 1024**2


def product_source_manifest(api, governance, now):
    """Authenticate the manifest artifact of the governed source and return its parsed member."""
    require("application_product_source_manifest" not in governance, "inline product source manifest")
    reference = closed(governance["application_product_source_manifest_artifact"],
                       "artifact_id artifact_digest run_id run_attempt")
    source = digest(governance["source_sha"], 40)
    for key in ("artifact_id", "run_id", "run_attempt"):
        integer(reference[key])
    name = f"product-source-manifest-{source}-{reference['run_id']}-{reference['run_attempt']}"
    metadata = api.read(f"repos/{REPOSITORY}/actions/artifacts/{reference['artifact_id']}")
    require(metadata["id"] == reference["artifact_id"] and metadata["name"] == name,
            "product source manifest artifact name")
    files = api.artifact({"repository": REPOSITORY, "run_id": reference["run_id"],
                          "run_attempt": reference["run_attempt"], "artifact_id": reference["artifact_id"],
                          "artifact_digest": reference["artifact_digest"],
                          "workflow_path": PRODUCT_SOURCE_MANIFEST_WORKFLOW, "workflow_sha": source,
                          "source_sha": source}, now)
    require(set(files) == {PRODUCT_SOURCE_MANIFEST_MEMBER}, "product source manifest member")
    raw = files[PRODUCT_SOURCE_MANIFEST_MEMBER]
    manifest = loads(raw, canonical=True, limit=PRODUCT_SOURCE_MANIFEST_LIMIT)
    closed(manifest, "version source_sha files")
    require(type(manifest["version"]) is int and manifest["version"] == 1 and manifest["source_sha"] == source
            and type(manifest["files"]) is dict and 1 <= len(manifest["files"]) <= 16384
            and "scripts/promotion/promote_api.py" in manifest["files"]
            and all(type(path) is str and digest(value) for path, value in manifest["files"].items())
            and sha(raw) == digest(governance["application_product_source_closure_sha256"]),
            "product source manifest content")
    return manifest


LIFECYCLE_STEPS_PATH = ".github/delivery/lifecycle-steps.json"
LIFECYCLE_STEPS_LIMIT = 65536
SOURCE_CLOSURE_PREFIX = "infra/opentofu/"


def source_closure(manifest):
    """Args: product source manifest. Returns: its infra/opentofu/ subset. Raises: ValueError."""
    closed(manifest, "version source_sha files")
    closure = {path: value for path, value in manifest["files"].items() if path.startswith(SOURCE_CLOSURE_PREFIX)}
    require(0 < len(closure) <= 4096, "source closure inventory")
    return closure


ACTIVATION_MARKER = canonical({"selection_version": 1, "ext2_post_upload_receipt_v1": {}})


STEP_COMMON = "role purpose job_name producer_job admission_steps input_jobs"
STEP_OPTIONAL = ("historical_entry", "activation_selection")


def closed_lifecycle_step(value):
    """Args: one catalog step. Raises: ValueError when its key set is not the closed one for its role."""
    require(type(value) is dict, "lifecycle step shape")
    infra = value.get("role") != "application"
    optional = "".join(" " + key for key in STEP_OPTIONAL if infra and key in value)
    closed(value, STEP_COMMON + (" mode direction" if infra else "") + optional)


def admitted_lifecycle_step(value):
    """Args: one closed catalog step. Raises: ValueError on a converge direction or a delta the lifecycle refuses."""
    from tools.cnesdata_delivery import lifecycle_contract as lc
    if value["role"] != "application":
        for field in ("purpose", "mode"):
            require(type(value[field]) is str, f"lifecycle step text fields {field}_type={type(value[field]).__name__}")
        require(value["direction"] == "advance", "lifecycle converge custody unavailable")
        lc.admitted_delta(value["purpose"], value["direction"], value["mode"])


def _compose_receipts(governance, steps):
    from tools.cnesdata_delivery import ext2_transport
    receipts = governance.get("activation_receipts", {})
    require(type(receipts) is dict, "lifecycle steps activation receipt")
    for name, reference in receipts.items():
        step = steps.get(name)
        require(type(step) is dict and canonical(step.get("activation_selection")) == ACTIVATION_MARKER,
                "lifecycle steps activation receipt")
        try:
            ext2_transport.validate_reference(reference)
        except ValueError:
            require(False, "lifecycle steps activation receipt")
        step["activation_selection"] = {"selection_version": 1, "ext2_post_upload_receipt_v1": reference}


def lifecycle_objects(api, governance, manifest):
    """DD-6 (a): catalog and source closure from the authenticated manifest; governance pins only sha256."""
    require("lifecycle_steps" not in governance and "source_closure" not in governance, "inline lifecycle objects")
    source = digest(manifest["source_sha"], 40)
    require(source == governance["source_sha"], "lifecycle objects source")
    closure = source_closure(manifest)
    require(sha(canonical(closure)) == digest(governance["source_closure_sha256"]), "source closure hash")
    pinned = digest(governance["lifecycle_steps_sha256"])
    require(manifest["files"].get(LIFECYCLE_STEPS_PATH) == pinned, "lifecycle steps manifest hash")
    document = api.read(f"repos/{REPOSITORY}/contents/{LIFECYCLE_STEPS_PATH}?ref={source}", maximum=2 * 1024**2)
    require(document.get("encoding") == "base64", "lifecycle steps encoding")
    raw = base64.b64decode(document["content"].replace("\n", ""), validate=True)
    require(len(raw) <= LIFECYCLE_STEPS_LIMIT and sha(raw) == pinned, "lifecycle steps hash")
    steps = loads(raw, canonical=True, limit=LIFECYCLE_STEPS_LIMIT)
    require(type(steps) is dict and 1 <= len(steps) <= 256 and all(type(step) is dict for step in steps.values()),
            "lifecycle steps catalog")
    for step in steps.values():
        closed_lifecycle_step(step)
        admitted_lifecycle_step(step)
    _compose_receipts(governance, steps)
    return {"lifecycle_steps": steps, "source_closure": closure}


def application_caller(api, governance, run, role, step, *, include_job=False):
    """Original caller source and running job, independent of future receipts."""
    import base64
    from tools.cnesdata_delivery import contract as c, lifecycle_contract as lc
    purpose = governance["application_purpose"]
    c.require(purpose in lc.APPLICATION_CONTEXTS and governance["context_kind"] == lc.APPLICATION_CONTEXTS[purpose],
              "application purpose/context")
    caller = lc.APPLICATION_CALLERS[purpose]
    source = c.digest(governance["source_sha"], 40)
    c.require(run["repository"]["full_name"] == caller["repository"] and run["path"].split("@")[0] == caller["workflow_path"]
              and run["head_sha"] == source and run["head_branch"] == "main"
              and run["event"] == "workflow_dispatch" and run["status"] == "in_progress", "original purpose caller run")
    c.require(os.environ.get("GITHUB_WORKFLOW_REF") == caller["repository"] + "/" + caller["workflow_path"] + "@" + caller["ref"]
              and os.environ.get("GITHUB_WORKFLOW_SHA") == source and os.environ.get("GITHUB_JOB") == step["producer_job"],
              "original caller workflow/job environment")
    manifest = governance["application_product_source_manifest"]
    c.closed(manifest, "version source_sha files")
    c.require(type(manifest["version"]) is int and manifest["version"] == 1 and manifest["source_sha"] == source
              and type(manifest["files"]) is dict and 1 <= len(manifest["files"]) <= 16384
              and c.sha(c.canonical(manifest, limit=4 * 1024**2)) == c.digest(governance["application_product_source_closure_sha256"]),
              "original caller source closure")
    document = api.read(f"repos/{c.REPOSITORY}/contents/{caller['workflow_path']}?ref={source}", maximum=2 * 1024**2)
    c.require(document["encoding"] == "base64", "caller original source encoding")
    raw = base64.b64decode(document["content"].replace("\n", ""), validate=True)
    c.require(len(raw) <= 1024**2 and c.sha(raw) == c.digest(manifest["files"][caller["workflow_path"]]), "caller original workflow bytes")
    path = (".github/workflows/reusable-cnesdata-application-gate.yml" if role == "application"
            else f".github/workflows/reusable-cnesdata-infra-{role}-gate.yml")
    pin = c.gate_sha(governance, role)
    expected = PRODUCER_REPOSITORY + "/" + path + "@" + pin
    # GitHub authenticates the executed reusable reference, including its literal
    # @ref. Measuring the source bytes plus this exact @SHA avoids an unpinned
    # YAML parser in preflight and does not accept a branch resolved to that SHA.
    references = [item for item in run.get("referenced_workflows", [])
                  if item["path"].startswith(PRODUCER_REPOSITORY + "/" + path + "@")]
    c.require(len(references) == 1 and references[0]["path"] == expected
              and references[0]["sha"] == pin, "caller original reusable invocation")
    jobs, total = [], None
    for page in range(1, 21):
        response = api.read(f"repos/{c.REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100&page={page}")
        c.integer(response["total_count"], 0, 2000)
        if total is None:
            total = response["total_count"]
        c.require(response["total_count"] == total and type(response["jobs"]) is list, "original job inventory changed")
        jobs.extend(response["jobs"])
        if len(jobs) >= total:
            break
    c.require(len(jobs) == total and len({j["id"] for j in jobs}) == total, "complete original job inventory")
    matches = [job for job in jobs if job["name"] == step["job_name"]]
    c.require(len(matches) == 1, "unique original current job")
    job = matches[0]
    c.integer(job["id"])
    c.require(job["run_id"] == run["id"] and job["run_attempt"] == run["run_attempt"] and job["head_sha"] == source
              and job["status"] == "in_progress" and job["conclusion"] is None, "original running caller job")
    c.require(type(step["admission_steps"]) is list and 1 <= len(step["admission_steps"]) <= 4
              and all(type(name) is str and 1 <= len(name) <= 128 for name in step["admission_steps"])
              and len(set(step["admission_steps"])) == len(step["admission_steps"]), "closed original admission steps")
    active = [item for item in job["steps"] if item["status"] == "in_progress"]
    c.require(len(active) == 1 and active[0]["name"] in step["admission_steps"], "original current admission step")
    producer = {"workflow_sha": governance["gate_shas"]["application"],
                "source_closure_sha256": governance["application_source_closure_sha256"]}
    binding = lc.application_caller_binding({"application_purpose": purpose, "context_kind": governance["context_kind"],
        **caller, "source_sha": source, "run_id": run["id"], "run_attempt": run["run_attempt"],
        "producer_workflow_sha": producer["workflow_sha"], "producer_source_closure_sha256": producer["source_closure_sha256"],
        "event": run["event"], "fragment_version": 4}, producer)
    original_job = {"repository": caller["repository"], "source_sha": source, "run_id": run["id"],
                    "run_attempt": run["run_attempt"], "job_id": job["id"], "producer_name": job["name"]}
    return (binding, original_job) if include_job else binding


def historical_plan_governance(governance, purpose):
    """The earlier input proof cannot contain the artifact it later produces."""
    current = set(governance["artifact_purposes"])
    require("planned" in current, "deploy planned inventory absent")
    historical = current - {"planned", "phase-inputs"}
    if purpose == "phase-a":
        historical.add("phase-inputs")
    references = governance["artifact_references"]
    require(historical <= set(references), "independently governed historical plan inputs missing")
    payload = references["planned"]
    for name in historical:
        reference = references[name]
        require((reference["repository"], reference["artifact_id"]) != (payload["repository"], payload["artifact_id"]),
                "circular historical plan artifact")
    return governance | {"artifact_purposes": sorted(historical),
                         "artifact_references": {name: references[name] for name in historical}}


def admit_source(actual, expected, credential_callback):
    require(actual == expected and actual["repository"] == REPOSITORY
            and actual["event"] == "workflow_dispatch" and actual["ref"] == "refs/heads/main", "source admission")
    return credential_callback()


def producer_sha(run, role):
    require(role in {"plan", "deploy"}, "gate role")
    path = f"{PRODUCER_REPOSITORY}/.github/workflows/reusable-cnesdata-infra-{role}-gate.yml"
    entries = [entry for entry in run.get("referenced_workflows", []) if entry.get("path", "").startswith(path + "@")]
    require(len(entries) == 1, "ambiguous/missing reusable provenance")
    value = digest(entries[0]["sha"], 40)
    require(entries[0]["path"] == path + "@" + value and "ref" not in entries[0], "mutable reusable ref")
    return value


BLOB_ATTEMPTS = 4
BLOB_BACKOFF_SECONDS = (2, 4, 8)
BLOB_TRANSIENT_STATUS = frozenset({404, 408, 429, 500, 502, 503, 504})


class _TransientDownload(Exception):
    """Transient failure of the redirected artifact blob GET; the API read is re-issued for a fresh redirect."""
    def __init__(self, error):
        super().__init__("transient artifact download")
        self.error = error


def _blob(target):
    try:
        return urllib.request.urlopen(target, timeout=20)  # no Authorization
    except urllib.error.HTTPError as error:
        if error.code in BLOB_TRANSIENT_STATUS:
            raise _TransientDownload(error) from error
        raise
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise _TransientDownload(error) from error


API_TRANSIENT_STATUS = frozenset({500, 502, 503, 504})
BOUNDED_DEADLINE = "hard SDK/DNS deadline; recovery_required"
LISTED_DELAYS = (2, 4, 8, 15, 30)


def _retrying(call, between=None):
    """GETs only: transient API, network, blob and stalled-read failures retry with backoff; the last error is raised.

    `between` (the keeper tick, when set) runs before and after each backoff so retries never outlive the lease."""
    from tools.cnesdata_delivery.aws_boundary import bounded
    for attempt in range(BLOB_ATTEMPTS):
        try:
            return bounded(call)
        except _TransientDownload as failure:
            error = failure.error
        except ValueError as failure:
            if str(failure) != BOUNDED_DEADLINE:
                raise
            error = failure
        if attempt + 1 == BLOB_ATTEMPTS:
            raise error from None
        if between is not None:
            between()
        time.sleep(BLOB_BACKOFF_SECONDS[attempt])
        if between is not None:
            between()


def read_listed(api, path, *, raw=False, guard=None):
    """An artifact already listed may answer 404 for a short while; retry that only, within LISTED_DELAYS.

    Without an explicit guard, the reader's registered keeper tick (`between_retries`) runs around each backoff."""
    if guard is None:
        guard = getattr(getattr(api, "_inner", api), "between_retries", None)
    for delay in (*LISTED_DELAYS, None):
        try:
            return api.read(path, raw=raw)
        except GitHubHTTPFailure as error:
            if error.status != 404 or delay is None:
                raise
        if guard is not None:
            guard()
        time.sleep(delay)
        if guard is not None:
            guard()


def _refuse_rate_limited(error):
    """A 403/429 that carries rate-limit headers or retry-after is github=rate_limited: logged once, never retried."""
    headers = error.headers
    if error.code not in {403, 429} or not (headers.get("x-ratelimit-remaining") == "0" or headers.get("retry-after")):
        return
    numbers = " ".join(f"{name}={headers.get('x-ratelimit-' + name, 'na')}" for name in ("limit", "remaining", "used", "resource"))
    print("github=rate_limited " + numbers, flush=True)
    raise ValueError("github=rate_limited")


class GitHubHTTPFailure(ValueError):
    """A non-redirect HTTP status from the GitHub API; the status is retained for classification only."""
    def __init__(self, status):
        super().__init__("GitHub HTTP failure")
        self.status = status


class GitHub:
    """Fixed-host HTTP; token never follows a cross-host download redirect."""
    def __init__(self, token=None):
        self.token = token or os.environ.get("GITHUB_TOKEN", "")
        require(bool(self.token), "GitHub ephemeral token missing")
        self.sample = None
        self.expiries = {}
        self.cache = {}
        self.rate = None

    def read(self, path, *, raw=False, maximum=192 * 1024**2):
        return _retrying(lambda: self._read(path, raw=raw, maximum=maximum), getattr(self, "between_retries", None))

    def read_conditional(self, path, *, maximum=192 * 1024**2):
        """Poll read: sends the last etag and reuses the cached full body on 304; never treats 304 as empty."""
        return _retrying(lambda: self._read(path, raw=False, maximum=maximum, conditional=True),
                         getattr(self, "between_retries", None))

    def _record_rate(self, headers):
        names = ("limit", "used", "remaining")
        values = [headers.get("x-ratelimit-" + name) for name in names]
        if all(value is not None and value.isdigit() for value in values):
            self.rate = dict(zip(names, map(int, values)))

    def _check_time(self, headers, start):
        date = headers.get("Date")
        require(bool(date), "authenticated Date missing")
        server = parsedate_to_datetime(date).timestamp()
        end = time.monotonic()
        require(end - start <= 20 and abs(time.time() - server) <= 31, "GitHub time uncertainty")
        self.sample = (start, end, server)

    def _read(self, path, *, raw, maximum, conditional=False):
        require(path.startswith("repos/") and ".." not in path.split("/")
                and not any(x in path for x in ("\n", "\r", "://")), "GitHub API path")
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        cached = self.cache.get(path) if conditional else None
        if cached is not None:
            headers["If-None-Match"] = cached[0]
        request = urllib.request.Request("https://api.github.com/" + path, headers=headers)
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                return None
        start = time.monotonic()
        try:
            response = urllib.request.build_opener(NoRedirect).open(request, timeout=20)
        except urllib.error.HTTPError as error:
            self._record_rate(error.headers)
            if error.code == 304 and cached is not None:
                self._check_time(error.headers, start)
                return cached[1]
            _refuse_rate_limited(error)
            if not (raw and error.code in {301, 302, 303, 307}):
                if error.code in API_TRANSIENT_STATUS:
                    raise _TransientDownload(GitHubHTTPFailure(error.code)) from None
                raise GitHubHTTPFailure(error.code)
            target = error.headers.get("Location", "")
            from urllib.parse import urlparse
            host = urlparse(target)
            require(host.scheme == "https" and host.hostname and
                    (host.hostname.endswith(".blob.core.windows.net") or host.hostname.endswith(".actions.githubusercontent.com")), "artifact redirect host")
            response = _blob(target)
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as error:
            raise _TransientDownload(error) from error
        with response:
            self._record_rate(response.headers)
            self._check_time(response.headers, start)
            try:
                data = response.read(maximum + 1)
            except (TimeoutError, ConnectionError, http.client.HTTPException) as error:
                raise _TransientDownload(error) from error
            require(len(data) <= maximum, "GitHub response limit")
            etag = response.headers.get("ETag")
        value = data if raw else loads(data)
        if conditional and etag:
            self.cache[path] = (etag, value)
        return value

    def run(self, reference, *, r2=False):
        run = self.read(f"repos/{reference['repository']}/actions/runs/{reference['run_id']}/attempts/{reference['run_attempt']}")
        head = reference["workflow_sha"] if r2 else reference["source_sha"]
        require(not r2 or reference["workflow_path"] == ".github/workflows/release-candidate.yml", "exclusive R2 creator carveout")
        require(run["id"] == reference["run_id"] and run["run_attempt"] == reference["run_attempt"]
                and run["repository"]["full_name"] == reference["repository"]
                and run["head_sha"] == head and run["path"].split("@")[0] == reference["workflow_path"]
                and run["status"] == "completed" and run["conclusion"] == "success", "artifact run/attempt/source")
        require(reference["workflow_sha"] == run["head_sha"], "actual caller workflow revision")
        return run

    def artifact(self, reference, now, *, r2=False):
        closed(reference, "repository run_id run_attempt artifact_id artifact_digest workflow_path workflow_sha source_sha")
        for key in ("run_id", "run_attempt", "artifact_id"):
            integer(reference[key])
        digest(reference["source_sha"], 40)
        digest(reference["workflow_sha"], 40)
        require(reference["artifact_digest"] == "sha256:" + digest(reference["artifact_digest"].removeprefix("sha256:")), "artifact digest")
        run = self.run(reference, r2=r2)
        prefix = f"repos/{reference['repository']}/actions/artifacts/{reference['artifact_id']}"
        metadata = self.read(prefix)
        require(metadata["id"] == reference["artifact_id"] and metadata.get("digest") == reference["artifact_digest"]
                and not metadata.get("expired", True) and instant(metadata["expires_at"]) > now
                and metadata["workflow_run"]["id"] == reference["run_id"]
                and metadata["workflow_run"]["head_sha"] == (reference["workflow_sha"] if r2 else reference["source_sha"]), "artifact metadata")
        # REST artifacts have no run_attempt. The attempt-specific run endpoint
        # retains its own start/completion times after reruns; the run ID/SHA alone
        # cannot distinguish artifacts from a failed earlier or later attempt.
        # Whole-second timestamps can coincide across attempts: both boundaries
        # are ambiguous, so only strictly interior creation times are admissible.
        created = metadata.get("created_at")
        require(isinstance(created, str) and
                instant(run["run_started_at"]) < instant(created) < instant(run["updated_at"]),
                "artifact creation outside authenticated attempt")
        data = self.read(prefix + "/zip", raw=True)
        require("sha256:" + sha(data) == metadata["digest"], "external artifact byte digest")
        self.expiries[reference["repository"], reference["artifact_id"]] = instant(metadata["expires_at"])
        return unzip(data)


def unzip(data):
    result = {}
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(len(archive.infolist()) <= 32, "artifact member count")
        for member in archive.infolist():
            name = member.filename
            mode = member.external_attr >> 16
            require(re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) and name not in {".", ".."}
                    and name not in result and not member.is_dir() and stat.S_IFMT(mode) in {0, stat.S_IFREG}
                    and not member.external_attr & 16, "artifact unsafe member")
            total += member.file_size
            require(total <= 192 * 1024**2 and member.file_size <= 128 * 1024**2, "artifact expansion limit")
            result[name] = archive.read(member)
    return result


def validate_artifact_set(entries, governance, api, now, expires_at):
    expected = governance["artifact_purposes"]
    require(type(entries) is list and len(entries) <= 32 and [item["purpose"] for item in entries] == sorted(set(expected))
            and {"backend", "policy", "cost", "drift", "shared-outputs", "toolchain"} <= set(expected), "complete governed artifact purposes")
    for entry in entries:
        closed(entry, "purpose reference content_sha256 expires_at")
        require(instant(expires_at) <= instant(entry["expires_at"]) and instant(entry["expires_at"]) > now
                and entry["reference"] == governance["artifact_references"][entry["purpose"]], "input expiry/independent reference")
        members = api.artifact(entry["reference"], now, r2=entry["purpose"] == "r2-candidate")
        content = [{"name": name, "size": len(data), "sha256": sha(data)} for name, data in sorted(members.items())]
        require(sha(canonical(content)) == digest(entry["content_sha256"]), "all prior member bytes content binding")
        require(instant(entry["expires_at"]) <= api.expiries[entry["reference"]["repository"], entry["reference"]["artifact_id"]], "real artifact retention")


def validate_proof(proof, files, governance, api, now, source_sha, purpose, role):
    closed(proof, "proof_version source producer artifacts reports checks candidate_sha256 promotion_evidence_sha256 plan_binding_sha256 observed_at expires_at")
    require(proof["proof_version"] == 1 and type(proof["proof_version"]) is int, "proof version")
    closed(proof["source"], "repository ref source_sha")
    require(proof["source"] == {"repository": REPOSITORY, "ref": "refs/heads/main", "source_sha": source_sha}, "proof source")
    require(instant(proof["observed_at"]) <= now < instant(proof["expires_at"]), "proof expiry")
    producer = closed(proof["producer"], "repository workflow_path workflow_sha run_id run_attempt")
    require({k: producer[k] for k in ("repository", "workflow_path", "workflow_sha")} in governance["proof_producers"], "unapproved producer code")
    run = api.read(f"repos/{producer['repository']}/actions/runs/{producer['run_id']}/attempts/{producer['run_attempt']}")
    require(run["conclusion"] == "success" and run["status"] == "completed" and
            run["path"].split("@")[0] == producer["workflow_path"] and run["head_sha"] == producer["workflow_sha"]
            and run["run_attempt"] == producer["run_attempt"], "proof producer live provenance")
    required = BASE_CHECKS | ({"promotion469-origin", "r2-candidate-a2-binding", "oci-promotion-byte-integrity"} if purpose == "phase-a" else set())
    if role == "deploy":
        required |= {"exact-saved-plan-package", "planned-source-input-binding"}
    checks = proof["checks"]
    require(type(checks) is list and len(checks) <= 64 and [x["check_id"] for x in checks] == sorted(required), "complete measured proof")
    reports = proof["reports"]
    require(type(reports) is list and [x["check_id"] for x in reports] == sorted(required), "complete reports")
    for check, report in zip(checks, reports):
        closed(check, "check_id subject_sha256 expected_sha256 observed_sha256 result observed_at expires_at")
        closed(report, "check_id name size sha256")
        require(check["result"] == "pass" and check["expected_sha256"] == check["observed_sha256"]
                and instant(check["observed_at"]) <= now < instant(check["expires_at"])
                and instant(proof["expires_at"]) <= instant(check["expires_at"]), "measurement equality/expiry")
        for field in ("subject_sha256", "expected_sha256", "observed_sha256"):
            digest(check[field])
        require(report["name"] not in {"index.json", "proof.json", "receipt.json", "redacted-plan.json"}
                and report["name"] in files and len(files[report["name"]]) == report["size"]
                and sha(files[report["name"]]) == digest(report["sha256"]), "report bytes")
        measured = loads(files[report["name"]], canonical=True, limit=262144)
        public_safe(measured, governance)
        refuse_account_derived(files[report["name"]], governance)
        closed(measured, "check_id source_sha measurement")
        # Exact trusted evaluator pins own the report-specific facts, not caller input.
        require(type(measured) is dict and measured.get("check_id") == check["check_id"]
                and measured.get("source_sha") == source_sha and measured.get("measurement") not in (None, {}, []), "unexplained pass report")
        require(sha(canonical(measured["measurement"])) == check["observed_sha256"], "measured subject bytes")
    validate_artifact_set(proof["artifacts"], governance, api, now, proof["expires_at"])
    return proof


def preflight(descriptor, governance, api, role, now):
    closed(descriptor, "schema_version repository source_sha producer_pins baseline_artifacts payload_artifact")
    require(type(descriptor["schema_version"]) is int and descriptor["schema_version"] == 1 and descriptor["repository"] == REPOSITORY, "request version/repository")
    source = digest(descriptor["source_sha"], 40)
    baselines = descriptor["baseline_artifacts"]
    require(type(baselines) is list and [item["purpose"] for item in baselines] == sorted({"backend", "policy", "cost", "drift", "shared-outputs", "toolchain"}), "six baseline artifacts")
    for item in baselines:
        closed(item, "purpose reference")
        require(item["reference"] == governance["artifact_references"][item["purpose"]], "baseline independent producer reference")
    require(descriptor["producer_pins"] == governance["dependencies"], "dependency pins")
    current = api.read(f"repos/{REPOSITORY}/actions/runs/{os.environ['GITHUB_RUN_ID']}/attempts/{os.environ['GITHUB_RUN_ATTEMPT']}")
    expected = {"repository": REPOSITORY, "ref": "refs/heads/main", "event": "workflow_dispatch",
                "source_sha": source, "role": role,
                "workflow_path": f".github/workflows/infra-{'plan' if role == 'plan' else 'apply'}.yml"}
    actual = expected | {"repository": current["repository"]["full_name"], "source_sha": current["head_sha"],
                         "event": current["event"], "ref": os.environ["GITHUB_REF"], "workflow_path": current["path"].split("@")[0]}
    admit_source(actual, expected, lambda: None)
    caller = {"repository": REPOSITORY, "ref": actual["ref"], "source_ref": source,
              "workflow_ref": f"{REPOSITORY}/{actual['workflow_path']}@{current['head_sha']}"}
    require(caller in governance["caller_allowlist"], "reviewed caller/source catalog allowlist")
    require(producer_sha(current, role) == governance["gate_shas"][role], "reviewed reusable pin")
    compare = api.read(f"repos/{REPOSITORY}/compare/{source}...main")
    require(compare["status"] in {"ahead", "identical"}, "source not contained in main")
    checks = api.read(f"repos/{REPOSITORY}/commits/{source}/check-runs?per_page=100")["check_runs"]
    require(all(any(c["name"] == name and c["conclusion"] == "success" and c["head_sha"] == source for c in checks)
                for name in governance["required_checks"]), "required source checks")
    return current
