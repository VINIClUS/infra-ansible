"""X9: read-back of a just-uploaded artifact tolerates the fresh-artifact window; the gate exit line names the refusal."""
import ast
import email.message
import hashlib
import io
import json
import re
import sys
import urllib.error
import urllib.request
import zipfile
from email.utils import formatdate
from pathlib import Path

import pytest

from tools.cnesdata_delivery import provenance, runtime

TREE = Path(runtime.__file__).parent
RUN_ID = 4242
FILES = {"receipt.json": b'{"receipt_version":1}'}
LEGACY_TAIL = "; recovery_required after any ambiguous operation"


def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    return buffer.getvalue()


ZIP = _zip(FILES)
IDENTITY = {"id": 77, "digest": "sha256:" + hashlib.sha256(ZIP).hexdigest()}


def _headers(**values):
    message = email.message.Message()
    message["Date"] = formatdate(usegmt=True)
    for key, value in values.items():
        message[key.replace("_", "-")] = value
    return message


class Response:
    def __init__(self, body, **headers):
        self.body, self.headers = body, _headers(**headers)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, limit=None):
        return self.body


def _error(code, **headers):
    return urllib.error.HTTPError("https://api.github.com/x", code, "x", _headers(**headers), io.BytesIO(b""))


def _metadata(**overrides):
    value = {"digest": IDENTITY["digest"], "workflow_run": {"id": RUN_ID}, "expired": False} | overrides
    return Response(json.dumps(value).encode())


def _zip_response(raw=ZIP):
    return Response(raw)


class Opener:
    def __init__(self, steps):
        self.steps, self.requests = list(steps), []

    def open(self, request, timeout=None):
        self.requests.append(request.full_url)
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


@pytest.fixture
def world(monkeypatch):
    slept = []
    monkeypatch.setattr(runtime.time, "sleep", slept.append)

    def build(*steps):
        opener = Opener(steps)
        monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
        return provenance.GitHub("t"), opener
    build.slept = slept
    return build


def _verify(api, files=FILES, **kwargs):
    runtime._verify_current_artifact(api, IDENTITY, files, RUN_ID, **kwargs)


def test_repete_a_leitura_quando_os_metadados_do_artefato_recem_enviado_dao_404(world):
    api, opener = world(_error(404), _metadata(), _zip_response())
    _verify(api)
    assert len(opener.requests) == 3 and len(world.slept) == 1


def test_repete_a_leitura_quando_o_zip_do_artefato_recem_enviado_da_404(world):
    api, opener = world(_metadata(), _error(404), _metadata(), _zip_response())
    _verify(api)
    assert len(opener.requests) == 4 and len(world.slept) == 1


def test_repete_a_leitura_em_erro_5xx_do_github(world):
    api, _ = world(_error(502), _metadata(), _zip_response())
    _verify(api)
    assert len(world.slept) == 1


@pytest.mark.parametrize("pending", [{"digest": None}, {"workflow_run": None}, {"workflow_run": {"id": 1}}])
def test_repete_enquanto_digest_ou_workflow_run_ainda_nao_conferem(world, pending):
    api, opener = world(_metadata(**pending), _metadata(), _zip_response())
    _verify(api)
    assert len(opener.requests) == 3 and len(world.slept) == 1


def test_404_persistente_recusa_dentro_do_limite_de_espera(world):
    api, opener = world(*[_error(404)] * 20)
    with pytest.raises(ValueError, match="GitHub HTTP failure"):
        _verify(api)
    assert 1 <= len(world.slept) <= 10 and sum(world.slept) <= 181
    assert len(opener.requests) == len(world.slept) + 1


def test_metadados_pendentes_persistentes_recusam_dentro_do_limite_de_espera(world):
    api, opener = world(*[_metadata(digest=None)] * 20)
    with pytest.raises(ValueError, match="current artifact metadata"):
        _verify(api)
    assert 1 <= len(world.slept) <= 10 and sum(world.slept) <= 181
    assert len(opener.requests) == len(world.slept) + 1


def test_limite_de_taxa_recusa_sem_repetir(world):
    limited = _error(403, x_ratelimit_remaining="0", x_ratelimit_limit="5000", x_ratelimit_used="5000")
    api, opener = world(limited, _metadata(), _zip_response())
    with pytest.raises(ValueError, match="github=rate_limited"):
        _verify(api)
    assert world.slept == [] and len(opener.requests) == 1


def test_artefato_expirado_recusa_sem_repetir(world):
    api, opener = world(_metadata(expired=True), _metadata(), _zip_response())
    with pytest.raises(ValueError, match="current artifact metadata"):
        _verify(api)
    assert world.slept == [] and len(opener.requests) == 1


def test_zip_com_sha_diferente_recusa_sem_repetir(world):
    other = _zip({"receipt.json": b"outro"})
    api, opener = world(_metadata(), _zip_response(other), _metadata(), _zip_response())
    with pytest.raises(ValueError, match="published artifact exact bytes"):
        _verify(api)
    assert world.slept == [] and len(opener.requests) == 2


def test_zip_com_membros_diferentes_recusa_sem_repetir(world):
    api, opener = world(_metadata(), _zip_response(), _metadata(), _zip_response())
    with pytest.raises(ValueError, match="published artifact exact bytes"):
        _verify(api, files={"receipt.json": FILES["receipt.json"], "extra.json": b"{}"})
    assert world.slept == [] and len(opener.requests) == 2


def test_a_guarda_roda_antes_de_cada_repeticao(world):
    calls = []
    api, _ = world(_error(404), _error(404), _metadata(), _zip_response())
    _verify(api, guard=lambda: calls.append(len(world.slept)))
    assert calls == [1, 2]


def test_recusa_da_guarda_interrompe_a_repeticao(world):
    def guard():
        raise ValueError("R1 finalization deadline")
    api, opener = world(_error(404), _metadata(), _zip_response())
    with pytest.raises(ValueError, match="R1 finalization deadline"):
        _verify(api, guard=guard)
    assert len(opener.requests) == 1


def _calls_to(name):
    for path in sorted(TREE.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call):
                callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
                if callee == name:
                    yield path.name, node


def test_todo_chamador_da_verificacao_do_artefato_passa_a_guarda():
    sites = list(_calls_to("_verify_current_artifact"))
    assert len(sites) >= 5
    assert all(any(keyword.arg == "guard" for keyword in node.keywords) for _, node in sites), \
        [(path, node.lineno) for path, node in sites if not any(k.arg == "guard" for k in node.keywords)]


@pytest.fixture
def closed_gate(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["gate", "preflight"])
    monkeypatch.delenv("PURPOSE", raising=False)

    def run(error):
        def admission(role):
            raise error
        monkeypatch.setattr(runtime, "admission", admission)
        with pytest.raises(SystemExit) as closed:
            runtime.main("plan")
        return str(closed.value)
    return run


@pytest.mark.parametrize("code", ["GitHub HTTP failure", "current artifact metadata", "published artifact exact bytes",
                                  "R1 finalization deadline", "github=rate_limited"])
def test_linha_de_saida_mostra_o_codigo_da_recusa_de_contrato(closed_gate, code):
    assert closed_gate(ValueError(code)) == f"delivery gate closed: ValueError ({code}){LEGACY_TAIL}"


def test_linha_de_saida_do_http_tipado_mostra_o_codigo(closed_gate):
    assert closed_gate(provenance.GitHubHTTPFailure(404)) == \
        f"delivery gate closed: ValueError (GitHub HTTP failure){LEGACY_TAIL}"


@pytest.mark.parametrize("message", [
    "x sha256:" + "ab" * 32,
    "arn:aws:iam::111122223333:role/gate",
    "https://example.test/a?token=1",
    "/home/runner/work/file",
    "GitHub HTTP failure sha256:" + "ab" * 32,
    "account 111122223333",
    "",
])
def test_linha_de_saida_nao_mostra_codigo_de_valueerror_fora_da_lista(closed_gate, message):
    assert closed_gate(ValueError(message)) == "delivery gate closed: ValueError" + LEGACY_TAIL


def test_linha_de_saida_de_outra_excecao_continua_so_com_o_tipo(closed_gate):
    assert closed_gate(KeyError("GitHub HTTP failure")) == "delivery gate closed: KeyError" + LEGACY_TAIL


def _literal_messages_in(source):
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) in {"require", "ValueError", "__init__"}:
            for argument in node.args[-1:]:
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    found.add(argument.value)
    return found


def _literal_messages():
    return set().union(*(_literal_messages_in(path.read_text()) for path in sorted(TREE.rglob("*.py"))))


def test_coletor_de_literais_enxerga_require_valueerror_e_o_construtor_da_excecao_e_ignora_valores():
    source = (
        "class Falha(ValueError):\n"
        "    def __init__(self, status):\n"
        "        super().__init__('mensagem do construtor')\n"
        "require(ok, 'mensagem do require')\n"
        "raise ValueError('mensagem do valueerror')\n"
        "require(ok, f'com valor {x}')\n"
        "require(ok, 'a' + x)\n"
    )
    assert _literal_messages_in(source) == {"mensagem do construtor", "mensagem do require", "mensagem do valueerror"}


def test_lista_de_codigos_so_tem_literais_do_contrato_sem_valores():
    codes = runtime.REFUSAL_CODES
    assert codes and all(re.fullmatch(r"[A-Za-z0-9 /;=_-]{1,60}", code) for code in codes)
    assert not any(re.search(r"[0-9a-f]{12}|[0-9]{6}", code) for code in codes)
    assert set(codes) <= _literal_messages()


def test_linha_de_saida_de_require_do_gate_mostra_o_literal_e_o_local(closed_gate, monkeypatch):
    from tools.cnesdata_delivery import contract

    def admission(role):
        contract.require(False, "pinned actual toolchain")
    monkeypatch.setattr(runtime, "admission", admission)
    with pytest.raises(SystemExit) as closed:
        runtime.main("plan")
    line = str(closed.value)
    assert line.startswith("delivery gate closed: ValueError (pinned actual toolchain) at ")
    assert "contract.py:" in line and line.endswith(LEGACY_TAIL)


@pytest.mark.parametrize("message", ["arn:aws:iam::111122223333:role/gate", "https://example.test/a",
                                     "account 111122223333", "x sha256:" + "ab" * 32])
def test_linha_de_saida_de_require_com_dado_privado_mostra_so_o_local(closed_gate, monkeypatch, message):
    from tools.cnesdata_delivery import contract

    def admission(role):
        contract.require(False, message)
    monkeypatch.setattr(runtime, "admission", admission)
    with pytest.raises(SystemExit) as closed:
        runtime.main("plan")
    line = str(closed.value)
    assert line.startswith("delivery gate closed: ValueError at ") and message not in line
