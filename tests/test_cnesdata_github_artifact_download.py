"""X26: the redirected artifact blob download retries transient failures; API reads and permanent errors do not."""
import email.message
import io
import time
import urllib.error
import urllib.request
from email.utils import formatdate

import pytest

from tools.cnesdata_delivery import provenance

PATH = "repos/VINIClUS/CnesData/actions/artifacts/456/zip"
BLOB = "https://productionresultssa1.blob.core.windows.net/controlled?signature=synthetic"


def _headers(**values):
    message = email.message.Message()
    message["Date"] = formatdate(usegmt=True)
    for key, value in values.items():
        message[key] = value
    return message


class Response:
    def __init__(self, body):
        self.body, self.headers = body, _headers()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, limit=None):
        return self.body


def _http(code, **headers):
    return urllib.error.HTTPError("https://x", code, "x", _headers(**headers), io.BytesIO(b""))


class Api:
    def __init__(self, error=None):
        self.calls, self.error = 0, error

    def open(self, request, timeout=None):
        self.calls += 1
        raise self.error or _http(302, Location=BLOB)


def _client(monkeypatch, blob_steps, api_error=None):
    api, blobs, sleeps = Api(api_error), list(blob_steps), []
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: api)

    def urlopen(target, timeout=None):
        assert target == BLOB and timeout == 20
        step = blobs.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(time, "sleep", sleeps.append)
    return provenance.GitHub("synthetic-token"), api, blobs, sleeps


def test_download_do_artefato_repete_depois_de_erro_transitorio_do_blob(monkeypatch):
    client, api, blobs, sleeps = _client(monkeypatch, [_http(503), Response(b"zip")])
    assert client.read(PATH, raw=True) == b"zip"
    assert api.calls == 2 and sleeps == [2] and blobs == []


def test_download_do_artefato_repete_404_do_blob_logo_depois_do_redirect(monkeypatch):
    client, api, _, sleeps = _client(monkeypatch, [_http(404), _http(404), Response(b"zip")])
    assert client.read(PATH, raw=True) == b"zip"
    assert api.calls == 3 and sleeps == [2, 4]


def test_download_do_artefato_repete_falha_de_rede_do_blob(monkeypatch):
    client, api, _, sleeps = _client(monkeypatch, [urllib.error.URLError("reset"), Response(b"zip")])
    assert client.read(PATH, raw=True) == b"zip"
    assert api.calls == 2 and sleeps == [2]


def test_download_do_artefato_desiste_depois_de_quatro_tentativas_com_o_erro_original(monkeypatch):
    client, api, _, sleeps = _client(monkeypatch, [_http(503) for _ in range(4)])
    with pytest.raises(urllib.error.HTTPError) as error:
        client.read(PATH, raw=True)
    assert error.value.code == 503 and api.calls == 4 and sleeps == [2, 4, 8]


def test_download_do_artefato_nao_repete_erro_permanente_do_blob(monkeypatch):
    client, api, _, sleeps = _client(monkeypatch, [_http(403)])
    with pytest.raises(urllib.error.HTTPError) as error:
        client.read(PATH, raw=True)
    assert error.value.code == 403 and api.calls == 1 and sleeps == []


def test_leitura_da_api_com_erro_permanente_nao_e_repetida(monkeypatch):
    client, api, _, sleeps = _client(monkeypatch, [], api_error=_http(404))
    with pytest.raises(provenance.GitHubHTTPFailure) as error:
        client.read("repos/VINIClUS/CnesData/actions/runs/1", raw=False)
    assert error.value.status == 404 and api.calls == 1 and sleeps == []
