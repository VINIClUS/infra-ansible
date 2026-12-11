from types import SimpleNamespace

from tools.cnesdata_delivery import application_gate as g, contract as c


def _keeper(monkeypatch, checks):
    raw = c.canonical({"checks": checks})
    journal = SimpleNamespace(_observations=[{"sha256": "k"}], _observation_bytes={"k": raw})
    monkeypatch.setattr(g, "_mode_journal", lambda keeper, mode: journal)
    return object()


def test_recusa_do_modo_mostra_os_codigos_das_checagens(monkeypatch):
    keeper = _keeper(monkeypatch, ["canary=pending", "canary=routing"])
    assert g._mode_refused_checks(keeper, "unit") == " (checks: canary=pending,canary=routing)"


def test_recusa_do_modo_omite_codigo_com_dado(monkeypatch):
    keeper = _keeper(monkeypatch, ["arn:aws:iam::111122223333:role/x", "run=" + "ab" * 16, "canary=pending"])
    assert g._mode_refused_checks(keeper, "unit") == " (checks: canary=pending)"


def test_recusa_do_modo_sem_journal_legivel_nao_quebra(monkeypatch):
    def broken(keeper, mode):
        raise ValueError("terminal mode source")
    monkeypatch.setattr(g, "_mode_journal", broken)
    assert g._mode_refused_checks(object(), "unit") == ""
