"""The API container (uid/gid 10001) reads the staged config.json through a single-file bind."""

import os
import stat

from test_personal_platform_dispatcher import runtime

FILES = {"release-manifest.json": b"{}", "compose.yml": b"services: {}\n", "config.json": b'{"k":1}'}


def staged(tmp_path, monkeypatch):
    g = runtime()
    owners = {}
    real = os.chown

    def chown(path, uid, gid, **kw):
        owners[os.path.basename(path)] = (uid, gid)
        real(path, os.getuid(), os.getgid(), **kw)

    monkeypatch.setattr(g.os, "chown", chown)
    parent = tmp_path / "staging"
    parent.mkdir(mode=0o700)
    return g, g.stage_archive(parent, dict(FILES)), owners


def test_config_do_stage_fica_legivel_pelo_grupo_do_container(tmp_path, monkeypatch):
    g, directory, owners = staged(tmp_path, monkeypatch)
    info = os.lstat(directory / "config.json")
    assert stat.S_IMODE(info.st_mode) == 0o440 and info.st_nlink == 1
    assert owners["config.json"] == g.CONTAINER_OWNER
    assert (directory / "config.json").read_bytes() == FILES["config.json"]


def test_demais_arquivos_do_stage_continuam_privados(tmp_path, monkeypatch):
    g, directory, owners = staged(tmp_path, monkeypatch)
    for name in ("release-manifest.json", "compose.yml"):
        assert stat.S_IMODE(os.lstat(directory / name).st_mode) == 0o600
        assert name not in owners
    assert stat.S_IMODE(os.lstat(directory).st_mode) == 0o700
