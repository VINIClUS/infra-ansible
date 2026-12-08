"""RUNNER_TEMP privado antes do execute do host gate (S34, run 48009267811)."""
import os
import subprocess
from pathlib import Path

import pytest
import yaml
from test_personal_platform_dispatcher import runtime

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-cnesdata-host-deploy-gate.yml"


def _steps():
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["execute"]["steps"]


def _private_step(steps):
    return next(s for s in steps if s.get("id") == "private-runner-temp")


def test_runner_temp_publico_recusa_o_registro_da_tentativa(tmp_path):
    g = runtime()
    temp = tmp_path / "_temp"
    temp.mkdir(mode=0o755)
    os.chmod(temp, 0o755)
    with pytest.raises(ValueError, match="insecure directory"):
        g.durable(temp / "cnesdata-host-attempt.json", b"{}\n", immutable=True)


def test_execute_torna_o_runner_temp_privado_antes_do_gate():
    steps = _steps()
    ids = [s.get("id") for s in steps]
    assert ids.index("private-runner-temp") < ids.index("gate")
    assert ids.index("private-runner-temp") == 0


def test_passo_do_runner_temp_deixa_o_registro_da_tentativa_passar(tmp_path):
    g = runtime()
    temp = tmp_path / "_temp"
    temp.mkdir()
    os.chmod(temp, 0o755)
    step = _private_step(_steps())
    assert step["shell"] == "bash"
    done = subprocess.run(["bash", "-c", step["run"]], env={"RUNNER_TEMP": str(temp), "PATH": os.environ["PATH"]},
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    assert temp.stat().st_mode & 0o777 == 0o700
    g.durable(temp / "cnesdata-host-attempt.json", b"{}\n", immutable=True)
    assert (temp / "cnesdata-host-attempt.json").read_bytes() == b"{}\n"
