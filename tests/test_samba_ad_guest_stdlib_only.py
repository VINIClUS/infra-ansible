"""The S1 guest bootstrap runs on PVE nodes that only guarantee the standard library."""
import json
from pathlib import Path
import re
import subprocess
import sys

import yaml

from test_samba_ad_guest import request as lab_request
from test_samba_ad_pilots import pilot_request

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "roles/samba_ad_guest/tasks/main.yml"
LOOKUP = re.compile(r"\{\{ lookup\('ansible\.builtin\.file', playbook_dir ~ '/\.\./([^']+)'\) \| to_json \}\}")
# Installed before the real bootstrap, as a node without PyYAML would behave.
BLOCK_YAML = """
import sys
class _NoYaml:
    def find_spec(self, name, path=None, target=None):
        if name == "yaml" or name.startswith("yaml."):
            raise ModuleNotFoundError("No module named 'yaml'", name="yaml")
sys.meta_path.insert(0, _NoYaml())
"""


def bootstrap():
    tasks = yaml.safe_load(TASKS.read_text())
    task = next(t for t in tasks if t["name"].startswith("Run the dedicated"))
    script = task["ansible.builtin.command"]["argv"][2]
    return LOOKUP.sub(lambda m: json.dumps((ROOT / m.group(1)).read_text()), script)


def run_without_yaml(tmp_path, payload):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    # Isolated interpreter (-I): no PYTHONPATH, no user site; PATH has no pvesh, so a
    # run that gets past module loading ends in the lifecycle's own suppressed failure.
    return subprocess.run(
        [sys.executable, "-I", "-c", BLOCK_YAML + bootstrap(), "--check"],
        input=json.dumps(payload), capture_output=True, text=True, env={"PATH": str(fake_bin)}, check=False)


def assert_reached_lifecycle(result):
    assert "ModuleNotFoundError" not in result.stderr, result.stderr
    assert "No module named" not in result.stderr, result.stderr
    assert result.returncode == 2 and result.stderr.startswith("S1 failed (values suppressed)"), result.stderr


def test_blocker_really_hides_yaml():
    result = subprocess.run([sys.executable, "-I", "-c", BLOCK_YAML + "import yaml"],
                            capture_output=True, text=True, check=False)
    assert result.returncode != 0 and "No module named 'yaml'" in result.stderr


def test_non_pilot_s1_lifecycle_needs_no_pyyaml(tmp_path):
    assert_reached_lifecycle(run_without_yaml(tmp_path, lab_request()))


def test_pilot_request_validation_needs_no_pyyaml(tmp_path):
    payload = pilot_request()[0]["substrate"]
    assert_reached_lifecycle(run_without_yaml(tmp_path, payload))
