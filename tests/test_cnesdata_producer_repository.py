"""The producer identity has one value per language and agrees everywhere it is spelled out."""
import re
from pathlib import Path

from tools.cnesdata_delivery import contract as c, ext2_transport, host_gate

ROOT = Path(__file__).resolve().parents[1]
OWNER, NAME = c.PRODUCER_REPOSITORY.split("/")
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("reusable-cnesdata-*.yml")) + [
    ROOT / ".github/workflows/cnesdata-producers.yml",
    ROOT / ".github/workflows/cnesdata-baseline-commitments.yml",
]
TOFU = ROOT / "opentofu/cnesdata-delivery"
SCANNED = [*sorted((ROOT / "tools/cnesdata_delivery").rglob("*.py")), *WORKFLOWS, *sorted(TOFU.glob("*.tf"))]
# Files that may spell the identity literally; everything else must go through the constant.
ALLOWLIST = {
    "tools/cnesdata_delivery/contract.py",
    "tools/cnesdata_delivery/host_gate.py",
    "tools/cnesdata_delivery/ext2_transport.py",
    "opentofu/cnesdata-delivery/oidc.tf",
    *(str(path.relative_to(ROOT)) for path in WORKFLOWS),
}
SLASHED = re.compile(r"VINIClUS/([A-Za-z0-9_.-]+)")
SPLIT = re.compile(r'owner: "VINIClUS", repo: "([A-Za-z0-9_.-]+)"')
GUARD = re.compile(r'context\.repo\.repo !== "([A-Za-z0-9_.-]+)"')


def _producer_like(value):
    return value not in {"CnesData", "personal-infra-live"} and not value.startswith("infra-ansible-")


def test_literais_standard_library_sao_iguais_a_constante():
    assert host_gate.PRODUCER_REPOSITORY == c.PRODUCER_REPOSITORY
    assert ext2_transport.PRODUCER == c.PRODUCER_REPOSITORY


def test_local_do_opentofu_e_igual_a_constante():
    text = (TOFU / "oidc.tf").read_text()
    assert re.findall(r'producer_repository = "([^"]+)"', text) == [c.PRODUCER_REPOSITORY]


def test_identidade_nos_workflows_e_igual_a_constante():
    seen = 0
    for path in WORKFLOWS:
        text = path.read_text()
        for name in [*SLASHED.findall(text), *SPLIT.findall(text), *GUARD.findall(text)]:
            if _producer_like(name):
                assert name == NAME, f"{path.name}: {name}"
                seen += 1
    assert seen > 0


def test_literal_so_aparece_na_allowlist():
    outside = []
    for path in SCANNED:
        relative = str(path.relative_to(ROOT))
        text = path.read_text()
        if relative not in ALLOWLIST and (c.PRODUCER_REPOSITORY in text or f'repo: "{NAME}"' in text):
            outside.append(relative)
    assert outside == []
