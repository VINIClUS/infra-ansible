"""Raiz de delivery: os compromissos de politica sao o digest do documento recodificado."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from tools.cnesdata_delivery import session_owner  # noqa: E402

OUTPUTS = (REPO / "opentofu/cnesdata-delivery/outputs.tf").read_text()
POLICY = (
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],'
    '"Resource":"*","Sid":"SinteticoLeitura","Condition":{"StringEquals":{"aws:PrincipalTag/nota":"a<b&c>d"}}},'
    '{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*","Sid":"SinteticoNegar"}]}'
)
DIGEST_RECODIFICADO = "3094b851068ba918c2aaa861d51430e1ea4c1d81d9627c0d3ea2c0a0f89426f6"
DIGEST_DOS_BYTES = "ad4db9b7dbd2d4b683dd7d0cf0b32e694983c982958ce6edbc4ecc239e6438e6"
ATRIBUTOS = {
    "application": "aws_iam_role_policy.application[0].policy",
    "application_history": "aws_iam_role_policy.application_history[0].policy",
}


def test_politica_com_version_primeiro_tem_digest_do_documento_recodificado():
    assert session_owner._terraform_document_digest(POLICY) == DIGEST_RECODIFICADO
    assert hashlib.sha256(POLICY.encode()).hexdigest() == DIGEST_DOS_BYTES != DIGEST_RECODIFICADO


@pytest.mark.parametrize("recurso", sorted(ATRIBUTOS))
def test_outputs_comprometem_o_digest_do_documento_recodificado(recurso):
    atributo = ATRIBUTOS[recurso]
    assert f"policy_sha256 = sha256(jsonencode(jsondecode({atributo})))" in OUTPUTS
    assert f"sha256({atributo})" not in OUTPUTS


def test_outputs_mantem_a_confianca_e_os_bytes_da_politica_de_coordenacao():
    assert "trust_sha256  = sha256(aws_iam_role.application[0].assume_role_policy)" in OUTPUTS
    assert "value       = var.application_promotion == null ? null : aws_iam_role_policy.application[0].policy" in OUTPUTS


@pytest.mark.parametrize("recurso", sorted(ATRIBUTOS))
def test_expressao_do_output_avaliada_no_tofu_da_o_digest_do_session_owner(recurso, tmp_path):
    atributo = ATRIBUTOS[recurso]
    [expressao] = [m for m in re.findall(r"policy_sha256\s*=\s*(sha256\(.*\))", OUTPUTS) if atributo in m]
    assert shutil.which("tofu"), "native tools required; no skip/fallback"
    done = subprocess.run(["tofu", "console"], input=expressao.replace(atributo, json.dumps(POLICY)),
                          cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == json.dumps(session_owner._terraform_document_digest(POLICY))
