import json
from pathlib import Path

import pytest

from tools.deploy import validate_proxmox_mcp_dispatch as validator


SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "a" * 64
IMAGE_REF = f"ghcr.io/viniclus/proxmox-mcp-broker@{DIGEST}"


def valid_event() -> dict:
    return {
        "action": "proxmox-mcp-release",
        "client_payload": {
            "schema": 1,
            "app_sha": SHA,
            "image_ref": IMAGE_REF,
            "image_digest": DIGEST,
        },
    }


def test_accepts_the_exact_release_payload(tmp_path):
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(valid_event()), encoding="utf-8")

    assert validator.validate_event_file(event_path) == (SHA, DIGEST)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda event: event.update(action="other"),
        lambda event: event["client_payload"].update(schema=2),
        lambda event: event["client_payload"].update(app_sha="main"),
        lambda event: event["client_payload"].update(app_sha=SHA.upper()),
        lambda event: event["client_payload"].update(image_digest="sha256:bad"),
        lambda event: event["client_payload"].update(
            image_ref="ghcr.io/attacker/image@" + DIGEST
        ),
        lambda event: event["client_payload"].update(
            image_ref="ghcr.io/viniclus/proxmox-mcp-broker@sha256:" + "b" * 64
        ),
        lambda event: event["client_payload"].update(extra="not-allowed"),
    ],
)
def test_rejects_malformed_or_mismatched_release_payload(tmp_path, mutation):
    event = valid_event()
    mutation(event)
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event), encoding="utf-8")

    with pytest.raises(ValueError):
        validator.validate_event_file(event_path)
