#!/usr/bin/env python3
"""Validate the exact cross-repository Proxmox MCP release event."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_PREFIX = "ghcr.io/viniclus/proxmox-mcp-broker@"
PAYLOAD_KEYS = {"schema", "app_sha", "image_ref", "image_digest"}


def validate_event_file(path: Path) -> tuple[str, str]:
    event = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(event, dict) or event.get("action") != "proxmox-mcp-release":
        raise ValueError("event action is not proxmox-mcp-release")
    payload = event.get("client_payload")
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_KEYS:
        raise ValueError("release payload has an unexpected schema")
    if payload["schema"] != 1:
        raise ValueError("release payload schema is not supported")

    app_sha = payload["app_sha"]
    image_digest = payload["image_digest"]
    image_ref = payload["image_ref"]
    if not isinstance(app_sha, str) or not SHA_RE.fullmatch(app_sha):
        raise ValueError("app_sha must be 40 lowercase hexadecimal characters")
    if not isinstance(image_digest, str) or not DIGEST_RE.fullmatch(image_digest):
        raise ValueError("image_digest must be an exact sha256 digest")
    if not isinstance(image_ref, str) or image_ref != IMAGE_PREFIX + image_digest:
        raise ValueError("image_ref does not match the approved repository and digest")
    return app_sha, image_digest


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        raise ValueError("exactly one GitHub event path is required")
    validate_event_file(Path(argv[1]))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except (json.JSONDecodeError, OSError, ValueError) as error:
        print(f"validate-proxmox-mcp-dispatch: {error}", file=sys.stderr)
        raise SystemExit(1)
