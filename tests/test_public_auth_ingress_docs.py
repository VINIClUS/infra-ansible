from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def test_main_readme_documents_safe_public_auth_reconciliation_order():
    readme = read("README")

    for expected in (
        "docker_ingress_allowlist",
        "playbooks/proxmox-mcp-service.yml",
        "playbooks/authentik-service.yml",
        "playbooks/edge-proxy-route.yml",
        "playbooks/cloudflare-dns-records.yml",
        "CLOUDFLARE_ORIGIN_CA_CERT",
        "CLOUDFLARE_ORIGIN_CA_KEY",
        "CLOUDFLARE_API_TOKEN",
        "account ID, zone ID, and target IPv4",
        "does not deploy",
    ):
        assert expected in readme


def test_service_readmes_explain_loopback_defaults_and_allowlisted_private_bind():
    mcp = read("roles/proxmox_mcp_service/README.md")
    authentik = read("roles/authentik_service/README.md")

    for contract in (mcp, authentik):
        assert "loopback" in contract
        assert "docker_ingress_allowlist" in contract
        assert "disabled by default" in contract
        assert "RFC1918" in contract
    assert "proxmox_mcp_service_listen_address" in mcp
    assert "proxmox_mcp_service_image" in mcp
    assert "digest" in mcp
    assert "authentik_service_ingress_allowlist_enabled" in authentik
