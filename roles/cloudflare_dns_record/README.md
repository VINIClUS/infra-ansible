# Cloudflare DNS record

This disabled-by-default localhost role reconciles exactly two proxied `A`
records: `auth.vinisantana.com` and `mcp.proxmox.vinisantana.com`. Account ID,
zone ID, and the exact IPv4 target come only from private inventory. The
existing `CLOUDFLARE_API_TOKEN` environment variable supplies the API token and
is never logged.

The role lists by exact name without filtering out conflicting types. An absent
name is created. One record with the expected type and content is left alone or
patched only to restore proxied automatic-TTL fields. Multiple records or a
different type/content fail before mutation. The role has no overwrite, delete,
or TLS-disable path, and verifies every mutation by an exact GET readback.
