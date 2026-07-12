# Docker ingress allowlist

This disabled-by-default role protects one Docker-published TCP port inside a
dedicated LXC. It owns one approved filter chain and one exact jump from
`DOCKER-USER`; it never flushes `DOCKER-USER`, changes another chain, or changes
a built-in policy.

When enabled, set an approved `docker_ingress_allowlist_chain_name`, one exact
RFC1918 `docker_ingress_allowlist_source_ipv4`, and port `3100` or `9000`.
Established connections are accepted first, that source is accepted for the
exact port, other sources are dropped only for that port, and all other traffic
returns to Docker's policy.

The oneshot unit runs after Docker and remains active. Disabling or stopping the
unit does not remove rules; this avoids implicitly opening the published port.
