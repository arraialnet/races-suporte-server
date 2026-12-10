# TLS staging plan

This is a host HAProxy configuration template, not a command to replace the existing reverse proxy. Proposed dedicated public TCP ports: 24443 (HTTPS API) and 22118 (TLS relay). Internal HTTPS 24444 is bound to loopback only. Check conflicts with ss -lntup and existing OCI/security rules first. Do not expose 18083, 22117, 22119 or console ports.

Choose DNS names and obtain trusted certificates independently. For the internal API hostname, configure host-local resolution to 127.0.0.1 (including from the host-network relay container) without changing public DNS resolution; validate actual container resolution before starting relay. Use the same certificate hostname in RACES_INTERNAL_URL with port 24444. Public client endpoint uses port 24443 and path /index.php. The relay endpoint uses its own certificate hostname and port 22118. Do not turn off certificate verification.

HAProxy replaces incoming X-Forwarded-For. Apache must trust ONLY the actual Docker bridge gateway address used by host-to-container traffic; verify it from container network and request logs before configuring RemoteIPInternalProxy. Until this is done the API will see the proxy as the client and rate limiting will be shared. Never trust an entire arbitrary subnet or an incoming client-provided header.

Validate using haproxy -c -f <staging-config>; do not overwrite existing system HAProxy or Traefik config. Confirm that public /internal.php is denied, internal endpoint is not reachable externally, invalid tokens fail, and certificate validation succeeds. Rate limits are initial staging values, not production sizing guarantees. Review TLS renewal, connection limits, and monitoring before launch.

The original RustDesk protocol remains a separate compatibility service. Do not publish the authenticated relay as a conventional RustDesk relay.
