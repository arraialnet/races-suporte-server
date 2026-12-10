# RACES Suporte 1.0 — staging Oracle ARM64

Not production-ready. Existing RustDesk test containers may be replaced after approval; do not alter UniFi, Chatwoot, Portainer, Traefik or other services.

Prerequisites: recursive Git submodules, Docker Compose v2, available loopback ports 18083, 22117 and relay auxiliary ports, valid DNS and trusted TLS certificates. Verify existing host listeners first. Build natively on ARM64; no ARM64 build has yet been validated.

Create root-owned mode 0600 files locally (never commit or paste secrets):
* db.env: MARIADB_ROOT_PASSWORD, MARIADB_DATABASE=races, MARIADB_USER=races, MARIADB_PASSWORD.
* api.env: RACES_DB_DSN=mysql:host=db;dbname=races;charset=utf8mb4, RACES_DB_USER=races, RACES_DB_PASSWORD (same application password), RACES_RATE_SECRET, RACES_CODE_SECRET, RACES_MFA_KEY (independent random 32-byte padded base64 values), RACES_SIGN_SECRET (64-byte Ed25519 secret in padded base64), RACES_DUMMY_HASH, RACES_INTERNAL_TOKEN (64 lowercase hex).
* relay.env: RACES_INTERNAL_URL (HTTPS endpoint /internal.php), RACES_INTERNAL_TOKEN (same internal token), RACES_ISSUER_PUBLIC_KEY (corresponding 32-byte public key, padded base64).
Use dedicated HTTPS proxy routing to 127.0.0.1:18083 and TLS TCP termination to 127.0.0.1:22117. Never publish internal relay ports directly. Do not trust forwarded IP headers without explicit trusted proxy configuration. Restrict internal endpoint access and validate remote IP rate limiting before deployment. The conventional RustDesk service is a separate compatibility transport; its keys must never be used as RACES issuer keys.

Schema initialization runs only on a new database volume. Do not delete volumes to upgrade. Use `docker compose -f deploy/compose.yml config --quiet` to validate without printing secrets. Build and test in staging before exposing ports. Enrollment: `docker compose -f deploy/compose.yml exec api php /opt/races/api/bin/enroll-technician.php`. Cleanup: schedule `docker compose -f deploy/compose.yml exec -T api php /opt/races/api/bin/cleanup.php` after validation.

Pending: trusted proxy configuration, certificate setup, secret generation utility, ARM64 build and integration tests, operational backup, external and internal endpoint access controls. This manifest alone is not authorization to deploy.
