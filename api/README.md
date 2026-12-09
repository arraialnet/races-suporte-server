# RACES Support API (development)

Not ready for public deployment. PHP 8.1+ (64-bit), PDO MySQL, sodium, MariaDB 10.11. Apply schema files in numeric order. Serve ONLY api/public as document root; configure trusted TLS termination to set HTTPS=on and propagate Authorization. Do not trust client forwarding headers. Use UTC, disable PHP error display, and never log bodies or authorization headers. Configure request/body and connection limits at proxy. Set independent secrets outside Git:
- RACES_DB_DSN, RACES_DB_USER, RACES_DB_PASSWORD
- RACES_RATE_SECRET, RACES_CODE_SECRET, RACES_MFA_KEY: independent random 32-byte values, standard padded base64.
- RACES_SIGN_SECRET: 64-byte sodium Ed25519 signing secret, standard padded base64. Supply corresponding public key to Rust verifier (not the RustDesk server's own key).
- RACES_DUMMY_HASH: password hash of random dummy credential using same algorithm/cost as real accounts.

All calls POST JSON to index.php; no query string credentials. Login: op=login,email,password,otp; returns token, expires_in. Technician requests use Authorization: Bearer <token>. Logout and revoke (session) require bearer. Other actions require endpoint proof:
1. POST op=challenge,action,key (standard base64 32-byte endpoint public key), action fields below.
2. Sign exact bytes RACES-API-V2-PROOF followed by NUL, action ASCII, NUL, raw 32-byte public key, raw SHA256(context), raw decoded nonce, using endpoint private Ed25519 key.
3. POST op=<action>, same key and fields, nonce and proof (standard padded base64). Challenge expires in 30s and is single-use.

Action / fields / canonical context:
- issue: authenticated technician, no extra fields, empty context.
- claim: code (six ASCII digits), context = code.
- consent, status, end: session (32 lowercase hex), context = session.
- grant: session and audience (hbbs or hbbr), context = session + ':' + audience.

Claim returns session and status, including technician display name. UI must show that name and obtain explicit consent before calling consent. Grant returns payload (base64 exact JSON bytes), signature (base64 Ed25519), expires_at (Unix seconds). Signatures alone do not authorize a live transport: verify fresh endpoint proof, complementary roles, active session state and revocation at both HBBS and HBBR. Never use code as a transport password.

Initial limits: 8 claims per IP/key per 10 minutes, 100 globally per 10 minutes; these are conservative development defaults, not guarantees against abuse. Tune for expected support volume. Configure trusted proxy IP handling, upstream denial-of-service protection, and cleanup jobs for expired challenges, codes, tokens and rate buckets before deployment. A global limit can be exhausted by attackers; monitor and tune. Revalidate permissions for live sessions. No legacy public fallback.

Pending: technician enrollment CLI, database integration tests, live transport integration, Windows client implementations, private internal server authorization interface, operational monitoring, key rotation, security review. Do not deploy current branch as a functioning remote support server.
