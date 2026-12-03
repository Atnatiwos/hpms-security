# STRIDE Threat Model

## Critical data flows

1. **F1 - User Login:** browser or mobile client to login/MFA API, crossing the DMZ and application zone.
2. **F2 - View Record:** browser to `GET /api/record/{id}`, then the application zone to AES-GCM patient data.
3. **F3 - Update Record:** clinician client to update API and signed audit store.

| Flow | STRIDE | Specific threat | Mitigation |
|---|---|---|---|
| F1 | Spoofing | Stolen or guessed credentials are used to impersonate a patient or clinician | Argon2id password hashing, MFA TOTP, JWT with short expiry, account lockout/rate limits |
| F1 | Tampering | A login request or JWT is modified in transit | TLS 1.3, signed HS256 JWT, replay-resistant expiry |
| F2 | Repudiation | A user denies viewing a sensitive record | Authentication audit events with immutable timestamps and signed audit records |
| F2 | Information Disclosure | Unauthorized user reads a record through the API or data layer | Ownership check/IDOR control, AES-256-GCM at rest, least-privilege database account |
| F3 | Denial of Service | Record update endpoint is flooded | WAF, rate limiting, IDS/IPS, autoscaling and application circuit breakers |
| F3 | Elevation of Privilege | Support or patient role invokes an admin-only update | RBAC decorator, server-side authorization, deny-by-default policy |
