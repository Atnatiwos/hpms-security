"""Patient authentication, TOTP multi-factor checks, and JWT authorization."""

# datetime and timedelta create issued-at and expiration timestamps.
from datetime import datetime, timedelta, timezone
# wraps preserves a decorated endpoint's metadata and name.
from functools import wraps

import jwt
import pyotp

from crypto.password_hash import verify_password


"""JWT signing secret; it must be replaced in a real deployment."""
JWT_SECRET = "demo-secret-change-in-production"
"""Algorithm explicitly allowed when creating and decoding tokens."""
JWT_ALGORITHM = "HS256"
# Demo users include password, role, TOTP secret, and owned-record metadata.
USERS = {
    "patient1": {
        "password_hash": "",
        "role": "Patient",
        "totp_secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        "owned_records": {"P-10042"},
    },
    "clinician1": {
        "password_hash": "",
        "role": "Clinician",
        "totp_secret": "KRSXG5DSNFXGOIDBKRSXG5DSNFXGOIDB",
        "owned_records": {"P-10042", "P-10043"},
    },
    "admin1": {
        "password_hash": "",
        "role": "Admin",
        "totp_secret": "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK",
        "owned_records": set(),
    },
}


def login(username: str, password: str, totp_code: str) -> dict | None:
    """Authenticate an existing user with password and TOTP, then issue a JWT."""
    # Do not return user details or issue a token if the account is unknown.
    user = USERS.get(username)
    if not user or not user["password_hash"]:
        return None
    # Argon2 verifies that the supplied password matches the stored hash.
    if not verify_password(user["password_hash"], password):
        return None
    # valid_window=1 allows one small time-step difference for clock drift.
    if not pyotp.TOTP(user["totp_secret"]).verify(totp_code, valid_window=1):
        return None
    # The claims identify the user and role and limit token lifetime to 15 minutes.
    payload = {
        "sub": username,
        "role": user["role"],
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return {"access_token": token, "token_type": "Bearer"}


def secure_decode(token: str) -> dict:
    """Validate JWT claims and allow only the project's configured HMAC algorithm."""
    # Explicit allow-list prevents algorithm confusion and the "none" attack.
    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"], options={"require": ["sub", "role", "exp"]})


def require_role(required_role: str):
    """Create a decorator that rejects claims without the required role."""
    def decorator(endpoint):
        # wraps makes protected look like the original endpoint to callers.
        @wraps(endpoint)
        def protected(current_claims: dict, *args, **kwargs):
            # Compare the role claim before allowing the endpoint to execute.
            if current_claims.get("role") != required_role:
                return {"error": "Forbidden"}, 403
            # Authorized requests call the original endpoint normally.
            return endpoint(*args, **kwargs)
        return protected
    return decorator


@require_role("Admin")
def admin_update_record(record_id: str) -> dict:
    return {"status": "updated", "record_id": record_id}
