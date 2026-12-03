from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
import pyotp

from crypto.password_hash import verify_password


JWT_SECRET = "demo-secret-change-in-production"
JWT_ALGORITHM = "HS256"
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
    user = USERS.get(username)
    if not user or not user["password_hash"]:
        return None
    if not verify_password(user["password_hash"], password):
        return None
    if not pyotp.TOTP(user["totp_secret"]).verify(totp_code, valid_window=1):
        return None
    payload = {
        "sub": username,
        "role": user["role"],
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return {"access_token": token, "token_type": "Bearer"}


def secure_decode(token: str) -> dict:
    # Explicit allow-list prevents algorithm confusion and the "none" algorithm attack.
    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"], options={"require": ["sub", "role", "exp"]})


def require_role(required_role: str):
    def decorator(endpoint):
        @wraps(endpoint)
        def protected(current_claims: dict, *args, **kwargs):
            if current_claims.get("role") != required_role:
                return {"error": "Forbidden"}, 403
            return endpoint(*args, **kwargs)
        return protected
    return decorator


@require_role("Admin")
def admin_update_record(record_id: str) -> dict:
    return {"status": "updated", "record_id": record_id}
