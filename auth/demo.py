from crypto.password_hash import hash_password
from auth.auth import USERS, login, secure_decode, admin_update_record
from auth.idor import vulnerable_get_record, secure_get_record
import pyotp


USERS["patient1"]["password_hash"] = hash_password("PatientPass123!")
user = USERS["patient1"]
totp_code = pyotp.TOTP(user["totp_secret"]).now()

session = login("patient1", "PatientPass123!", totp_code)
print("Login + MFA + JWT:", bool(session))

claims = secure_decode(session["access_token"])
print("JWT decoded:", claims)
print("IDOR vulnerable result:", vulnerable_get_record("P-10043"))
print("IDOR secure cross-owner result:", secure_get_record("P-10043", "patient1"))

admin_result = admin_update_record({"role": "Patient"}, "P-10042")
print("Patient RBAC denial:", admin_result)
