import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from aes_gcm import decrypt_record, encrypt_record
from password_hash import hash_password, verify_password
from ecdsa_signature import sign_payload, verify_payload


key = os.urandom(32)
record = {"patient_id": "P-10042", "name": "Alex Morgan", "diagnosis": "Hypertension"}
envelope = encrypt_record(record, key)

password_hash = hash_password("CorrectHorseBatteryStaple!")
private_key = ec.generate_private_key(ec.SECP256R1())
public_key = private_key.public_key()
transaction = {"patient_id": "P-10042", "change": "blood-pressure=118/76", "clinician": "DR-8"}

print("AES-GCM decrypt:", decrypt_record(envelope, key))
print("Argon2id verify:", verify_password(password_hash, "CorrectHorseBatteryStaple!"))
signature = sign_payload(transaction, private_key)
print("ECDSA P-256 verify:", verify_payload(transaction, signature, public_key))
