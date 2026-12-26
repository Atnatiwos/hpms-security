"""
Step-by-step demonstration of the HPMS cryptography features.

This script shows three independent security mechanisms:
1. AES-256-GCM encrypts and decrypts a patient record.
2. Argon2id creates a password hash and checks correct and wrong passwords.
3. ECDSA P-256 creates a digital signature and detects a changed transaction.
"""

# os provides access to the operating system random-number generator.
# The random bytes are used as a secret AES-256 key.
import os

# json is used to turn Python dictionaries into readable formatted text.
import json

# ec provides elliptic-curve cryptography classes, including P-256.
from cryptography.hazmat.primitives.asymmetric import ec

# Import the HPMS encryption, password hashing, and signature helpers.
from aes_gcm import decrypt_record, encrypt_record
from password_hash import hash_password, verify_password
from ecdsa_signature import sign_payload, verify_payload


# Print a separator and the demo title so the terminal output is easy to read.
print("=" * 72)
print("HPMS CRYPTOGRAPHY DEMO")
print("=" * 72)


# ---------------------------------------------------------------------------
# 1. AES-256-GCM
# ---------------------------------------------------------------------------
print("\n1. AES-256-GCM encrypted patient record")

# AES-256 requires a 32-byte (256-bit) secret key. os.urandom generates
# unpredictable random bytes suitable for a temporary demo key.
key = os.urandom(32)

# This dictionary represents sensitive patient information before encryption.
record = {
    "patient_id": "P-10042",
    "name": "Alex Morgan",
    "diagnosis": "Hypertension",
}

# indent=2 makes the JSON display multiple readable lines in the terminal.
print("Plaintext record:")
print(json.dumps(record, indent=2))

# encrypt_record:
# - creates a random 12-byte nonce;
# - encrypts the patient record;
# - creates an authentication tag to detect ciphertext changes;
# - returns nonce, ciphertext, and AAD as a dictionary.
envelope = encrypt_record(record, key)

# The ciphertext should remain unreadable, while the nonce and AAD are
# metadata needed for decryption and authentication.
print("Encrypted envelope:")
print(json.dumps(envelope, indent=2))

# decrypt_record reverses the operation. It succeeds only if the key, nonce,
# ciphertext, and AAD are unchanged and valid.
decrypted_record = decrypt_record(envelope, key)
print("Decrypted record:")
print(json.dumps(decrypted_record, indent=2))


# ---------------------------------------------------------------------------
# 2. Argon2id password verification
# ---------------------------------------------------------------------------
print("\n2. Argon2id password verification")

# The password should never be stored directly. Use it only to calculate a
# salted Argon2id hash, which is resistant to brute-force attacks.
password = "CorrectHorseBatteryStaple!"

# hash_password creates a random salt and stores Argon2 settings together
# with the hash. The same hash can later verify a supplied password.
password_hash = hash_password(password)

# A $argon2id$ value contains the algorithm, parameters, salt, and hash.
# Printing the full value demonstrates what would be stored in a database.
print("Password hash:")
print(password_hash)

# Re-entering the exact password must produce a valid verification result.
print(
    "Correct password result:",
    "VALID" if verify_password(password_hash, password) else "INVALID",
)

# A different password must fail verification. Argon2id performs work while
# checking it, helping limit the speed of repeated password guesses.
print(
    "Wrong password result:",
    "VALID" if verify_password(password_hash, "WrongPassword!") else "INVALID",
)


# ---------------------------------------------------------------------------
# 3. ECDSA P-256 digital signature
# ---------------------------------------------------------------------------
print("\n3. ECDSA P-256 signed transaction")

# Generate a private key. The private key must be kept secret because anyone
# who possesses it could create signatures that appear to come from the owner.
private_key = ec.generate_private_key(ec.SECP256R1())

# Derive the public key from the private key. The public key can be shared
# because it cannot be used to create a valid signature.
public_key = private_key.public_key()

# This dictionary represents a health-information update that was authorized
# by a specific clinician.
transaction = {
    "patient_id": "P-10042",
    "change": "blood-pressure=118/76",
    "clinician": "DR-8",
}

print("Transaction:")
print(json.dumps(transaction, indent=2))

# sign_payload canonicalizes the dictionary, hashes it with SHA-256, and signs
# the hash using ECDSA P-256. A signature proves that the private-key owner
# authorized the exact canonical transaction.
signature = sign_payload(transaction, private_key)
print("Signature created: yes")

# Verify the signature using the public key. Verification should succeed only
# because the transaction has not changed since signing.
print(
    "ECDSA P-256 verification:",
    "VALID" if verify_payload(transaction, signature, public_key) else "INVALID",
)

# Make a separate copy of the transaction before changing it. The original
# transaction must remain unchanged so it can be compared with the tampered copy.
tampered_transaction = dict(transaction)
tampered_transaction["change"] = "blood-pressure=200/100"

print("Tampered transaction:")
print(json.dumps(tampered_transaction, indent=2))

# The signature is for the original transaction, so verification of the changed
# transaction must fail. This demonstrates integrity protection.
print(
    "Tampered verification:",
    "VALID"
    if verify_payload(tampered_transaction, signature, public_key)
    else "INVALID",
)

# Print a final separator to clearly mark the end of the demonstration.
print("=" * 72)
