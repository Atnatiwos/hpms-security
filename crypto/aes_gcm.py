"""AES-256-GCM encryption helpers for an HPMS patient record."""

# Base64 converts binary nonce and ciphertext values into portable text.
import base64
# JSON provides a consistent text representation for the Python record.
import json
# os.urandom creates the cryptographically secure random nonce.
import os

# AESGCM provides authenticated encryption using a 256-bit key.
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_record(record: dict, key: bytes) -> dict:
    """Encrypt and authenticate a patient record."""
    # AESGCM performs both encryption and authentication with the supplied key.
    aesgcm = AESGCM(key)
    # A unique random nonce prevents reuse of the encryption stream.
    nonce = os.urandom(12)
    # AAD authenticates record metadata; it is not hidden inside the ciphertext.
    aad = b"hpms:patient_records:v1"
    # Convert the dictionary to UTF-8 JSON before encrypting it.
    ciphertext = aesgcm.encrypt(nonce, json.dumps(record).encode("utf-8"), aad)
    # Return Base64 text so the encrypted values can be stored or transmitted as JSON.
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "aad": aad.decode("ascii"),
    }


def decrypt_record(envelope: dict, key: bytes) -> dict:
    """Decrypt and authenticate an encrypted patient-record envelope."""
    # Recreate the AES-GCM cipher using the same secret key.
    aesgcm = AESGCM(key)
    # Decode the text fields back into the binary nonce and ciphertext.
    nonce = base64.b64decode(envelope["nonce"])
    ciphertext = base64.b64decode(envelope["ciphertext"])
    # Authentication fails if the key, nonce, ciphertext, or AAD was changed.
    plaintext = aesgcm.decrypt(nonce, ciphertext, envelope["aad"].encode("ascii"))
    # Convert the recovered UTF-8 JSON text back to a Python dictionary.
    return json.loads(plaintext)


def main() -> None:
    """Run a small standalone AES-GCM encryption demonstration."""
    # A 256-bit key is exactly 32 bytes.
    key = AESGCM.generate_key(bit_length=256)
    # This sample record represents a patient and sensitive medical data.
    record = {
        "patient_id": "P-10042",
        "name": "Alex Morgan",
        "diagnosis": "Hypertension",
        "ssn": "XXX-XX-1234",
    }
    # Encrypt the sample record.
    envelope = encrypt_record(record, key)
    # Show the Base64 envelope and verify that decryption restores the record.
    print(json.dumps(envelope, indent=2))
    print("Decrypted:", decrypt_record(envelope, key))


if __name__ == "__main__":
    main()
