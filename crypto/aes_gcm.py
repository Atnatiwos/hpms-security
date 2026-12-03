import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_record(record: dict, key: bytes) -> dict:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    aad = b"hpms:patient_records:v1"
    ciphertext = aesgcm.encrypt(nonce, json.dumps(record).encode("utf-8"), aad)
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "aad": aad.decode("ascii"),
    }


def decrypt_record(envelope: dict, key: bytes) -> dict:
    aesgcm = AESGCM(key)
    nonce = base64.b64decode(envelope["nonce"])
    ciphertext = base64.b64decode(envelope["ciphertext"])
    plaintext = aesgcm.decrypt(nonce, ciphertext, envelope["aad"].encode("ascii"))
    return json.loads(plaintext)


def main() -> None:
    key = AESGCM.generate_key(bit_length=256)
    record = {
        "patient_id": "P-10042",
        "name": "Alex Morgan",
        "diagnosis": "Hypertension",
        "ssn": "XXX-XX-1234",
    }
    envelope = encrypt_record(record, key)
    print(json.dumps(envelope, indent=2))
    print("Decrypted:", decrypt_record(envelope, key))


if __name__ == "__main__":
    main()
