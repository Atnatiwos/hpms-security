import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature


def sign_payload(payload: dict, private_key) -> bytes:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))


def verify_payload(payload: dict, signature: bytes, public_key) -> bool:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        public_key.verify(signature, canonical, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
