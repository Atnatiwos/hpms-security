"""ECDSA P-256 signing and verification helpers."""

# json provides canonical payload serialization.
import json
# base64 makes DER signatures readable and portable in demo output.
import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


def canonicalize_payload(payload: dict) -> bytes:
    """Serialize a payload consistently before signing or verification."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_payload(payload: dict, private_key) -> bytes:
    """Create an ECDSA SHA-256 signature using the private key."""
    # Canonicalization ensures equivalent dictionaries always produce one byte sequence.
    canonical = canonicalize_payload(payload)
    # Sign the canonical bytes rather than signing the Python dictionary directly.
    return private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))


def verify_payload(payload: dict, signature: bytes, public_key) -> bool:
    """Return True if the public key verifies the payload signature."""
    # Serialize identically to the signing operation.
    canonical = canonicalize_payload(payload)
    try:
        # Verification recomputes the SHA-256 ECDSA result.
        public_key.verify(signature, canonical, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        # Any payload, signature, or key mismatch causes verification to fail.
        return False


def main() -> None:
    print("=" * 72)
    print("ECDSA P-256 SIGNATURE DEMO")
    print("=" * 72)

    payload = {
        "patient_id": "P-10042",
        "change": "blood-pressure=118/76",
        "clinician": "DR-8",
    }
    print("\nStep 1 - Original payload")
    print(json.dumps(payload, indent=2))

    canonical = canonicalize_payload(payload)
    print("\nStep 2 - Canonical JSON (sorted keys, no extra whitespace)")
    print(canonical.decode("utf-8"))
    print("Canonical bytes:", len(canonical))

    print("\nStep 3 - Generate an ECDSA P-256 key pair")
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    print("Curve: P-256 (SECP256R1)")
    print("Public key:")
    print(public_pem)

    print("Step 4 - Hash the canonical payload with SHA-256 and sign")
    signature = sign_payload(payload, private_key)
    print("Signature format: DER")
    print("Signature length:", len(signature), "bytes")
    print("Signature (base64):", base64.b64encode(signature).decode("ascii"))

    print("\nStep 5 - Verify the original payload")
    original_valid = verify_payload(payload, signature, public_key)
    print("Verification result:", "VALID" if original_valid else "INVALID")

    tampered_payload = dict(payload)
    tampered_payload["change"] = "blood-pressure=200/100"
    print("\nStep 6 - Tamper with the signed payload")
    print(json.dumps(tampered_payload, indent=2))
    print("Tampered verification result:",
          "VALID" if verify_payload(tampered_payload, signature, public_key) else "INVALID")

    print("\nStep 7 - Final result")
    print("Original payload accepted:", original_valid)
    print("Tampered payload rejected:",
          not verify_payload(tampered_payload, signature, public_key))
    print("=" * 72)


if __name__ == "__main__":
    main()
