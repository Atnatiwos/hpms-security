"""Unit tests for HPMS encryption, hashing, signing, and access-control helpers."""

# unittest supplies the test discovery and assertion framework.
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.aes_gcm import decrypt_record, encrypt_record
from crypto.password_hash import hash_password, verify_password
from crypto.ecdsa_signature import sign_payload, verify_payload
from auth.idor import secure_get_record, vulnerable_get_record


class SecurityTests(unittest.TestCase):
    """Security behavior tests using one focused case per feature."""
    def test_aes_gcm_round_trip_and_tamper_rejection(self):
        # Create a random AES key and a patient record.
        key = AESGCM.generate_key(bit_length=256)
        record = {"patient_id": "P-10042", "name": "Alex Morgan"}
        # Encryption followed by decryption must recover the original record.
        envelope = encrypt_record(record, key)
        self.assertEqual(decrypt_record(envelope, key), record)
        # Replacing ciphertext data simulates unauthorized modification.
        envelope["ciphertext"] = "A" * len(envelope["ciphertext"])
        # GCM authentication must raise instead of returning a false plaintext.
        with self.assertRaises(Exception):
            decrypt_record(envelope, key)

    def test_argon2id_hash_and_verify(self):
        # Hash once, then verify both the original and an incorrect password.
        value = hash_password("StrongPassword!123")
        self.assertTrue(verify_password(value, "StrongPassword!123"))
        self.assertFalse(verify_password(value, "wrong-password"))

    def test_ecdsa_signature_and_tamper_rejection(self):
        # Generate a P-256 private key and derive its public key.
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        payload = {"patient_id": "P-10042", "change": "118/76"}
        # The signature must verify before the payload is changed.
        signature = sign_payload(payload, private_key)
        self.assertTrue(verify_payload(payload, signature, public_key))
        # Simulate a changed blood-pressure reading.
        payload["change"] = "200/100"
        # Verification must reject the signature for the changed payload.
        self.assertFalse(verify_payload(payload, signature, public_key))

    def test_idor_secure_code_blocks_cross_owner(self):
        # The vulnerable example intentionally returns the other user's record.
        self.assertIn("diagnosis", vulnerable_get_record("P-10043"))
        # The secure example compares the record owner with the logged-in user.
        self.assertEqual(
            secure_get_record("P-10043", "patient1"),
            {"error": "Forbidden"},
        )


if __name__ == "__main__":
    unittest.main()
