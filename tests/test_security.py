import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.aes_gcm import decrypt_record, encrypt_record
from crypto.password_hash import hash_password, verify_password
from crypto.ecdsa_signature import sign_payload, verify_payload
from auth.idor import secure_get_record, vulnerable_get_record


class SecurityTests(unittest.TestCase):
    def test_aes_gcm_round_trip_and_tamper_rejection(self):
        key = AESGCM.generate_key(bit_length=256)
        record = {"patient_id": "P-10042", "name": "Alex Morgan"}
        envelope = encrypt_record(record, key)
        self.assertEqual(decrypt_record(envelope, key), record)
        envelope["ciphertext"] = "A" * len(envelope["ciphertext"])
        with self.assertRaises(Exception):
            decrypt_record(envelope, key)

    def test_argon2id_hash_and_verify(self):
        value = hash_password("StrongPassword!123")
        self.assertTrue(verify_password(value, "StrongPassword!123"))
        self.assertFalse(verify_password(value, "wrong-password"))

    def test_ecdsa_signature_and_tamper_rejection(self):
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        payload = {"patient_id": "P-10042", "change": "118/76"}
        signature = sign_payload(payload, private_key)
        self.assertTrue(verify_payload(payload, signature, public_key))
        payload["change"] = "200/100"
        self.assertFalse(verify_payload(payload, signature, public_key))

    def test_idor_secure_code_blocks_cross_owner(self):
        self.assertIn("diagnosis", vulnerable_get_record("P-10043"))
        self.assertEqual(
            secure_get_record("P-10043", "patient1"),
            {"error": "Forbidden"},
        )


if __name__ == "__main__":
    unittest.main()
