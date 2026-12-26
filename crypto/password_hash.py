"""Secure password hashing and verification using Argon2id."""

# PasswordHasher manages Argon2id parameters and hash formatting.
from argon2 import PasswordHasher
# VerifyMismatchError indicates that an entered password is incorrect.
from argon2.exceptions import VerifyMismatchError


ph = PasswordHasher(
    # time_cost controls the number of Argon2 work iterations.
    time_cost=3,
    # memory_cost uses 64 MiB to make guessing passwords more expensive.
    memory_cost=65536,
    # parallelism controls how many parallel work units are used.
    parallelism=4,
    # hash_len is the length of the resulting password digest.
    hash_len=32,
    # salt_len is the random salt length added to each password.
    salt_len=16,
)


def hash_password(password: str) -> str:
    """Create a salted Argon2id hash from a plaintext password."""
    # ph.hash generates a random salt and includes settings and salt in the result.
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Return True only when password matches the stored Argon2id hash."""
    try:
        # Argon2 verifies the password using the settings and salt in password_hash.
        return ph.verify(password_hash, password)
    except VerifyMismatchError:
        # A mismatch means the entered password is not the original password.
        return False
