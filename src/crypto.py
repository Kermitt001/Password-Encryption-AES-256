import os
import secrets
import hashlib
from typing import Tuple, Optional
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Constants
KDF_SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16

class CryptoManager:
    def __init__(self):
        # Configure Argon2id
        # Time cost: 3 iterations (can be increased for higher security)
        # Memory cost: 64 MB (65536 KB)
        # Parallelism: 4
        self.ph = PasswordHasher(
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            salt_len=KDF_SALT_LEN,
            type=Type.ID
        )

    def derive_key(self, master_password: str, salt: bytes) -> bytes:
        """
        Derive a 32-byte key from the master password and salt using Argon2id directly
        via the low-level hash function if strictly raw bytes are needed, 
        but argon2-cffi's high level API produces a formatted string.
        
        We need raw bytes for AES-256.
        """
        # argon2-cffi high level API is great for storage strings, but we need raw key bytes.
        # We will use the underlying argon2.low_level machinery or the hash method with raw output if available
        # or simplified: The PasswordHasher.hash return a PHC string.
        # We will use the low-level functionality for KDF to get raw bytes.
        import argon2.low_level as low_level
        
        # NOTE: Argon2id is mandatory.
        key = low_level.hash_secret_raw(
            secret=master_password.encode('utf-8'),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=Type.ID
        )
        return key

    def generate_salt(self) -> bytes:
        return os.urandom(KDF_SALT_LEN)

    def hash_verifier(self, key: bytes) -> bytes:
        """
        Create a SHA-256 hash of the key to verify login without storing the key.
        """
        return hashlib.sha256(key).digest()

    def encrypt(self, key: bytes, plaintext: str, associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """
        Encrypts plaintext using AES-256-GCM.
        Returns (nonce, ciphertext).
        Note: The tag is effectively appended to ciphertext in cryptography's AESGCM implementation.
        """
        aesgcm = AESGCM(key)
        nonce = os.urandom(NONCE_LEN)
        if associated_data is None:
            associated_data = b""  # Empty AAD if None
            
        data = plaintext.encode('utf-8')
        ciphertext = aesgcm.encrypt(nonce, data, associated_data)
        return nonce, ciphertext

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, associated_data: Optional[bytes] = None) -> str:
        """
        Decrypts data using AES-256-GCM.
        """
        aesgcm = AESGCM(key)
        if associated_data is None:
            associated_data = b""
            
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, associated_data)
        return plaintext_bytes.decode('utf-8')

