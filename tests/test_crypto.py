import unittest
import os
from src.crypto import CryptoManager

class TestCrypto(unittest.TestCase):
    def setUp(self):
        self.crypto = CryptoManager()

    def test_key_derivation(self):
        salt = self.crypto.generate_salt()
        key1 = self.crypto.derive_key("mysupersecret", salt)
        key2 = self.crypto.derive_key("mysupersecret", salt)
        self.assertEqual(key1, key2)
        self.assertEqual(len(key1), 32) # SHA256 length / Argon2 hash len

    def test_key_derivation_diff_salt(self):
        salt1 = self.crypto.generate_salt()
        salt2 = self.crypto.generate_salt()
        key1 = self.crypto.derive_key("password", salt1)
        key2 = self.crypto.derive_key("password", salt2)
        self.assertNotEqual(key1, key2)

    def test_encryption_decryption(self):
        salt = self.crypto.generate_salt()
        key = self.crypto.derive_key("password", salt)
        
        plaintext = "Hello World Secret"
        nonce, ciphertext = self.crypto.encrypt(key, plaintext)
        
        decrypted = self.crypto.decrypt(key, nonce, ciphertext)
        self.assertEqual(plaintext, decrypted)

    def test_decryption_fail(self):
        salt = self.crypto.generate_salt()
        key = self.crypto.derive_key("password", salt)
        
        nonce, ciphertext = self.crypto.encrypt(key, "data")
        
        # Tamper with ciphertext
        broken_cipher = bytearray(ciphertext)
        broken_cipher[0] ^= 0xFF
        
        with self.assertRaises(Exception):
            self.crypto.decrypt(key, nonce, bytes(broken_cipher))

if __name__ == '__main__':
    unittest.main()
