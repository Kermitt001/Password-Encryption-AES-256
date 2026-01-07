import unittest
import os
import sqlite3
from src.db import DatabaseManager

TEST_DB = "test_vault.db"

class TestDatabase(unittest.TestCase):
    def setUp(self):
        if os.path.exists(TEST_DB):
            os.remove(TEST_DB)
        self.db = DatabaseManager(TEST_DB)

    def tearDown(self):
        if os.path.exists(TEST_DB):
            os.remove(TEST_DB)

    def test_init_db(self):
        self.assertTrue(os.path.exists(TEST_DB))
        conn = sqlite3.connect(TEST_DB)
        c = conn.cursor()
        c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
        self.assertIsNotNone(c.fetchone())
        conn.close()

    def test_master_record(self):
        self.assertFalse(self.db.is_initialized())
        self.db.save_master_record(b'salt', b'verifier')
        self.assertTrue(self.db.is_initialized())
        s, v = self.db.get_master_record()
        self.assertEqual(s, b'salt')
        self.assertEqual(v, b'verifier')

    def test_crud_entry(self):
        self.db.add_entry("google", "me", b'pass', b'nonce', b'notes', b'n_nonce')
        entries = self.db.get_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][1], "google")
        
        full = self.db.get_entry_by_id(entries[0][0])
        self.assertEqual(full.username, "me")
        self.assertEqual(full.password_enc, b'pass')

        self.db.delete_entry(full.id)
        self.assertEqual(len(self.db.get_entries()), 0)

if __name__ == '__main__':
    unittest.main()
