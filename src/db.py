import sqlite3
import os
from typing import Optional, List, Tuple
from dataclasses import dataclass

DB_FILENAME = "vault.db"

@dataclass
class VaultEntry:
    id: int
    site_name: str
    username: str
    password_enc: bytes
    password_nonce: bytes
    notes_enc: bytes
    notes_nonce: bytes
    created_at: str
    updated_at: str

class DatabaseManager:
    def __init__(self, db_path: str = DB_FILENAME):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self):
        return sqlite3.connect(self.db_path)

    def _init_db(self):
        conn = self._get_connection()
        cursor = conn.cursor()

        # Users table (Stores KDF params and login verifier)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                kdf_salt BLOB NOT NULL,
                verifier BLOB NOT NULL
            )
        ''')

        # Entries table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_name TEXT NOT NULL,
                username TEXT NOT NULL,
                password_enc BLOB NOT NULL,
                password_nonce BLOB NOT NULL,
                notes_enc BLOB,
                notes_nonce BLOB,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()

    def save_master_record(self, salt: bytes, verifier: bytes):
        conn = self._get_connection()
        cursor = conn.cursor()
        # Ensure only one user exists for this portfolio
        cursor.execute("DELETE FROM users") 
        cursor.execute("INSERT INTO users (kdf_salt, verifier) VALUES (?, ?)", (salt, verifier))
        conn.commit()
        conn.close()

    def get_master_record(self) -> Optional[Tuple[bytes, bytes]]:
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT kdf_salt, verifier FROM users LIMIT 1")
        row = cursor.fetchone()
        conn.close()
        if row:
            return row[0], row[1]
        return None

    def add_entry(self, site: str, user: str, pass_enc: bytes, pass_nonce: bytes, notes_enc: bytes, notes_nonce: bytes):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO entries (site_name, username, password_enc, password_nonce, notes_enc, notes_nonce)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (site, user, pass_enc, pass_nonce, notes_enc, notes_nonce))
        conn.commit()
        conn.close()

    def get_entries(self, search_query: str = "") -> List[Tuple]:
        conn = self._get_connection()
        cursor = conn.cursor()
        if search_query:
            query = "%" + search_query + "%"
            cursor.execute('''
                SELECT id, site_name, username FROM entries 
                WHERE site_name LIKE ? OR username LIKE ?
            ''', (query, query))
        else:
            cursor.execute('SELECT id, site_name, username FROM entries')
        
        rows = cursor.fetchall()
        conn.close()
        return rows

    def get_entry_by_id(self, entry_id: int) -> Optional[VaultEntry]:
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, site_name, username, password_enc, password_nonce, notes_enc, notes_nonce, created_at, updated_at
            FROM entries WHERE id = ?
        ''', (entry_id,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return VaultEntry(
                id=row[0], site_name=row[1], username=row[2],
                password_enc=row[3], password_nonce=row[4],
                notes_enc=row[5], notes_nonce=row[6],
                created_at=row[7], updated_at=row[8]
            )
        return None

    def delete_entry(self, entry_id: int):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        conn.commit()
        conn.close()

    def update_entry(self, entry_id: int, site: str, user: str, pass_enc: bytes, pass_nonce: bytes, notes_enc: bytes, notes_nonce: bytes):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE entries 
            SET site_name = ?, username = ?, password_enc = ?, password_nonce = ?, notes_enc = ?, notes_nonce = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (site, user, pass_enc, pass_nonce, notes_enc, notes_nonce, entry_id))
        conn.commit()
        conn.close()

    def is_initialized(self) -> bool:
        return self.get_master_record() is not None
