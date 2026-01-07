# Encrypted Password Manager (Portfolio Project)

A secure, command-line password manager written in Python. It features state-of-the-art cryptography (Argon2id, AES-256-GCM) to ensure your credentials remain safe even if the database file is compromised.

## Features
- **Zero-knowledge architecture**: The master password is never stored.
- **Strong Encryption**: AES-256-GCM (Authenticated Encryption).
- **Secure Key Derivation**: Argon2id (Memory-hard function) to resist brute-force and GPU cracking.
- **Parametrized SQL**: Protects against SQL Injection.
- **CLI Interface**: Interactive, colorful terminal UI.

## Installation

### Prerequisites
- Python 3.8+

### Setup
1. Create a virtual environment (recommended):
   ```bash
   python -m venv venv
   # Windows
   .\venv\Scripts\activate
   # Linux/Mac
   source venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

Run the main application:
```bash
python main.py
```

- **First Run**: You will be prompted to create a Master Password. **Do not forget this.** There is no recovery mechanism.
- **Subsequent Runs**: Encrypts your master password to unlock the vault.

## Cryptographic Design

### 1. Key Derivation Function (KDF)
We use **Argon2id** to derive the encryption key from the Master Password.
- **Why?** PBKDF2 and bcrypt are vulnerable to GPU/ASIC acceleration. Argon2id is memory-hard, making it significantly more expensive for attackers to brute-force offline.
- **Configuration**: 
  - Salt: 16 bytes (random per user)
  - Memory: 64MB
  - Parallelism: 4
  - Iterations: 3

### 2. Encryption Scheme
- **Algorithm**: AES-256-GCM (Galois/Counter Mode).
- **Why GCM?** It provides both **Confidentiality** (encryption) and **Integrity** (authentication). Unlike CBC mode, GCM ensures that if an attacker modifies the ciphertext, the decryption will fail (preventing bit-flipping attacks).
- **Key**: The 32-byte key derived from Argon2id.
- **Nonce/IV**: 12 bytes, unique and random for *every* field encrypted. Stored alongside ciphertext.

### 3. Database Security
- **File**: SQLite (`vault.db`).
- **Protection**:
  - Passwords and Notes are encrypted at the application layer *before* reaching the database.
  - Metadata (Site name, Username) is stored in plaintext to allow fast searching (Trade-off: Usability vs Metadata leakage).
  - The database file itself is not encrypted (SQLite encryption extensions are proprietary or complex to bundle), but the sensitive contents are opaque blobs.

## Threat Model (Short)

| Threat | Handling |
|--------|----------|
| **Attacker steals vault.db** | Cannot read passwords without Master Key. Brute-forcing Master Key is hard due to Argon2id. |
| **Attacker modifies vault.db** | Decryption fails due to GCM authentication tag. Data integrity is preserved (at cost of availability). |
| **SQL Injection** | Mitigated by using parameterized queries (`?` placeholders) in all SQL operations. |
| **Memory Dump** | Python strings are immutable, so secrets may linger in RAM until GC. This is a known limitation of managed languages. |
| **Keylogger on User PC** | **Not Protected**. If the OS is compromised, the input is captured before encryption. |

## Folder Structure
```
.
├── main.py            # Entry point
├── requirements.txt   # Dependencies
├── src/
│   ├── crypto.py      # Crypto wrapper (Argon2 + AES)
│   ├── db.py          # SQLite handler
│   ├── cli.py         # UI logic
│   └── utils.py       # Generators
└── tests/             # Unit tests
```
