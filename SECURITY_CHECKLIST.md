# Final Security Checklist

### 1. Cryptography
- [x] **Algorithm Selection**: Used AES-256-GCM (Authenticated Encryption).
- [x] **Key Derivation**: Used Argon2id with high memory cost (64MB).
- [x] **Randomness**: Used `os.urandom` and `secrets` module for salts/nonces.
- [x] **Nonce Reuse**: A fresh 12-byte nonce is generated for every encryption operation.

### 2. Data Storage
- [x] **No Plaintext Secrets**: Passwords and notes are stored as BLOBs.
- [x] **Master Password**: Never stored. Only `salt` and `verifier` (Hash of key) are saved.
- [x] **Integrity**: Decryption validates GCM tag; tampering raises exceptions.

### 3. Implementation
- [x] **SQL Injection**: All DB calls use parameterized queries.
- [x] **Timing Attacks**: Verification of login uses `secrets.compare_digest` (constant time).
- [x] **Input Handling**: Minimal validation, but type safety in DB schema.

### 4. Known Limitations (Portfolio Scope)
- **Memory Hygiene**: Python does not allow secure overwriting of memory. Swapping of memory to disk (pagefile) could leak keys. (Mitigation: Disable swap or use OS-level memory encryption).
- **Metadata Leakage**: Site names and Usernames are plaintext to allow SQL search.
