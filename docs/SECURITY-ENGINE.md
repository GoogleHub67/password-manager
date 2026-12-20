# Vault engine v1: implementation notes

## Implemented in this milestone

- Rust owns vault key derivation, authenticated encryption, SQLite access, and the unlocked-session key.
- Argon2id derives a wrapping key from the master password using a per-vault random 16-byte salt (64 MiB memory, 3 iterations, 1 lane).
- A random 256-bit vault key is generated once and wrapped with XChaCha20-Poly1305.
- Each record is serialized as a versioned envelope and encrypted with XChaCha20-Poly1305 using a fresh 24-byte nonce. The record identifier is authenticated as additional data.
- Only the record identifier, nonce, and ciphertext are stored in the records table. Titles, usernames, passwords, websites, and categories are inside the encrypted envelope.
- The master password is not stored. The unwrapped vault key is held in the Rust process session and cleared when the session is locked or dropped. Temporary key/plaintext buffers use zeroizing wrappers where practical.
- Tauri exposes a narrow command set: vault existence, create, unlock, lock, status, add, list, and delete.
- The desktop UI now creates or unlocks the local vault and performs real encrypted record CRUD operations.

## Important limitations

This is an initial engineering milestone, **not a production-ready or independently audited password manager**.

- SQLite itself is not encrypted with SQLCipher. Secret record contents are application-layer encrypted, but record count, random record IDs, database structure, and some filesystem metadata remain visible.
- Backups, recovery keys, password changes/key rotation, secure-note reauthentication, clipboard capture, browser integration, synchronization, and sharing are not implemented.
- The current UI receives decrypted records over Tauri IPC while the vault is unlocked. It must not log or persist these values in browser storage.
- Deleting a row is not a guarantee of forensic erasure on every filesystem, storage device, snapshot, or backup.
- Memory zeroization is best-effort. Rust, the allocator, IPC serialization, the operating system, and frontend runtime may make additional copies.
- There is no independent cryptographic/security audit yet. Do not use this development build to protect real-world credentials.

## Format v1

vault_meta stores the format version, KDF salt, wrapping nonce, and authenticated encrypted vault key.

encrypted_records stores:
- record_id: random UUID used as the row key and authenticated associated data.
- nonce: fresh 192-bit XChaCha20 nonce for this record.
- ciphertext: authenticated encrypted JSON envelope containing the complete record.

The format version is authenticated inside each record envelope and is checked during reads. Any future incompatible change must introduce an explicit migration rather than silently reinterpreting existing ciphertext.

## Next security milestones

1. Threat-model review and independent review of KDF/envelope parameters.
2. Password change and key rotation with crash-safe transactions.
3. Encrypted backup/restore and recovery design.
4. Secure-note-specific authorization and clipboard controls.
5. Database/journal/backup metadata hardening and platform-specific file-permission review.
