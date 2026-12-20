-- MasterKey v1 encrypted vault schema.
-- Secret fields and record metadata are stored only inside authenticated ciphertext.
-- The SQLite file is not SQLCipher-encrypted; see docs/SECURITY-ENGINE.md for the
-- remaining metadata/journal/backup threat model and limitations.

CREATE TABLE IF NOT EXISTS vault_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    format_version INTEGER NOT NULL,
    kdf_salt BLOB NOT NULL,
    wrap_nonce BLOB NOT NULL,
    wrapped_vault_key BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS encrypted_records (
    record_id TEXT PRIMARY KEY NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL
);
