-- MasterKey initial opaque-record schema.
-- Structural placeholder, not a complete encrypted-vault design.
-- Production requires a reviewed encrypted database configuration and
-- a documented encrypted envelope. Do not add plaintext secret columns.

CREATE TABLE IF NOT EXISTS encrypted_records (
    record_id BLOB PRIMARY KEY NOT NULL,
    encrypted_envelope BLOB NOT NULL
);

-- Envelope format, key hierarchy, metadata confidentiality, nonce lifecycle,
-- journaling/WAL handling, and migration strategy require security review.
