use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const FORMAT_VERSION: i64 = 1;
const KDF_MEMORY_KIB: u32 = 65_536;
const KDF_ITERATIONS: u32 = 3;
const KDF_LANES: u32 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const WRAP_AAD: &[u8] = b"MasterKey vault-key wrap v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRecord {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub website: String,
    pub category: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub extra_fields: serde_json::Value,
}

#[derive(Deserialize)]
struct VaultEnvelope {
    version: u8,
    record: VaultRecord,
}

#[derive(Serialize)]
struct VaultEnvelopeRef<'a> {
    version: u8,
    record: &'a VaultRecord,
}