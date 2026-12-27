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
use subtle::ConstantTimeEq;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRecordSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub website: String,
    pub category: String,
    #[serde(rename = "favorite", default)]
    pub is_favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub secret_name: Option<String>,
    #[serde(default)]
    pub rotation_date: Option<String>,
    #[serde(default, skip_serializing)]
    extra_fields: serde_json::Value,
}

#[derive(Deserialize)]
struct VaultSummaryEnvelope {
    version: u8,
    record: VaultRecordSummary,
}

fn normalize_folder_path(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 256 {
        return Err("Folder paths must be 256 characters or fewer".into());
    }
    let parts: Vec<String> = value.split('/').map(str::trim).map(str::to_owned).collect();
    if parts.len() > 8 {
        return Err("Folders can be nested up to 8 levels".into());
    }
    if parts.iter().any(|part| {
        part.is_empty()
            || part == "."
            || part == ".."
            || part.chars().any(char::is_control)
            || part.len() > 64
    }) {
        return Err("Folder names must be 1–64 characters, cannot be . or .., and cannot contain control characters".into());
    }
    Ok(parts.join("/"))
}

fn connect(path: &Path) -> Result<Connection, String> {
    let connection =
        Connection::open(path).map_err(|_| "Could not open the vault database".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "Could not restrict vault database permissions".to_string())?;
    }
    connection
        .execute_batch(
            "PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=FULL;
         PRAGMA secure_delete=ON;
         PRAGMA temp_store=MEMORY;
         PRAGMA foreign_keys=ON;",
        )
        .map_err(|_| "Could not configure the vault database safely".to_string())?;
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS encrypted_item_history (
            history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_item_history_record
         ON encrypted_item_history(record_id, history_id DESC);
         CREATE TABLE IF NOT EXISTS item_history_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            retention_days INTEGER NOT NULL DEFAULT 90,
            max_versions INTEGER NOT NULL DEFAULT 50
         );
         INSERT OR IGNORE INTO item_history_settings (id, retention_days, max_versions)
         VALUES (1, 90, 50);
         CREATE TABLE IF NOT EXISTS deleted_records (record_id TEXT PRIMARY KEY NOT NULL, deleted_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS encrypted_clipboard_history (
            clipboard_id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at INTEGER NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_clipboard_history_created
         ON encrypted_clipboard_history(created_at DESC, clipboard_id DESC);
         CREATE TABLE IF NOT EXISTS clipboard_history_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            retention_days INTEGER NOT NULL DEFAULT 7,
            max_entries INTEGER NOT NULL DEFAULT 50
         );
         INSERT OR IGNORE INTO clipboard_history_settings (id, retention_days, max_entries)
         VALUES (1, 7, 50);
         CREATE TABLE IF NOT EXISTS encrypted_generator_history (
            generator_id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at INTEGER NOT NULL,
            mode TEXT NOT NULL CHECK (mode IN ('password','passphrase')),
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_generator_history_created
         ON encrypted_generator_history(created_at DESC, generator_id DESC);"
    ).map_err(|_| "Could not initialize encrypted item history".to_string())?;
    Ok(connection)
}

fn create_schema(connection: &Connection) -> Result<(), String> {
    connection
        .execute_batch(
            "CREATE TABLE vault_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            format_version INTEGER NOT NULL,
            kdf_salt BLOB NOT NULL,
            wrap_nonce BLOB NOT NULL,
            wrapped_vault_key BLOB NOT NULL
         );
         CREATE TABLE encrypted_records (
            record_id TEXT PRIMARY KEY NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL
         );",
        )
        .map_err(|_| "Could not initialize the vault database".to_string())
}

fn derive_wrapping_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN], String> {
    let params = Params::new(KDF_MEMORY_KIB, KDF_ITERATIONS, KDF_LANES, Some(KEY_LEN))
        .map_err(|_| "Invalid key-derivation configuration".to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| "Could not derive the vault key".to_string())?;
    Ok(key)
}

fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| "Invalid encryption key".to_string())?;
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "Vault encryption failed".to_string())
}

fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    if nonce.len() != NONCE_LEN {
        return Err("Vault data is invalid or corrupted".into());
    }
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| "Invalid encryption key".to_string())?;
    cipher.decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| "Vault data could not be authenticated. The password may be incorrect or the vault may be damaged.".to_string())
}

fn record_aad(id: &str) -> Vec<u8> {
    let mut aad = b"MasterKey record v1:".to_vec();
    aad.extend_from_slice(id.as_bytes());
    aad
}

pub fn exists(path: &Path) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let connection = connect(path)?;
    let found: Option<i64> = connection
        .query_row(
            "SELECT format_version FROM vault_meta WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| "The vault database is unreadable".to_string())?;
    Ok(found.is_some())
}

pub fn create(path: &Path, password: &str) -> Result<[u8; KEY_LEN], String> {
    let mut salt = [0u8; SALT_LEN];
    let mut vault_key = Zeroizing::new([0u8; KEY_LEN]);
    let mut wrap_nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| "Secure random generation failed".to_string())?;
    OsRng
        .try_fill_bytes(&mut vault_key[..])
        .map_err(|_| "Secure random generation failed".to_string())?;
    OsRng
        .try_fill_bytes(&mut wrap_nonce)
        .map_err(|_| "Secure random generation failed".to_string())?;

    let wrapping_key = Zeroizing::new(derive_wrapping_key(password, &salt)?);
    let wrapped_key = encrypt(&wrapping_key, &wrap_nonce, &vault_key[..], WRAP_AAD)?;

    let result = (|| {
        let connection = connect(path)?;
        create_schema(&connection)?;
        connection.execute(
            "INSERT INTO vault_meta (id, format_version, kdf_salt, wrap_nonce, wrapped_vault_key)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![FORMAT_VERSION, salt.as_slice(), wrap_nonce.as_slice(), wrapped_key],
        ).map_err(|_| "Could not save vault metadata".to_string())?;
        Ok::<(), String>(())
    })();

    if let Err(error) = result {
        vault_key.zeroize();
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(*vault_key)
}

pub fn unlock(path: &Path, password: &str) -> Result<[u8; KEY_LEN], String> {
    if !path.exists() {
        return Err("No vault exists on this device yet".into());
    }
    let connection = connect(path)?;
    let (version, salt, nonce, wrapped): (i64, Vec<u8>, Vec<u8>, Vec<u8>) = connection.query_row(
        "SELECT format_version, kdf_salt, wrap_nonce, wrapped_vault_key FROM vault_meta WHERE id=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).map_err(|_| "Vault metadata is missing or damaged".to_string())?;
    if version != FORMAT_VERSION || salt.len() != SALT_LEN || nonce.len() != NONCE_LEN {
        return Err("This vault format is unsupported or damaged".into());
    }
    let wrapping_key = Zeroizing::new(derive_wrapping_key(password, &salt)?);
    let plaintext = Zeroizing::new(decrypt(&wrapping_key, &nonce, &wrapped, WRAP_AAD)?);
    if plaintext.len() != KEY_LEN {
        return Err("Vault key material is invalid".into());
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&plaintext);
    Ok(key)
}

pub fn add_record(
    path: &Path,
    key: &[u8; KEY_LEN],
    title: String,
    username: String,
    password: String,
    website: String,
    category: String,
    extra_fields: serde_json::Value,
) -> Result<VaultRecordSummary, String> {
    if title.trim().is_empty() {
        return Err("An item title is required".into());
    }
    let favorite = extra_fields
        .get("favorite")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let tags = extra_fields
        .get("tags")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let expires_at = extra_fields
        .get("expiresAt")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let folder = normalize_folder_path(
        extra_fields
            .get("folder")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(""),
    )?;
    let record = VaultRecord {
        id: uuid::Uuid::new_v4().to_string(),
        title,
        username,
        password: Zeroizing::new(password),
        website,
        category,
        favorite,
        tags,
        expires_at,
        folder,
        extra_fields,
    };
    let envelope = VaultEnvelopeRef {
        version: 1,
        record: &record,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&envelope)
            .map_err(|_| "Could not encode the vault record".to_string())?,
    );
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "Secure random generation failed".to_string())?;
    let ciphertext = encrypt(key, &nonce, &plaintext, &record_aad(&record.id))?;
    let connection = connect(path)?;
    connection
        .execute(
            "INSERT INTO encrypted_records (record_id, nonce, ciphertext) VALUES (?1, ?2, ?3)",
            params![record.id, nonce.as_slice(), ciphertext],
        )
        .map_err(|_| "Could not save the encrypted vault record".to_string())?;
    Ok(VaultRecordSummary {
        id: record.id,
        title: record.title,
        username: record.username,
        website: record.website,
        category: record.category,
        is_favorite: record.favorite,
        tags: record.tags,
        expires_at: record.expires_at,
        folder: record.folder,
        project: None,
        environment: None,
        service: None,
        secret_name: None,
        rotation_date: None,
        extra_fields: serde_json::Value::Null,
    })
}


fn csv_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 4);
    if matches!(value.trim_start().chars().next(), Some('=' | '+' | '-' | '@' | '\t' | '\r')) {
        escaped.push('\'');
    }
    escaped.push('"');
    for ch in value.chars() {
        if ch == '"' { escaped.push_str("\\"\\\""); } else { escaped.push(ch); }
    }
    escaped.push('"');
    escaped
}

/// Exports active vault records as CSV. The returned document is plaintext.
pub fn export_records_csv(path: &Path, key: &[u8; KEY_LEN]) -> Result<String, String> {
    let connection = connect(path)?;
    let mut statement = connection.prepare(
        "SELECT r.record_id,r.nonce,r.ciphertext FROM encrypted_records r LEFT JOIN deleted_records d ON d.record_id=r.record_id WHERE d.record_id IS NULL ORDER BY r.rowid DESC"
    ).map_err(|_| "Could not read vault records for export".to_string())?;
    let rows = statement.query_map([], |row| Ok((
        row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?,
    ))).map_err(|_| "Could not read vault records for export".to_string())?;
    let mut csv = String::from("id,title,username,password,website,category,favorite,tags_json,expires_at,folder,extra_fields_json\r\n");
    for row in rows {
        let (id, nonce, ciphertext) = row.map_err(|_| "A vault record could not be read".to_string())?;
        let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(&id))?);
        let envelope: VaultEnvelope = serde_json::from_slice(&plaintext)
            .map_err(|_| "An encrypted vault record has an invalid format".to_string())?;
        if envelope.version != 1 || envelope.record.id != id {
            return Err("An encrypted vault record failed integrity checks".into());
        }
        let record = envelope.record;
        let tags = serde_json::to_string(&record.tags).map_err(|_| "Could not encode item tags".to_string())?;
        let extra = serde_json::to_string(&record.extra_fields).map_err(|_| "Could not encode item fields".to_string())?;
        let fields = [
            record.id.as_str(), record.title.as_str(), record.username.as_str(), record.password.as_str(),
            record.website.as_str(), record.category.as_str(), if record.favorite { "true" } else { "false" },
            tags.as_str(), record.expires_at.as_deref().unwrap_or(""), record.folder.as_str(), extra.as_str(),
        ];
        for (index, field) in fields.iter().enumerate() {
            if index > 0 { csv.push(','); }
            csv.push_str(&csv_escape(field));
        }
        csv.push_str("\r\n");
    }
    Ok(csv)
}

pub fn get_records(path: &Path, key: &[u8; KEY_LEN]) -> Result<Vec<VaultRecordSummary>, String> {
    let connection = connect(path)?;
    let mut statement = connection.prepare(
        "SELECT r.record_id,r.nonce,r.ciphertext FROM encrypted_records r LEFT JOIN deleted_records d ON d.record_id=r.record_id WHERE d.record_id IS NULL ORDER BY r.rowid DESC"
    ).map_err(|_| "Could not read vault records".to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(|_| "Could not read vault records".to_string())?;

    let mut records = Vec::new();
    for row in rows {
        let (id, nonce, ciphertext) =
            row.map_err(|_| "A vault record could not be read".to_string())?;
        let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(&id))?);
        let envelope: VaultSummaryEnvelope = serde_json::from_slice(&plaintext)
            .map_err(|_| "An encrypted vault record has an invalid format".to_string())?;
        if envelope.version != 1 || envelope.record.id != id {
            return Err("An encrypted vault record failed integrity checks".into());
        }
        let mut summary = envelope.record;
        if summary.category == "Developer Secret" {
            let metadata = &summary.extra_fields;
            let read_text = |key: &str| {
                metadata.get(key)
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
            };
            summary.project = read_text("project");
            summary.environment = read_text("environment");
            summary.service = read_text("service");
            summary.secret_name = read_text("secretName");
            summary.rotation_date = read_text("rotationDate");
        }
        records.push(summary);
    }
    Ok(records)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHealthItem {
    pub id: String,
    pub title: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHealthRecommendation {
    pub id: String,
    pub title: String,
    pub issue: String,
    pub priority: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHealthReport {
    pub checked: usize,
    pub weak: Vec<PasswordHealthItem>,
    pub reused: Vec<PasswordHealthItem>,
    pub recommendations: Vec<PasswordHealthRecommendation>,
}

/// Audits passwords locally. Secret values never leave this function.

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordBreachItem {
    pub id: String,
    pub title: String,
    pub category: String,
    pub occurrences: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordBreachReport {
    pub checked: usize,
    pub exposed: Vec<PasswordBreachItem>,
}

/// Returns item metadata and SHA-1 hashes for the trusted Rust command only.
/// Password values and full hashes never cross the command boundary.
pub fn password_hashes(
    path: &Path,
    key: &[u8; KEY_LEN],
) -> Result<Vec<(PasswordHealthItem, Zeroizing<String>)>, String> {
    let connection = connect(path)?;
    let mut statement = connection
        .prepare("SELECT record_id, nonce, ciphertext FROM encrypted_records ORDER BY rowid DESC")
        .map_err(|_| "Could not read vault records for the breach check".to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(|_| "Could not read vault records for the breach check".to_string())?;
    let mut candidates = Vec::new();
    for row in rows {
        let (id, nonce, ciphertext) =
            row.map_err(|_| "A vault record could not be read".to_string())?;
        let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(&id))?);
        let envelope: VaultEnvelope = serde_json::from_slice(&plaintext)
            .map_err(|_| "An encrypted vault record has an invalid format".to_string())?;
        if envelope.version != 1 || envelope.record.id != id {
            return Err("An encrypted vault record failed integrity checks".into());
        }
        if envelope.record.category == "Login" && !envelope.record.password.is_empty() {
            let digest = Sha1::digest(envelope.record.password.as_bytes());
            let hash = format!("{:X}", digest);
            candidates.push((
                PasswordHealthItem {
                    id,
                    title: envelope.record.title,
                    category: envelope.record.category,
                },
                Zeroizing::new(hash),
            ));
        }
    }
    Ok(candidates)
}

pub fn password_health(path: &Path, key: &[u8; KEY_LEN]) -> Result<PasswordHealthReport, String> {
    let connection = connect(path)?;
    let mut statement = connection
        .prepare("SELECT record_id, nonce, ciphertext FROM encrypted_records ORDER BY rowid DESC")
        .map_err(|_| "Could not read vault records for the password health check".to_string())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(|_| "Could not read vault records for the password health check".to_string())?;
    let mut entries: Vec<(PasswordHealthItem, Zeroizing<String>)> = Vec::new();
    for row in rows {
        let (id, nonce, ciphertext) =
            row.map_err(|_| "A vault record could not be read".to_string())?;
        let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(&id))?);
        let envelope: VaultEnvelope = serde_json::from_slice(&plaintext)
            .map_err(|_| "An encrypted vault record has an invalid format".to_string())?;
        if envelope.version != 1 || envelope.record.id != id {
            return Err("An encrypted vault record failed integrity checks".into());
        }
        if envelope.record.category == "Login" && !envelope.record.password.is_empty() {
            entries.push((
                PasswordHealthItem {
                    id,
                    title: envelope.record.title,
                    category: envelope.record.category,
                },
                envelope.record.password,
            ));
        }
    }
    let checked = entries.len();
    let weak = entries
        .iter()
        .filter(|(_, password)| password.chars().count() < 12)
        .map(|(item, _)| item.clone())
        .collect();
    let mut reused_ids = std::collections::HashSet::new();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            if entries[i].1.as_str() == entries[j].1.as_str() {
                reused_ids.insert(entries[i].0.id.clone());
                reused_ids.insert(entries[j].0.id.clone());
            }
        }
    }
    let reused = entries
        .iter()
        .filter(|(item, _)| reused_ids.contains(&item.id))
        .map(|(item, _)| item.clone())
        .collect();
    let mut recommendations = Vec::new();
    for item in &weak {
        recommendations.push(PasswordHealthRecommendation {
            id: item.id.clone(), title: item.title.clone(), issue: "Short password".into(),
            priority: "High".into(),
            advice: "Replace it with a unique password generated at 16 characters or longer.".into(),
        });
    }
    for item in &reused {
        recommendations.push(PasswordHealthRecommendation {
            id: item.id.clone(), title: item.title.clone(), issue: "Reused password".into(),
            priority: "High".into(),
            advice: "Create a different password for this account. Change it anywhere else the same password was used.".into(),
        });
    }
    Ok(PasswordHealthReport { checked, weak, reused, recommendations })
}

pub fn get_record(
    path: &Path,
    key: &[u8; KEY_LEN],
    record_id: &str,
) -> Result<VaultRecord, String> {
    let connection = connect(path)?;
    let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = connection.query_row(
        "SELECT r.nonce,r.ciphertext FROM encrypted_records r LEFT JOIN deleted_records d ON d.record_id=r.record_id WHERE r.record_id=?1 AND d.record_id IS NULL",
        [record_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).map_err(|_| "Vault item was not found".to_string())?;
    let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(record_id))?);
    let envelope: VaultEnvelope = serde_json::from_slice(&plaintext)
        .map_err(|_| "An encrypted vault record has an invalid format".to_string())?;
    if envelope.version != 1 || envelope.record.id != record_id {
        return Err("An encrypted vault record failed integrity checks".into());
    }
    Ok(envelope.record)
}

pub fn update_record(
    path: &Path,
    key: &[u8; KEY_LEN],
    record_id: String,
    title: String,
    username: String,
    password: String,
    website: String,
    category: String,
    extra_fields: serde_json::Value,
) -> Result<VaultRecordSummary, String> {
    if title.trim().is_empty() {
        return Err("An item title is required".into());
    }
    let favorite = extra_fields
        .get("favorite")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let tags = extra_fields
        .get("tags")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let expires_at = extra_fields
        .get("expiresAt")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let folder = normalize_folder_path(
        extra_fields
            .get("folder")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(""),
    )?;
    let record = VaultRecord {
        id: record_id,
        title,
        username,
        password: Zeroizing::new(password),
        website,
        category,
        favorite,
        tags,
        expires_at,
        folder,
        extra_fields,
    };
    let envelope = VaultEnvelopeRef {
        version: 1,
        record: &record,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&envelope)
            .map_err(|_| "Could not encode the vault record".to_string())?,
    );
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "Secure random generation failed".to_string())?;
    let ciphertext = encrypt(key, &nonce, &plaintext, &record_aad(&record.id))?;
    let mut connection = connect(path)?;
    let transaction = connection
        .transaction()
        .map_err(|_| "Could not begin the item update".to_string())?;
    let previous: Option<(Vec<u8>, Vec<u8>)> = transaction
        .query_row(
            "SELECT nonce, ciphertext FROM encrypted_records WHERE record_id=?1",
            [&record.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| "Could not read the previous encrypted item version".to_string())?;
    let (old_nonce, old_ciphertext) =
        previous.ok_or_else(|| "Vault item was not found".to_string())?;
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "System clock is invalid".to_string())?
        .as_secs() as i64;
    transaction.execute(
        "INSERT INTO encrypted_item_history (record_id, created_at, nonce, ciphertext) VALUES (?1, ?2, ?3, ?4)",
        params![record.id, created_at, old_nonce, old_ciphertext],
    ).map_err(|_| "Could not preserve the previous encrypted item version".to_string())?;
    transaction
        .execute(
            "UPDATE encrypted_records SET nonce=?1, ciphertext=?2 WHERE record_id=?3",
            params![nonce.as_slice(), ciphertext, record.id],
        )
        .map_err(|_| "Could not update the encrypted vault record".to_string())?;
    let settings = read_item_history_settings(&transaction)?;
    prune_item_history(&transaction, settings.retention_days, settings.max_versions)?;
    transaction
        .commit()
        .map_err(|_| "Could not safely commit the item update".to_string())?;
    Ok(VaultRecordSummary {
        id: record.id,
        title: record.title,
        username: record.username,
        website: record.website,
        category: record.category,
        is_favorite: record.favorite,
        tags: record.tags,
        expires_at: record.expires_at,
        folder: record.folder,
        project: None,
        environment: None,
        service: None,
        secret_name: None,
        rotation_date: None,
        extra_fields: serde_json::Value::Null,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRecordHistorySummary {
    pub id: i64,
    pub created_at: i64,
    pub title: String,
    pub username: String,
    pub website: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemHistorySettings {
    pub retention_days: i64,
    pub max_versions: i64,
}

fn prune_item_history(connection: &Connection, retention_days: i64, max_versions: i64) -> Result<(), String> {
    if retention_days > 0 {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "System clock is invalid".to_string())?.as_secs() as i64;
        connection.execute(
            "DELETE FROM encrypted_item_history WHERE created_at < ?1",
            [now.saturating_sub(retention_days.saturating_mul(24 * 60 * 60))],
        ).map_err(|_| "Could not apply item-history age retention".to_string())?;
    }
    let mut statement = connection.prepare("SELECT DISTINCT record_id FROM encrypted_item_history")
        .map_err(|_| "Could not inspect item-history retention".to_string())?;
    let ids = statement.query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| "Could not inspect item-history retention".to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "Could not inspect item-history retention".to_string())?;
    drop(statement);
    for id in ids {
        connection.execute(
            "DELETE FROM encrypted_item_history WHERE history_id IN (
                SELECT history_id FROM encrypted_item_history WHERE record_id=?1
                ORDER BY created_at DESC, history_id DESC LIMIT -1 OFFSET ?2
             )",
            params![id, max_versions],
        ).map_err(|_| "Could not apply item-history version limit".to_string())?;
    }
    Ok(())
}

fn read_item_history_settings(connection: &Connection) -> Result<ItemHistorySettings, String> {
    connection.query_row(
        "SELECT retention_days, max_versions FROM item_history_settings WHERE id=1",
        [],
        |row| Ok(ItemHistorySettings { retention_days: row.get(0)?, max_versions: row.get(1)? }),
    ).map_err(|_| "Could not read item-history settings".to_string())
}

pub fn get_item_history_settings(path: &Path) -> Result<ItemHistorySettings, String> {
    let connection = connect(path)?;
    read_item_history_settings(&connection)
}

pub fn set_item_history_settings(path: &Path, retention_days: i64, max_versions: i64) -> Result<ItemHistorySettings, String> {
    if ![0, 7, 30, 90, 180, 365].contains(&retention_days) {
        return Err("Choose an item-history retention period from the available options".into());
    }
    if ![10, 25, 50, 100, 200].contains(&max_versions) {
        return Err("Choose an item-history limit between 10 and 200 versions per item".into());
    }
    let mut connection = connect(path)?;
    let transaction = connection.transaction().map_err(|_| "Could not begin item-history settings update".to_string())?;
    transaction.execute(
        "UPDATE item_history_settings SET retention_days=?1, max_versions=?2 WHERE id=1",
        params![retention_days, max_versions],
    ).map_err(|_| "Could not save item-history settings".to_string())?;
    prune_item_history(&transaction, retention_days, max_versions)?;
    transaction.commit().map_err(|_| "Could not commit item-history settings".to_string())?;
    Ok(ItemHistorySettings { retention_days, max_versions })
}

pub fn get_record_history(
    path: &Path,
    key: &[u8; KEY_LEN],
    record_id: &str,
) -> Result<Vec<VaultRecordHistorySummary>, String> {
    let connection = connect(path)?;
    let mut statement = connection.prepare(
        "SELECT history_id, created_at, nonce, ciphertext FROM encrypted_item_history WHERE record_id=?1 ORDER BY history_id DESC"
    ).map_err(|_| "Could not read item history".to_string())?;
    let rows = statement
        .query_map([record_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })
        .map_err(|_| "Could not read item history".to_string())?;
    let mut history = Vec::new();
    for row in rows {
        let (id, created_at, nonce, ciphertext) =
            row.map_err(|_| "An item history version could not be read".to_string())?;
        let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(record_id))?);
        let envelope: VaultSummaryEnvelope = serde_json::from_slice(&plaintext)
            .map_err(|_| "An encrypted item history version has an invalid format".to_string())?;
        if envelope.version != 1 || envelope.record.id != record_id {
            return Err("An item history version failed integrity checks".into());
        }
        history.push(VaultRecordHistorySummary {
            id,
            created_at,
            title: envelope.record.title,
            username: envelope.record.username,
            website: envelope.record.website,
            category: envelope.record.category,
        });
    }
    Ok(history)
}

pub fn restore_record_history(
    path: &Path,
    key: &[u8; KEY_LEN],
    record_id: &str,
    history_id: i64,
) -> Result<(), String> {
    let mut connection = connect(path)?;
    let transaction = connection
        .transaction()
        .map_err(|_| "Could not begin the history restore".to_string())?;
    let current: (Vec<u8>, Vec<u8>) = transaction
        .query_row(
            "SELECT nonce, ciphertext FROM encrypted_records WHERE record_id=?1",
            [record_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| "Vault item was not found".to_string())?;
    let previous: (Vec<u8>, Vec<u8>) = transaction.query_row(
        "SELECT nonce, ciphertext FROM encrypted_item_history WHERE history_id=?1 AND record_id=?2",
        params![history_id, record_id], |row| Ok((row.get(0)?, row.get(1)?)),
    ).map_err(|_| "That history version was not found for this item".to_string())?;
    let plaintext = Zeroizing::new(decrypt(
        key,
        &previous.0,
        &previous.1,
        &record_aad(record_id),
    )?);
    let envelope: VaultEnvelope = serde_json::from_slice(&plaintext)
        .map_err(|_| "The selected history version has an invalid format".to_string())?;
    if envelope.version != 1 || envelope.record.id != record_id {
        return Err("The selected history version failed integrity checks".into());
    }
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "System clock is invalid".to_string())?
        .as_secs() as i64;
    transaction.execute(
        "INSERT INTO encrypted_item_history (record_id, created_at, nonce, ciphertext) VALUES (?1, ?2, ?3, ?4)",
        params![record_id, created_at, current.0, current.1],
    ).map_err(|_| "Could not preserve the current item before restoring".to_string())?;
    transaction
        .execute(
            "UPDATE encrypted_records SET nonce=?1, ciphertext=?2 WHERE record_id=?3",
            params![previous.0, previous.1, record_id],
        )
        .map_err(|_| "Could not restore the selected item version".to_string())?;
    let settings = read_item_history_settings(&transaction)?;
    prune_item_history(&transaction, settings.retention_days, settings.max_versions)?;
    transaction
        .commit()
        .map_err(|_| "Could not safely commit the history restore".to_string())?;
    Ok(())
}
pub fn change_master_password(
    path: &Path,
    key: &[u8; KEY_LEN],
    new_password: &str,
) -> Result<(), String> {
    if new_password.chars().count() < 12 {
        return Err("The master password must contain at least 12 characters".into());
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| "Secure random generation failed".to_string())?;
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "Secure random generation failed".to_string())?;
    let wrapping_key = Zeroizing::new(derive_wrapping_key(new_password, &salt)?);
    let wrapped_key = encrypt(&wrapping_key, &nonce, key, WRAP_AAD)?;

    let mut connection = connect(path)?;
    let transaction = connection
        .transaction()
        .map_err(|_| "Could not begin the master-password update".to_string())?;
    let changed = transaction.execute(
        "UPDATE vault_meta SET kdf_salt=?1, wrap_nonce=?2, wrapped_vault_key=?3 WHERE id=1 AND format_version=?4",
        params![salt.as_slice(), nonce.as_slice(), wrapped_key, FORMAT_VERSION],
    ).map_err(|_| "Could not update the master-password protection".to_string())?;
    if changed != 1 {
        return Err("Vault metadata is missing or uses an unsupported format".into());
    }
    transaction
        .commit()
        .map_err(|_| "Could not safely commit the master-password update".to_string())?;
    Ok(())
}

pub fn delete_record(path: &Path, id: &str) -> Result<(), String> {
    let c = connect(path)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "System clock is invalid".to_string())?
        .as_secs() as i64;
    let n=c.execute("INSERT INTO deleted_records(record_id,deleted_at) SELECT record_id,?2 FROM encrypted_records WHERE record_id=?1 AND NOT EXISTS(SELECT 1 FROM deleted_records WHERE record_id=?1)",params![id,now]).map_err(|_|"Could not move item to Trash".to_string())?;
    if n != 1 {
        return Err("Vault item was not found or is already in Trash".into());
    }
    Ok(())
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashedRecordSummary {
    pub record: VaultRecordSummary,
    pub deleted_at: i64,
}
pub fn get_trash_records(
    path: &Path,
    key: &[u8; KEY_LEN],
) -> Result<Vec<TrashedRecordSummary>, String> {
    let c = connect(path)?;
    let mut s=c.prepare("SELECT r.record_id,r.nonce,r.ciphertext,d.deleted_at FROM encrypted_records r JOIN deleted_records d ON d.record_id=r.record_id ORDER BY d.deleted_at DESC").map_err(|_|"Could not read Trash".to_string())?;
    let rows = s
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(|_| "Could not read Trash".to_string())?;
    let mut out = Vec::new();
    for row in rows {
        let (id, n, cipher, at) =
            row.map_err(|_| "A trashed item could not be read".to_string())?;
        let plain = Zeroizing::new(decrypt(key, &n, &cipher, &record_aad(&id))?);
        let env: VaultSummaryEnvelope = serde_json::from_slice(&plain)
            .map_err(|_| "A trashed item has an invalid format".to_string())?;
        if env.version != 1 || env.record.id != id {
            return Err("A trashed item failed integrity checks".into());
        }
        out.push(TrashedRecordSummary {
            record: env.record,
            deleted_at: at,
        });
    }
    Ok(out)
}
pub fn restore_deleted_record(path: &Path, id: &str) -> Result<(), String> {
    let c = connect(path)?;
    let n = c
        .execute("DELETE FROM deleted_records WHERE record_id=?1", [id])
        .map_err(|_| "Could not restore item".to_string())?;
    if n != 1 {
        return Err("Trashed item was not found".into());
    }
    Ok(())
}
pub fn restore_all_trash(path: &Path) -> Result<usize, String> {
    let mut connection = connect(path)?;
    let transaction = connection.transaction().map_err(|_| "Could not begin Trash restore".to_string())?;
    let count = transaction.execute("DELETE FROM deleted_records", [])
        .map_err(|_| "Could not restore Trash items".to_string())?;
    transaction.commit().map_err(|_| "Could not commit Trash restore".to_string())?;
    Ok(count)
}

pub fn empty_trash(path: &Path) -> Result<usize, String> {
    let mut connection = connect(path)?;
    let transaction = connection.transaction().map_err(|_| "Could not begin Empty Trash".to_string())?;
    transaction.execute(
        "DELETE FROM encrypted_item_history WHERE record_id IN (SELECT record_id FROM deleted_records)",
        [],
    ).map_err(|_| "Could not delete trashed item history".to_string())?;
    let count = transaction.execute(
        "DELETE FROM encrypted_records WHERE record_id IN (SELECT record_id FROM deleted_records)",
        [],
    ).map_err(|_| "Could not permanently delete trashed items".to_string())?;
    transaction.execute("DELETE FROM deleted_records", [])
        .map_err(|_| "Could not clear Trash metadata".to_string())?;
    transaction.commit().map_err(|_| "Could not commit Empty Trash".to_string())?;
    Ok(count)
}

pub fn permanently_delete_record(path: &Path, id: &str) -> Result<(), String> {
    let mut c = connect(path)?;
    let tx = c
        .transaction()
        .map_err(|_| "Could not begin permanent deletion".to_string())?;
    tx.execute(
        "DELETE FROM encrypted_item_history WHERE record_id=?1",
        [id],
    )
    .map_err(|_| "Could not delete item history".to_string())?;
    tx.execute("DELETE FROM deleted_records WHERE record_id=?1", [id])
        .map_err(|_| "Could not remove Trash metadata".to_string())?;
    let n = tx
        .execute("DELETE FROM encrypted_records WHERE record_id=?1", [id])
        .map_err(|_| "Could not permanently delete item".to_string())?;
    if n != 1 {
        return Err("Trashed item was not found".into());
    }
    tx.commit()
        .map_err(|_| "Could not commit permanent deletion".to_string())?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardEntrySummary {
    pub id: i64,
    pub created_at: i64,
}

const CLIPBOARD_DEFAULT_LIMIT: i64 = 50;
const CLIPBOARD_DEFAULT_RETENTION_DAYS: i64 = 7;
const CLIPBOARD_MAX_LIMIT: i64 = 200;
const CLIPBOARD_MAX_RETENTION_DAYS: i64 = 90;
const CLIPBOARD_MAX_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardHistorySettings {
    pub retention_days: i64,
    pub max_entries: i64,
}

fn read_clipboard_settings(connection: &Connection) -> Result<ClipboardHistorySettings, String> {
    connection.query_row(
        "SELECT retention_days, max_entries FROM clipboard_history_settings WHERE id=1",
        [],
        |row| Ok(ClipboardHistorySettings { retention_days: row.get(0)?, max_entries: row.get(1)? }),
    ).map_err(|_| "Could not read clipboard history settings".to_string())
}

pub fn get_clipboard_history_settings(path: &Path) -> Result<ClipboardHistorySettings, String> {
    let connection = connect(path)?;
    read_clipboard_settings(&connection)
}

pub fn set_clipboard_history_settings(
    path: &Path,
    retention_days: i64,
    max_entries: i64,
) -> Result<ClipboardHistorySettings, String> {
    if ![1, 3, 7, 14, 30, 90].contains(&retention_days) {
        return Err("Choose a clipboard retention period between 1 and 90 days".into());
    }
    if ![10, 25, 50, 100, 200].contains(&max_entries) {
        return Err("Choose a clipboard history limit between 10 and 200 entries".into());
    }
    let mut connection = connect(path)?;
    let transaction = connection.transaction()
        .map_err(|_| "Could not begin clipboard settings update".to_string())?;
    transaction.execute(
        "UPDATE clipboard_history_settings SET retention_days=?1, max_entries=?2 WHERE id=1",
        params![retention_days, max_entries],
    ).map_err(|_| "Could not save clipboard history settings".to_string())?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "System clock is invalid".to_string())?.as_secs() as i64;
    transaction.execute(
        "DELETE FROM encrypted_clipboard_history
         WHERE created_at < ?1 OR clipboard_id IN (
            SELECT clipboard_id FROM encrypted_clipboard_history
            ORDER BY created_at DESC, clipboard_id DESC
            LIMIT -1 OFFSET ?2
         )",
        params![now.saturating_sub(retention_days * 24 * 60 * 60), max_entries],
    ).map_err(|_| "Could not apply clipboard history retention".to_string())?;
    transaction.commit().map_err(|_| "Could not commit clipboard history settings".to_string())?;
    Ok(ClipboardHistorySettings { retention_days, max_entries })
}

fn clipboard_aad(id: i64) -> Vec<u8> {
    format!("MasterKey encrypted clipboard v1:{id}").into_bytes()
}

pub fn add_clipboard_entry(
    path: &Path,
    key: &[u8; KEY_LEN],
    value: &str,
) -> Result<ClipboardEntrySummary, String> {
    if value.is_empty() {
        return Err("There is nothing to save to clipboard history".into());
    }
    if value.len() > CLIPBOARD_MAX_BYTES {
        return Err("Clipboard entries must be 1 MiB or smaller".into());
    }
    let plaintext = Zeroizing::new(value.as_bytes().to_vec());
    let mut nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "Secure random generation failed".to_string())?;
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "System clock is invalid".to_string())?
        .as_secs() as i64;
    let mut connection = connect(path)?;
    let transaction = connection
        .transaction()
        .map_err(|_| "Could not begin clipboard history update".to_string())?;
    transaction.execute(
        "INSERT INTO encrypted_clipboard_history (created_at, nonce, ciphertext) VALUES (?1, ?2, X'')",
        params![created_at, nonce.as_slice()],
    ).map_err(|_| "Could not create clipboard history entry".to_string())?;
    let id = transaction.last_insert_rowid();
    let ciphertext = encrypt(key, &nonce, &plaintext, &clipboard_aad(id))?;
    transaction
        .execute(
            "UPDATE encrypted_clipboard_history SET ciphertext=?1 WHERE clipboard_id=?2",
            params![ciphertext, id],
        )
        .map_err(|_| "Could not encrypt clipboard history entry".to_string())?;
    let settings = read_clipboard_settings(&transaction)?;
    transaction
        .execute(
            "DELETE FROM encrypted_clipboard_history
         WHERE clipboard_id IN (
            SELECT clipboard_id FROM encrypted_clipboard_history
            ORDER BY created_at DESC, clipboard_id DESC
            LIMIT -1 OFFSET ?1
         ) OR created_at < ?2",
            params![
                settings.max_entries,
                created_at.saturating_sub(settings.retention_days * 24 * 60 * 60)
            ],
        )
        .map_err(|_| "Could not prune clipboard history".to_string())?;
    transaction
        .commit()
        .map_err(|_| "Could not safely save clipboard history".to_string())?;
    Ok(ClipboardEntrySummary { id, created_at })
}

pub fn get_clipboard_history(path: &Path) -> Result<Vec<ClipboardEntrySummary>, String> {
    let connection = connect(path)?;
    let mut statement = connection
        .prepare(
            "SELECT clipboard_id, created_at FROM encrypted_clipboard_history
         ORDER BY created_at DESC, clipboard_id DESC LIMIT ?1",
        )
        .map_err(|_| "Could not read clipboard history".to_string())?;
    let settings = read_clipboard_settings(&connection)?;
    let rows = statement
        .query_map([settings.max_entries], |row| {
            Ok(ClipboardEntrySummary {
                id: row.get(0)?,
                created_at: row.get(1)?,
            })
        })
        .map_err(|_| "Could not read clipboard history".to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|_| "A clipboard history entry could not be read".to_string())
}

pub fn get_clipboard_entry(
    path: &Path,
    key: &[u8; KEY_LEN],
    id: i64,
) -> Result<Zeroizing<String>, String> {
    if id <= 0 {
        return Err("Clipboard history entry was not found".into());
    }
    let connection = connect(path)?;
    let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = connection
        .query_row(
            "SELECT nonce, ciphertext FROM encrypted_clipboard_history WHERE clipboard_id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| "Clipboard history entry was not found".to_string())?;
    let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &clipboard_aad(id))?);
    let value = String::from_utf8(plaintext.to_vec())
        .map_err(|_| "Clipboard history entry is not valid text".to_string())?;
    Ok(Zeroizing::new(value))
}

pub fn delete_clipboard_entry(path: &Path, id: i64) -> Result<(), String> {
    let connection = connect(path)?;
    let changed = connection
        .execute(
            "DELETE FROM encrypted_clipboard_history WHERE clipboard_id=?1",
            [id],
        )
        .map_err(|_| "Could not delete clipboard history entry".to_string())?;
    if changed == 0 {
        return Err("Clipboard history entry was not found".into());
    }
    Ok(())
}

pub fn clear_clipboard_history(path: &Path) -> Result<(), String> {
    let connection = connect(path)?;
    connection
        .execute("DELETE FROM encrypted_clipboard_history", [])
        .map_err(|_| "Could not clear clipboard history".to_string())?;
    Ok(())
}



#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorHistoryEntry { pub id: i64, pub created_at: i64, pub mode: String }

fn generator_aad(id: i64) -> Vec<u8> {
    format!("MasterKey encrypted generator history v1:{id}").into_bytes()
}

pub fn add_generator_history(path: &Path, key: &[u8; KEY_LEN], mode: &str, value: &str) -> Result<GeneratorHistoryEntry, String> {
    if !["password", "passphrase"].contains(&mode) { return Err("Unsupported generator history type".into()); }
    if value.is_empty() || value.len() > 4096 { return Err("Generated values must be between 1 byte and 4 KiB".into()); }
    let plaintext = Zeroizing::new(value.as_bytes().to_vec());
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.try_fill_bytes(&mut nonce).map_err(|_| "Secure random generation failed".to_string())?;
    let created_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "System clock is invalid".to_string())?.as_secs() as i64;
    let mut connection = connect(path)?;
    let transaction = connection.transaction().map_err(|_| "Could not begin generator history update".to_string())?;
    transaction.execute("INSERT INTO encrypted_generator_history (created_at, mode, nonce, ciphertext) VALUES (?1, ?2, ?3, X'')",
        params![created_at, mode, nonce.as_slice()]).map_err(|_| "Could not create generator history entry".to_string())?;
    let id = transaction.last_insert_rowid();
    let ciphertext = encrypt(key, &nonce, &plaintext, &generator_aad(id))?;
    transaction.execute("UPDATE encrypted_generator_history SET ciphertext=?1 WHERE generator_id=?2",
        params![ciphertext, id]).map_err(|_| "Could not encrypt generated value".to_string())?;
    transaction.execute("DELETE FROM encrypted_generator_history WHERE generator_id IN (
        SELECT generator_id FROM encrypted_generator_history ORDER BY created_at DESC, generator_id DESC LIMIT -1 OFFSET 20)", [])
        .map_err(|_| "Could not prune generator history".to_string())?;
    transaction.commit().map_err(|_| "Could not save generator history".to_string())?;
    Ok(GeneratorHistoryEntry { id, created_at, mode: mode.to_string() })
}

pub fn get_generator_history(path: &Path) -> Result<Vec<GeneratorHistoryEntry>, String> {
    let connection = connect(path)?;
    let mut statement = connection.prepare("SELECT generator_id, created_at, mode FROM encrypted_generator_history ORDER BY created_at DESC, generator_id DESC LIMIT 20")
        .map_err(|_| "Could not read generator history".to_string())?;
    let rows = statement.query_map([], |row| Ok(GeneratorHistoryEntry { id: row.get(0)?, created_at: row.get(1)?, mode: row.get(2)? }))
        .map_err(|_| "Could not read generator history".to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|_| "A generator history entry could not be read".to_string())
}

pub fn get_generator_history_value(path: &Path, key: &[u8; KEY_LEN], id: i64) -> Result<Zeroizing<String>, String> {
    let connection = connect(path)?;
    let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = connection.query_row("SELECT nonce, ciphertext FROM encrypted_generator_history WHERE generator_id=?1",
        [id], |row| Ok((row.get(0)?, row.get(1)?))).map_err(|_| "Generator history entry was not found".to_string())?;
    let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &generator_aad(id))?);
    let value = String::from_utf8(plaintext.to_vec()).map_err(|_| "Generated value is not valid text".to_string())?;
    Ok(Zeroizing::new(value))
}

pub fn delete_generator_history(path: &Path, id: i64) -> Result<(), String> {
    let connection = connect(path)?;
    let changed = connection.execute("DELETE FROM encrypted_generator_history WHERE generator_id=?1", [id])
        .map_err(|_| "Could not delete generator history entry".to_string())?;
    if changed == 0 { return Err("Generator history entry was not found".into()); }
    Ok(())
}

pub fn clear_generator_history(path: &Path) -> Result<(), String> {
    let connection = connect(path)?;
    connection.execute("DELETE FROM encrypted_generator_history", []).map_err(|_| "Could not clear generator history".to_string())?;
    Ok(())
}

const BACKUP_MAGIC: &[u8; 8] = b"MKBACKUP";
const BACKUP_VERSION: u8 = 1;
const BACKUP_IDENTITY_AAD: &[u8] = b"MasterKey backup identity v1";
const BACKUP_IDENTITY: &[u8] = b"MasterKey vault identity confirmation v1";
const BACKUP_DATA_AAD: &[u8] = b"MasterKey encrypted backup v1";
const BACKUP_MAX_BYTES: usize = 128 * 1024 * 1024;
const BACKUP_HEADER_LEN: usize = 8 + 1 + NONCE_LEN + BACKUP_IDENTITY.len() + 16 + NONCE_LEN;

pub fn export_encrypted_backup(path: &Path, key: &[u8; KEY_LEN]) -> Result<Vec<u8>, String> {
    let connection = connect(path)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|_| "Could not prepare the vault for backup".to_string())?;
    drop(connection);

    let database = Zeroizing::new(
        std::fs::read(path).map_err(|_| "Could not read the vault database for backup".to_string())?
    );
    if database.is_empty() || database.len() > BACKUP_MAX_BYTES {
        return Err("The vault is empty or exceeds the 128 MiB backup limit".into());
    }

    let mut identity_nonce = [0u8; NONCE_LEN];
    let mut data_nonce = [0u8; NONCE_LEN];
    OsRng.try_fill_bytes(&mut identity_nonce)
        .map_err(|_| "Secure random generation failed".to_string())?;
    OsRng.try_fill_bytes(&mut data_nonce)
        .map_err(|_| "Secure random generation failed".to_string())?;

    let identity = encrypt(key, &identity_nonce, BACKUP_IDENTITY, BACKUP_IDENTITY_AAD)?;
    let ciphertext = encrypt(key, &data_nonce, &database, BACKUP_DATA_AAD)?;
    let mut output = Vec::with_capacity(BACKUP_HEADER_LEN + ciphertext.len());
    output.extend_from_slice(BACKUP_MAGIC);
    output.push(BACKUP_VERSION);
    output.extend_from_slice(&identity_nonce);
    output.extend_from_slice(&identity);
    output.extend_from_slice(&data_nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn validate_backup_database(path: &Path, key: &[u8; KEY_LEN]) -> Result<(), String> {
    let connection = connect(path)?;
    let integrity: String = connection.query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|_| "The backup database failed its integrity check".to_string())?;
    if integrity != "ok" {
        return Err("The backup database is damaged and cannot be restored".into());
    }
    let (version, salt, wrap_nonce, wrapped): (i64, Vec<u8>, Vec<u8>, Vec<u8>) =
        connection.query_row(
            "SELECT format_version, kdf_salt, wrap_nonce, wrapped_vault_key FROM vault_meta WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).map_err(|_| "The backup does not contain valid MasterKey vault metadata".to_string())?;
    if version != FORMAT_VERSION || salt.len() != SALT_LEN || wrap_nonce.len() != NONCE_LEN || wrapped.len() != KEY_LEN + 16 {
        return Err("The backup uses an unsupported or damaged vault format".into());
    }

    {
        let mut statement = connection.prepare("SELECT record_id, nonce, ciphertext FROM encrypted_records")
            .map_err(|_| "The backup is missing its encrypted records table".to_string())?;
        let rows = statement.query_map([], |row| Ok((
            row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?
        ))).map_err(|_| "Could not validate backup records".to_string())?;
        for row in rows {
            let (id, nonce, ciphertext) = row.map_err(|_| "A backup record could not be read".to_string())?;
            let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(&id))?);
            let envelope: VaultEnvelope = serde_json::from_slice(&plaintext)
                .map_err(|_| "A backup record has an invalid format".to_string())?;
            if envelope.version != 1 || envelope.record.id != id {
                return Err("A backup record failed its integrity checks".into());
            }
        }
    }
    {
        let mut statement = connection.prepare("SELECT record_id, nonce, ciphertext FROM encrypted_item_history")
            .map_err(|_| "The backup is missing its item history table".to_string())?;
        let rows = statement.query_map([], |row| Ok((
            row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?
        ))).map_err(|_| "Could not validate backup history".to_string())?;
        for row in rows {
            let (id, nonce, ciphertext) = row.map_err(|_| "A backup history entry could not be read".to_string())?;
            let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &record_aad(&id))?);
            let envelope: VaultEnvelope = serde_json::from_slice(&plaintext)
                .map_err(|_| "A backup history entry has an invalid format".to_string())?;
            if envelope.version != 1 || envelope.record.id != id {
                return Err("A backup history entry failed its integrity checks".into());
            }
        }
    }
    {
        let mut statement = connection.prepare("SELECT clipboard_id, nonce, ciphertext FROM encrypted_clipboard_history")
            .map_err(|_| "The backup is missing its clipboard history table".to_string())?;
        let rows = statement.query_map([], |row| Ok((
            row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?
        ))).map_err(|_| "Could not validate backup clipboard history".to_string())?;
        for row in rows {
            let (id, nonce, ciphertext) = row.map_err(|_| "A backup clipboard entry could not be read".to_string())?;
            let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &clipboard_aad(id))?);
            std::str::from_utf8(&plaintext)
                .map_err(|_| "A backup clipboard entry is not valid text".to_string())?;
        }
    }
    {
        let mut statement = connection.prepare("SELECT generator_id, nonce, ciphertext FROM encrypted_generator_history")
            .map_err(|_| "The backup is missing its encrypted generator history table".to_string())?;
        let rows = statement.query_map([], |row| Ok((
            row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?
        ))).map_err(|_| "Could not validate generator history in backup".to_string())?;
        for row in rows {
            let (id, nonce, ciphertext) = row.map_err(|_| "A generator history entry could not be read".to_string())?;
            let plaintext = Zeroizing::new(decrypt(key, &nonce, &ciphertext, &generator_aad(id))?);
            let value = std::str::from_utf8(&plaintext)
                .map_err(|_| "A generator history entry is not valid text".to_string())?;
            if value.is_empty() || value.len() > 4096 {
                return Err("A generator history entry has an invalid size".into());
            }
        }
    }
    Ok(())
}

pub fn restore_encrypted_backup(
    path: &Path,
    key: &[u8; KEY_LEN],
    backup: &[u8],
) -> Result<(), String> {
    if backup.len() < BACKUP_HEADER_LEN + 16 || backup.len() > BACKUP_MAX_BYTES + BACKUP_HEADER_LEN + 16 {
        return Err("The selected file is not a valid MasterKey backup".into());
    }
    if &backup[..8] != BACKUP_MAGIC || backup[8] != BACKUP_VERSION {
        return Err("The backup format is unsupported or invalid".into());
    }

    let identity_nonce = &backup[9..9 + NONCE_LEN];
    let identity_start = 9 + NONCE_LEN;
    let identity_end = identity_start + BACKUP_IDENTITY.len() + 16;
    let data_nonce_start = identity_end;
    let data_nonce_end = data_nonce_start + NONCE_LEN;
    let identity = Zeroizing::new(decrypt(
        key,
        identity_nonce,
        &backup[identity_start..identity_end],
        BACKUP_IDENTITY_AAD,
    ).map_err(|_| "This backup belongs to a different vault or has been damaged".to_string())?);
    if identity.as_slice() != BACKUP_IDENTITY {
        return Err("This backup belongs to a different vault".into());
    }
    let database = Zeroizing::new(decrypt(
        key,
        &backup[data_nonce_start..data_nonce_end],
        &backup[data_nonce_end..],
        BACKUP_DATA_AAD,
    ).map_err(|_| "The backup could not be authenticated and may be damaged".to_string())?);
    if database.is_empty() || database.len() > BACKUP_MAX_BYTES {
        return Err("The backup database exceeds the supported size".into());
    }

    let parent = path.parent().ok_or_else(|| "The vault database path is invalid".to_string())?;
    let token = uuid::Uuid::new_v4().to_string();
    let temporary = parent.join(format!(".masterkey-restore-{token}.tmp"));
    let previous = parent.join(format!(".masterkey-previous-{token}.tmp"));

    let result = (|| {
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)
                .map_err(|_| "Could not prepare a temporary restore file".to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|_| "Could not restrict temporary restore permissions".to_string())?;
            }
            file.write_all(&database)
                .map_err(|_| "Could not write the authenticated backup data".to_string())?;
            file.sync_all().map_err(|_| "Could not safely flush the restore file".to_string())?;
        }

        validate_backup_database(&temporary, key)?;

        // Keep the currently active master-password wrapper. Restoring an older
        // backup must not silently roll the user's master password backwards.
        let current = connect(path)?;
        let metadata: (i64, Vec<u8>, Vec<u8>, Vec<u8>) = current.query_row(
            "SELECT format_version, kdf_salt, wrap_nonce, wrapped_vault_key FROM vault_meta WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).map_err(|_| "The current vault metadata is unavailable".to_string())?;
        drop(current);

        {
            let restored = connect(&temporary)?;
            let changed = restored.execute(
                "UPDATE vault_meta SET format_version=?1, kdf_salt=?2, wrap_nonce=?3, wrapped_vault_key=?4 WHERE id=1",
                params![metadata.0, metadata.1, metadata.2, metadata.3],
            ).map_err(|_| "Could not preserve the current master-password protection".to_string())?;
            if changed != 1 {
                return Err("The backup vault metadata could not be updated safely".into());
            }
        }
        validate_backup_database(&temporary, key)?;

        // Both files are in the same directory, so the final rename stays on
        // one filesystem. Keep a rollback copy until the replacement succeeds.
        std::fs::rename(path, &previous)
            .map_err(|_| "Could not safely stage the current vault for restoration".to_string())?;
        if let Err(_) = std::fs::rename(&temporary, path) {
            let _ = std::fs::rename(&previous, path);
            return Err("Could not install the restored vault. The original vault was preserved.".into());
        }
        let _ = std::fs::remove_file(&previous);
        Ok(())
    })();

    if temporary.exists() {
        let _ = std::fs::remove_file(&temporary);
    }
    if previous.exists() && !path.exists() {
        let _ = std::fs::rename(&previous, path);
    } else if previous.exists() {
        let _ = std::fs::remove_file(&previous);
    }
    result
}


const RECOVERY_MAGIC: &[u8; 8] = b"MKRECOV1";
const RECOVERY_VERSION: u8 = 1;
const RECOVERY_AAD: &[u8] = b"MasterKey standalone recovery backup v1";
const RECOVERY_HEADER_LEN: usize = 8 + 1 + SALT_LEN + NONCE_LEN;
const RECOVERY_MAX_BYTES: usize = BACKUP_MAX_BYTES + RECOVERY_HEADER_LEN + 16;

pub fn export_standalone_backup(path: &Path, key: &[u8; KEY_LEN], master_password: &str) -> Result<Vec<u8>, String> {
    let verified = Zeroizing::new(unlock(path, master_password)?);
    if !bool::from(verified[..].ct_eq(&key[..])) { return Err("The supplied master password does not unlock this vault".into()); }
    let connection = connect(path)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").map_err(|_| "Could not prepare the vault for recovery backup".to_string())?;
    drop(connection);
    let database = Zeroizing::new(std::fs::read(path).map_err(|_| "Could not read the vault database for recovery backup".to_string())?);
    if database.is_empty() || database.len() > BACKUP_MAX_BYTES { return Err("The vault is empty or exceeds the 128 MiB backup limit".into()); }
    let mut salt = [0u8; SALT_LEN]; let mut nonce = [0u8; NONCE_LEN];
    OsRng.try_fill_bytes(&mut salt).map_err(|_| "Secure random generation failed".to_string())?;
    OsRng.try_fill_bytes(&mut nonce).map_err(|_| "Secure random generation failed".to_string())?;
    let recovery_key = Zeroizing::new(derive_wrapping_key(master_password, &salt)?);
    let ciphertext = encrypt(&recovery_key, &nonce, &database, RECOVERY_AAD)?;
    let mut output = Vec::with_capacity(RECOVERY_HEADER_LEN + ciphertext.len());
    output.extend_from_slice(RECOVERY_MAGIC); output.push(RECOVERY_VERSION); output.extend_from_slice(&salt); output.extend_from_slice(&nonce); output.extend_from_slice(&ciphertext);
    Ok(output)
}

pub fn restore_standalone_backup(path: &Path, master_password: &str, backup: &[u8]) -> Result<[u8; KEY_LEN], String> {
    if backup.len() < RECOVERY_HEADER_LEN + 16 || backup.len() > RECOVERY_MAX_BYTES { return Err("The selected file is not a valid standalone MasterKey recovery backup".into()); }
    if &backup[..8] != RECOVERY_MAGIC || backup[8] != RECOVERY_VERSION { return Err("The standalone recovery backup format is unsupported or invalid".into()); }
    if path.exists() { return Err("A vault already exists on this device. Preserve it separately before restoring to avoid overwriting it.".into()); }
    let salt = &backup[9..9 + SALT_LEN]; let nonce_start = 9 + SALT_LEN; let nonce_end = nonce_start + NONCE_LEN;
    let recovery_key = Zeroizing::new(derive_wrapping_key(master_password, salt)?);
    let database = Zeroizing::new(decrypt(&recovery_key, &backup[nonce_start..nonce_end], &backup[nonce_end..], RECOVERY_AAD)
        .map_err(|_| "The master password is incorrect or the recovery backup is damaged".to_string())?);
    if database.is_empty() || database.len() > BACKUP_MAX_BYTES { return Err("The recovery database exceeds the supported size".into()); }
    let parent = path.parent().ok_or_else(|| "The vault database path is invalid".to_string())?;
    let temporary = parent.join(format!(".masterkey-recovery-{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)
                .map_err(|_| "Could not prepare a temporary recovery file".to_string())?;
            #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|_| "Could not restrict recovery file permissions".to_string())?; }
            file.write_all(&database).map_err(|_| "Could not write authenticated recovery data".to_string())?;
            file.sync_all().map_err(|_| "Could not flush recovered vault data".to_string())?;
        }
        let restored_key = Zeroizing::new(unlock(&temporary, master_password)
            .map_err(|_| "The recovery file does not match this master password or is not a valid vault".to_string())?);
        validate_backup_database(&temporary, &restored_key)?;
        if path.exists() { return Err("A vault appeared at the restore destination. Nothing was overwritten.".into()); }
        std::fs::rename(&temporary, path).map_err(|_| "Could not install the recovered vault. The recovery file was preserved.".to_string())?;
        Ok(*restored_key)
    })();
    if temporary.exists() { let _ = std::fs::remove_file(&temporary); }
    result
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn password_health_returns_guidance_without_exposing_password_values() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "health recommendations test password").unwrap();
        let short = add_record(&path, &key, "Short".into(), "short-user".into(), "tiny".into(),
            "short.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        let reused_a = add_record(&path, &key, "Reuse A".into(), "a-user".into(), "shared-secret-value".into(),
            "a.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        let reused_b = add_record(&path, &key, "Reuse B".into(), "b-user".into(), "shared-secret-value".into(),
            "b.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        let report = password_health(&path, &key).unwrap();
        assert!(report.weak.iter().any(|item| item.id == short.id));
        assert!(report.reused.iter().any(|item| item.id == reused_a.id));
        assert!(report.reused.iter().any(|item| item.id == reused_b.id));
        assert!(report.recommendations.iter().any(|item| item.id == short.id && item.issue == "Short password"));
        assert!(report.recommendations.iter().any(|item| item.id == reused_a.id && item.issue == "Reused password"));
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("tiny"));
        assert!(!serialized.contains("shared-secret-value"));
    }

    #[test]
    fn generator_history_is_encrypted_bounded_and_retrievable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "generator history test password").unwrap();
        for index in 0..25 {
            add_generator_history(&path, &key, "password", &format!("generated-secret-{index}")).unwrap();
        }
        let entries = get_generator_history(&path).unwrap();
        assert_eq!(entries.len(), 20);
        assert_eq!(get_generator_history_value(&path, &key, entries[0].id).unwrap().as_str(), "generated-secret-24");
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(b"generated-secret-24".len()).any(|w| w == b"generated-secret-24"));
        assert!(add_generator_history(&path, &key, "username", "not allowed").is_err());
        delete_generator_history(&path, entries[0].id).unwrap();
        assert_eq!(get_generator_history(&path).unwrap().len(), 19);
        clear_generator_history(&path).unwrap();
        assert!(get_generator_history(&path).unwrap().is_empty());
    }

    #[test]
    fn standalone_recovery_backup_restores_on_fresh_install_and_rejects_bad_password() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.sqlite3");
        let destination = directory.path().join("restored.sqlite3");
        let password = "standalone recovery test password";
        let key = create(&source, password).unwrap();
        let saved = add_record(&source, &key, "Recovery account".into(), "recovery-user".into(),
            "recovery-secret".into(), "recovery.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        let backup = export_standalone_backup(&source, &key, password).unwrap();
        assert!(backup.starts_with(RECOVERY_MAGIC));
        let mut tampered = backup.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(restore_standalone_backup(&directory.path().join("tampered.sqlite3"), password, &tampered).is_err());
        assert!(!backup.windows(b"recovery-secret".len()).any(|w| w == b"recovery-secret"));
        assert!(export_standalone_backup(&source, &key, "incorrect master password").is_err());
        assert!(restore_standalone_backup(&destination, "incorrect master password", &backup).is_err());
        assert!(!destination.exists());
        let restored_key = restore_standalone_backup(&destination, password, &backup).unwrap();
        assert_eq!(restored_key, key);
        assert_eq!(unlock(&destination, password).unwrap(), key);
        let restored = get_record(&destination, &restored_key, &saved.id).unwrap();
        assert_eq!(restored.password.as_str(), "recovery-secret");
        assert!(restore_standalone_backup(&destination, password, &backup).is_err());
    }

    #[test]
    fn encrypted_backup_round_trip_restores_records_and_keeps_current_password() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let password = "backup test sufficiently long passphrase";
        let key = create(&path, password).unwrap();
        let saved = add_record(
            &path, &key, "Backup account".into(), "backup-user".into(),
            "backup-secret-value".into(), "backup.example".into(), "Login".into(),
            serde_json::json!({"notes":"backup note"}),
        ).unwrap();
        add_clipboard_entry(&path, &key, "backup clipboard secret").unwrap();
        let backup = export_encrypted_backup(&path, &key).unwrap();
        assert!(backup.starts_with(BACKUP_MAGIC));
        assert!(!backup.windows(b"backup-secret-value".len()).any(|w| w == b"backup-secret-value"));

        update_record(
            &path, &key, saved.id.clone(), "Changed".into(), "changed-user".into(),
            "changed-secret".into(), "changed.example".into(), "Login".into(),
            serde_json::json!({}),
        ).unwrap();

        change_master_password(&path, &key, "updated backup test passphrase").unwrap();
        restore_encrypted_backup(&path, &key, &backup).unwrap();
        let restored = get_record(&path, &key, &saved.id).unwrap();
        assert_eq!(restored.title, "Backup account");
        assert_eq!(restored.password.as_str(), "backup-secret-value");
        assert_eq!(get_clipboard_history(&path).unwrap().len(), 1);
        assert!(unlock(&path, password).is_err());
        assert_eq!(unlock(&path, "updated backup test passphrase").unwrap(), key);
    }

    #[test]
    fn encrypted_backup_rejects_wrong_vault_and_tampering_without_changing_data() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.sqlite3");
        let second = directory.path().join("second.sqlite3");
        let first_key = create(&first, "first backup test password").unwrap();
        let second_key = create(&second, "second backup test password").unwrap();
        add_record(
            &first, &first_key, "First".into(), "user".into(), "secret".into(),
            "first.example".into(), "Login".into(), serde_json::json!({}),
        ).unwrap();
        add_record(
            &second, &second_key, "Keep me".into(), "user".into(), "safe".into(),
            "second.example".into(), "Login".into(), serde_json::json!({}),
        ).unwrap();
        let backup = export_encrypted_backup(&first, &first_key).unwrap();
        assert!(restore_encrypted_backup(&second, &second_key, &backup).is_err());
        let mut tampered = backup.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert!(restore_encrypted_backup(&first, &first_key, &tampered).is_err());
        assert_eq!(get_records(&second, &second_key).unwrap()[0].title, "Keep me");
        assert_eq!(get_records(&first, &first_key).unwrap()[0].title, "First");
    }

    #[test]
    fn item_history_settings_are_persisted_validated_and_prune_per_item() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "item history settings test passphrase").unwrap();
        let saved = add_record(&path, &key, "History item".into(), "user".into(), "initial".into(),
            "history.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        let defaults = get_item_history_settings(&path).unwrap();
        assert_eq!(defaults.retention_days, 90);
        assert_eq!(defaults.max_versions, 50);
        let settings = set_item_history_settings(&path, 0, 10).unwrap();
        assert_eq!(settings.retention_days, 0);
        assert_eq!(settings.max_versions, 10);
        for index in 0..12 {
            update_record(&path, &key, saved.id.clone(), format!("Version {index}"), "user".into(),
                format!("secret-{index}"), "history.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        }
        assert_eq!(get_record_history(&path, &key, &saved.id).unwrap().len(), 10);
        assert_eq!(get_item_history_settings(&path).unwrap().max_versions, 10);
        assert!(set_item_history_settings(&path, 2, 10).is_err());
        assert!(set_item_history_settings(&path, 7, 999).is_err());
        let connection = connect(&path).unwrap();
        connection.execute("UPDATE encrypted_item_history SET created_at=1", []).unwrap();
        set_item_history_settings(&path, 7, 10).unwrap();
        assert!(get_record_history(&path, &key, &saved.id).unwrap().is_empty());
    }

    #[test]
    fn trash_can_be_restored_or_emptied_as_an_atomic_batch() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "bulk Trash test passphrase").unwrap();
        let first = add_record(&path, &key, "First".into(), "one".into(), "secret-one".into(),
            "one.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        let second = add_record(&path, &key, "Second".into(), "two".into(), "secret-two".into(),
            "two.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        update_record(&path, &key, first.id.clone(), "First updated".into(), "one".into(),
            "secret-one-updated".into(), "one.example".into(), "Login".into(), serde_json::json!({})).unwrap();
        delete_record(&path, &first.id).unwrap();
        delete_record(&path, &second.id).unwrap();
        assert_eq!(get_trash_records(&path, &key).unwrap().len(), 2);
        assert_eq!(restore_all_trash(&path).unwrap(), 2);
        assert_eq!(get_records(&path, &key).unwrap().len(), 2);
        delete_record(&path, &first.id).unwrap();
        delete_record(&path, &second.id).unwrap();
        assert_eq!(empty_trash(&path).unwrap(), 2);
        assert!(get_trash_records(&path, &key).unwrap().is_empty());
        assert!(get_record(&path, &key, &first.id).is_err());
        let connection = connect(&path).unwrap();
        let history_count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM encrypted_item_history WHERE record_id=?1", [&first.id], |row| row.get(0)
        ).unwrap();
        assert_eq!(history_count, 0);
        assert_eq!(empty_trash(&path).unwrap(), 0);
    }

    #[test]
    fn clipboard_history_settings_are_persisted_validated_and_prune_existing_entries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "clipboard settings test passphrase").unwrap();
        for index in 0..12 {
            add_clipboard_entry(&path, &key, &format!("entry-{index}")).unwrap();
        }
        let settings = set_clipboard_history_settings(&path, 14, 10).unwrap();
        assert_eq!(settings.retention_days, 14);
        assert_eq!(settings.max_entries, 10);
        assert_eq!(get_clipboard_history(&path).unwrap().len(), 10);
        assert_eq!(get_clipboard_history_settings(&path).unwrap().max_entries, 10);
        assert!(set_clipboard_history_settings(&path, 2, 10).is_err());
        assert!(set_clipboard_history_settings(&path, 7, 999).is_err());
        add_clipboard_entry(&path, &key, "new-entry").unwrap();
        assert_eq!(get_clipboard_history(&path).unwrap().len(), 10);
    }

    #[test]
    fn clipboard_history_is_encrypted_and_metadata_only() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "clipboard history test passphrase").unwrap();
        let secret = "unique-clipboard-secret-9f2a";
        let saved = add_clipboard_entry(&path, &key, secret).unwrap();
        let listing = get_clipboard_history(&path).unwrap();
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].id, saved.id);
        assert!(!serde_json::to_string(&listing).unwrap().contains(secret));
        assert_eq!(
            get_clipboard_entry(&path, &key, saved.id).unwrap().as_str(),
            secret
        );
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes
            .windows(secret.len())
            .any(|window| window == secret.as_bytes()));
    }

    #[test]
    fn clipboard_history_uses_unique_nonces_and_supports_delete_and_clear() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "another clipboard test passphrase").unwrap();
        let first = add_clipboard_entry(&path, &key, "first value").unwrap();
        let second = add_clipboard_entry(&path, &key, "second value").unwrap();
        let connection = connect(&path).unwrap();
        let nonces: Vec<Vec<u8>> = {
            let mut statement = connection
                .prepare("SELECT nonce FROM encrypted_clipboard_history ORDER BY clipboard_id")
                .unwrap();
            let rows = statement.query_map([], |row| row.get(0)).unwrap();
            rows.collect::<Result<Vec<_>, _>>().unwrap()
        };
        assert_eq!(nonces.len(), 2);
        assert_ne!(nonces[0], nonces[1]);
        delete_clipboard_entry(&path, first.id).unwrap();
        assert!(get_clipboard_entry(&path, &key, first.id).is_err());
        clear_clipboard_history(&path).unwrap();
        assert!(get_clipboard_history(&path).unwrap().is_empty());
        assert_ne!(first.id, second.id);
    }

    #[test]
    fn clipboard_history_rejects_oversized_entries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "clipboard size test passphrase").unwrap();
        assert!(add_clipboard_entry(&path, &key, &"x".repeat(CLIPBOARD_MAX_BYTES + 1)).is_err());
    }

    #[test]
    fn vault_round_trip_and_wrong_password_rejection() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "a sufficiently long test passphrase").unwrap();
        let saved = add_record(
            &path,
            &key,
            "Test account".into(),
            "test-user".into(),
            "not-a-real-password".into(),
            "example.test".into(),
            "Login".into(),
            serde_json::json!({"tags":["personal","important"],"expiresAt":"2027-03-15","folder":"Personal/Finance/Banking"}),
        )
        .unwrap();

        assert_eq!(saved.tags, vec!["personal", "important"]);
        assert_eq!(saved.expires_at.as_deref(), Some("2027-03-15"));
        assert_eq!(saved.folder, "Personal/Finance/Banking");
        let unlocked = unlock(&path, "a sufficiently long test passphrase").unwrap();
        let records = get_records(&path, &unlocked).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, saved.id);
        assert_eq!(records[0].tags, vec!["personal", "important"]);
        assert_eq!(records[0].expires_at.as_deref(), Some("2027-03-15"));
        assert_eq!(records[0].folder, "Personal/Finance/Banking");
        let retrieved = get_record(&path, &unlocked, &saved.id).unwrap();
        assert_eq!(retrieved.password.as_str(), "not-a-real-password");
        assert_eq!(retrieved.tags, vec!["personal", "important"]);
        assert_eq!(retrieved.expires_at.as_deref(), Some("2027-03-15"));
        assert_eq!(retrieved.folder, "Personal/Finance/Banking");
        assert!(unlock(&path, "incorrect passphrase").is_err());
    }

    #[test]
    fn folder_paths_are_normalized_and_validated() {
        assert_eq!(
            normalize_folder_path("  Personal / Finance / Banking  ").unwrap(),
            "Personal/Finance/Banking"
        );
        assert_eq!(normalize_folder_path("").unwrap(), "");
        assert!(normalize_folder_path("Personal//Banking").is_err());
        assert!(normalize_folder_path("../Secrets").is_err());
        assert!(normalize_folder_path("a/b/c/d/e/f/g/h/i").is_err());
    }

    #[test]
    fn record_ciphertext_is_not_plaintext() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "another sufficiently long passphrase").unwrap();
        add_record(
            &path,
            &key,
            "DistinctiveTitle".into(),
            "distinctive-user".into(),
            "distinctive-secret".into(),
            "example.test".into(),
            "Login".into(),
            serde_json::json!({}),
        )
        .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes
            .windows(b"distinctive-secret".len())
            .any(|w| w == b"distinctive-secret"));
        assert!(!bytes
            .windows(b"DistinctiveTitle".len())
            .any(|w| w == b"DistinctiveTitle"));
    }
    #[test]
    fn record_update_reencrypts_and_preserves_identity() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "a sufficiently long update test passphrase").unwrap();
        let saved = add_record(
            &path,
            &key,
            "Old title".into(),
            "old-user".into(),
            "old-secret".into(),
            "old.example".into(),
            "Login".into(),
            serde_json::json!({"notes":"old note"}),
        )
        .unwrap();

        let updated = update_record(
            &path,
            &key,
            saved.id.clone(),
            "New title".into(),
            "new-user".into(),
            "new-secret".into(),
            "new.example".into(),
            "Login".into(),
            serde_json::json!({"notes":"updated note"}),
        )
        .unwrap();

        assert_eq!(updated.id, saved.id);
        assert_eq!(updated.title, "New title");
        let loaded = get_record(&path, &key, &saved.id).unwrap();
        assert_eq!(loaded.username, "new-user");
        assert_eq!(loaded.password.as_str(), "new-secret");
        assert_eq!(loaded.website, "new.example");
        assert_eq!(loaded.extra_fields["notes"], "updated note");
    }

    #[test]
    fn item_history_preserves_encrypted_versions_and_restore_is_reversible() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "a sufficiently long history test passphrase").unwrap();
        let saved = add_record(
            &path,
            &key,
            "Original".into(),
            "old-user".into(),
            "old-secret".into(),
            "old.example".into(),
            "Login".into(),
            serde_json::json!({"notes":"first"}),
        )
        .unwrap();
        update_record(
            &path,
            &key,
            saved.id.clone(),
            "Updated".into(),
            "new-user".into(),
            "new-secret".into(),
            "new.example".into(),
            "Login".into(),
            serde_json::json!({"notes":"second"}),
        )
        .unwrap();
        let history = get_record_history(&path, &key, &saved.id).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].title, "Original");
        assert_eq!(history[0].username, "old-user");
        restore_record_history(&path, &key, &saved.id, history[0].id).unwrap();
        let restored = get_record(&path, &key, &saved.id).unwrap();
        assert_eq!(restored.title, "Original");
        assert_eq!(restored.password.as_str(), "old-secret");
        let history_after_restore = get_record_history(&path, &key, &saved.id).unwrap();
        assert_eq!(history_after_restore.len(), 2);
        assert_eq!(history_after_restore[0].title, "Updated");
        let db = std::fs::read(&path).unwrap();
        assert!(!db.windows(b"old-secret".len()).any(|w| w == b"old-secret"));
        assert!(!db.windows(b"new-secret".len()).any(|w| w == b"new-secret"));
    }

    #[test]
    fn master_password_change_rewraps_the_same_vault_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let old_password = "old sufficiently long passphrase";
        let new_password = "new sufficiently long passphrase";
        let key = create(&path, old_password).unwrap();
        let saved = add_record(
            &path,
            &key,
            "Account".into(),
            "user".into(),
            "secret".into(),
            "example.test".into(),
            "Login".into(),
            serde_json::json!({}),
        )
        .unwrap();

        change_master_password(&path, &key, new_password).unwrap();

        assert!(unlock(&path, old_password).is_err());
        let unlocked = unlock(&path, new_password).unwrap();
        assert_eq!(unlocked, key);
        let loaded = get_record(&path, &unlocked, &saved.id).unwrap();
        assert_eq!(loaded.password.as_str(), "secret");
    }

    #[test]
    fn password_health_reports_weak_and_reused_without_returning_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "a sufficiently long health test passphrase").unwrap();
        add_record(
            &path,
            &key,
            "Weak".into(),
            "one".into(),
            "short".into(),
            "one.test".into(),
            "Login".into(),
            serde_json::json!({}),
        )
        .unwrap();
        add_record(
            &path,
            &key,
            "Reuse A".into(),
            "two".into(),
            "a-long-shared-password".into(),
            "two.test".into(),
            "Login".into(),
            serde_json::json!({}),
        )
        .unwrap();
        add_record(
            &path,
            &key,
            "Reuse B".into(),
            "three".into(),
            "a-long-shared-password".into(),
            "three.test".into(),
            "Login".into(),
            serde_json::json!({}),
        )
        .unwrap();
        let report = password_health(&path, &key).unwrap();
        assert_eq!(report.checked, 3);
        assert_eq!(report.weak.len(), 1);
        assert_eq!(report.weak[0].title, "Weak");
        assert_eq!(report.reused.len(), 2);
        let encoded = serde_json::to_string(&report).unwrap();
        assert!(!encoded.contains("a-long-shared-password"));
        assert!(!encoded.contains("short"));
    }

    #[test]
    fn breach_check_hashes_password_locally_and_returns_no_plaintext() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "a sufficiently long breach test passphrase").unwrap();
        let saved = add_record(
            &path,
            &key,
            "Test login".into(),
            "user".into(),
            "password".into(),
            "example.test".into(),
            "Login".into(),
            serde_json::json!({}),
        )
        .unwrap();
        let hashes = password_hashes(&path, &key).unwrap();
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].0.id, saved.id);
        assert_eq!(
            hashes[0].1.as_str(),
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        );
        assert!(!hashes[0].1.contains("password"));
    }
    #[test]
    fn csv_export_includes_active_secret_fields_and_excludes_trash_safely() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite3");
        let key = create(&path, "csv export test master password").unwrap();
        let active = add_record(
            &path, &key, "=Potential formula".into(), "csv-user".into(), "csv-secret-value".into(),
            "https://example.test".into(), "Login".into(), serde_json::json!({
                "tags": ["work", "migration"], "customSecret_apiToken": "custom-secret-value", "notes": "line one, line two"
            })
        ).unwrap();
        let trashed = add_record(
            &path, &key, "Trashed item".into(), "gone".into(), "trashed-secret".into(),
            "https://trash.test".into(), "Login".into(), serde_json::json!({})
        ).unwrap();
        delete_record(&path, &trashed.id).unwrap();
        let csv = export_records_csv(&path, &key).unwrap();
        assert!(csv.starts_with("id,title,username,password,website,category,favorite,tags_json,expires_at,folder,extra_fields_json\r\n"));
        assert!(csv.contains("'=Potential formula"));
        assert!(csv.contains("csv-secret-value"));
        assert!(csv.contains("custom-secret-value"));
        assert!(csv.contains("line one, line two"));
        assert!(csv.contains(&active.id));
        assert!(!csv.contains("Trashed item"));
        assert!(!csv.contains("trashed-secret"));
    }

    #[test]
    fn csv_escape_quotes_cells_and_neutralizes_spreadsheet_formulas() {
        assert_eq!(csv_escape("plain"), r#""plain""#);
        assert_eq!(csv_escape("a,\"b\""), r#""a,""b""""#);
        assert_eq!(csv_escape("  =1+1"), r#"'  =1+1""#);
        assert_eq!(csv_escape("@SUM(A1:A2)"), r#"'@SUM(A1:A2)""#);
    }

}
