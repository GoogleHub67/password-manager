use crate::vault::{self, VaultRecord, VaultRecordSummary};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tauri::{AppHandle, Manager, State};
use totp_rs::{Algorithm, Secret, TOTP};
use zeroize::Zeroizing;

#[derive(Default)]
pub struct VaultSession {
    unlocked: Mutex<Option<UnlockedVault>>,
    unlock_throttle: Mutex<UnlockThrottle>,
}

#[derive(Default)]
struct UnlockThrottle {
    failures: u32,
    blocked_until: Option<Instant>,
}

fn retry_delay(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::ZERO,
        2 => Duration::from_secs(1),
        3 => Duration::from_secs(2),
        4 => Duration::from_secs(4),
        5 => Duration::from_secs(8),
        6 => Duration::from_secs(16),
        _ => Duration::from_secs(30),
    }
}

fn verify_password_with_throttle(
    path: &Path,
    password: &str,
    throttle: &mut UnlockThrottle,
) -> Result<[u8; 32], String> {
    if let Some(until) = throttle.blocked_until {
        let now = Instant::now();
        if until > now {
            let remaining = until.duration_since(now);
            let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            return Err(format!(
                "Too many unsuccessful attempts. Try again in {seconds} seconds."
            ));
        }
        throttle.blocked_until = None;
    }

    match vault::unlock(path, password) {
        Ok(key) => {
            throttle.failures = 0;
            throttle.blocked_until = None;
            Ok(key)
        }
        Err(error) => {
            throttle.failures = throttle.failures.saturating_add(1);
            let delay = retry_delay(throttle.failures);
            if delay.is_zero() {
                Err(error)
            } else {
                throttle.blocked_until = Some(Instant::now() + delay);
                Err(format!(
                    "{error}. Try again in {} seconds.",
                    delay.as_secs()
                ))
            }
        }
    }
}

struct UnlockedVault {
    key: Zeroizing<[u8; 32]>,
    database_path: PathBuf,
}

fn database_path(app: &AppHandle) -> Result<PathBuf, String> {
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|_| "Could not locate MasterKey's application data directory".to_string())?;
    std::fs::create_dir_all(&directory)
        .map_err(|_| "Could not create MasterKey's application data directory".to_string())?;
    Ok(directory.join("vault.sqlite3"))
}

#[tauri::command]
pub fn vault_exists(app: AppHandle) -> Result<bool, String> {
    vault::exists(&database_path(&app)?)
}

#[tauri::command]
pub fn create_vault(
    app: AppHandle,
    session: State<'_, VaultSession>,
    master_password: String,
) -> Result<(), String> {
    let master_password = Zeroizing::new(master_password);
    if master_password.chars().count() < 12 {
        return Err("The master password must contain at least 12 characters".into());
    }
    let mut guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    if guard.is_some() {
        return Err("The vault is already unlocked".into());
    }
    let path = database_path(&app)?;
    if path.exists() {
        return Err("A vault database already exists. Use the unlock operation instead.".into());
    }
    let key = vault::create(&path, &master_password)?;
    *guard = Some(UnlockedVault {
        key: Zeroizing::new(key),
        database_path: path,
    });
    Ok(())
}

#[tauri::command]
pub fn unlock_vault(
    app: AppHandle,
    session: State<'_, VaultSession>,
    master_password: String,
) -> Result<(), String> {
    let master_password = Zeroizing::new(master_password);
    let mut guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    if guard.is_some() {
        return Ok(());
    }
    let path = database_path(&app)?;
    let mut throttle = session
        .unlock_throttle
        .lock()
        .map_err(|_| "Authentication state is unavailable".to_string())?;
    let key = verify_password_with_throttle(&path, &master_password, &mut throttle)?;
    *guard = Some(UnlockedVault {
        key: Zeroizing::new(key),
        database_path: path,
    });
    Ok(())
}

#[tauri::command]
pub fn lock_vault(session: State<'_, VaultSession>) -> Result<(), String> {
    let mut guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    *guard = None;
    Ok(())
}

#[tauri::command]
pub fn reauthenticate_vault(
    session: State<'_, VaultSession>,
    master_password: String,
) -> Result<(), String> {
    let master_password = Zeroizing::new(master_password);
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    let mut throttle = session
        .unlock_throttle
        .lock()
        .map_err(|_| "Authentication state is unavailable".to_string())?;
    let _verified_key = Zeroizing::new(verify_password_with_throttle(
        &unlocked.database_path,
        &master_password,
        &mut throttle,
    )?);
    Ok(())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub expires_in: u64,
}

#[tauri::command]
pub fn generate_totp(
    session: State<'_, VaultSession>,
    record_id: String,
) -> Result<TotpCode, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    let record = vault::get_record(&unlocked.database_path, &unlocked.key, &record_id)?;
    let secret = record
        .extra_fields
        .get("totp")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "This login does not contain an authenticator key".to_string())?
        .trim();
    if secret.is_empty() {
        return Err("This login does not contain an authenticator key".into());
    }

    let totp = if secret.starts_with("otpauth://") {
        TOTP::from_url(secret).map_err(|_| "The authenticator URL is invalid".to_string())?
    } else {
        let bytes = Secret::Encoded(secret.to_string())
            .to_bytes()
            .map_err(|_| {
                "The authenticator key must be valid Base32 or an otpauth URL".to_string()
            })?;
        TOTP::new(Algorithm::SHA1, 6, 1, 30, bytes, None, String::new())
            .map_err(|_| "The authenticator key is invalid or too short".to_string())?
    };

    let code = totp
        .generate_current()
        .map_err(|_| "The system clock could not generate an authenticator code".to_string())?;
    let next_step = totp
        .next_step_current()
        .map_err(|_| "The system clock could not calculate the code expiry".to_string())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "The system clock is earlier than the Unix epoch".to_string())?
        .as_secs();

    Ok(TotpCode {
        code,
        expires_in: next_step.saturating_sub(now),
    })
}

#[tauri::command]
pub fn is_unlocked(session: State<'_, VaultSession>) -> Result<bool, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    Ok(guard.is_some())
}

#[tauri::command]
pub fn add_record(
    session: State<'_, VaultSession>,
    title: String,
    username: String,
    password: String,
    website: String,
    category: String,
    extra_fields: serde_json::Value,
) -> Result<VaultRecordSummary, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::add_record(
        &unlocked.database_path,
        &unlocked.key,
        title,
        username,
        password,
        website,
        category,
        extra_fields,
    )
}

#[tauri::command]
pub fn export_vault_csv(session: State<'_, VaultSession>) -> Result<String, String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::export_records_csv(&unlocked.database_path, &unlocked.key)
}

#[tauri::command]
pub fn get_records(session: State<'_, VaultSession>) -> Result<Vec<VaultRecordSummary>, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_records(&unlocked.database_path, &unlocked.key)
}

#[tauri::command]
pub fn get_record(
    session: State<'_, VaultSession>,
    record_id: String,
) -> Result<VaultRecord, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_record(&unlocked.database_path, &unlocked.key, &record_id)
}

#[tauri::command]
pub fn update_record(
    session: State<'_, VaultSession>,
    record_id: String,
    title: String,
    username: String,
    password: String,
    website: String,
    category: String,
    extra_fields: serde_json::Value,
) -> Result<VaultRecordSummary, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::update_record(
        &unlocked.database_path,
        &unlocked.key,
        record_id,
        title,
        username,
        password,
        website,
        category,
        extra_fields,
    )
}

#[tauri::command]
pub fn get_item_history_settings(session: State<'_, VaultSession>) -> Result<vault::ItemHistorySettings, String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_item_history_settings(&unlocked.database_path)
}

#[tauri::command]
pub fn set_item_history_settings(
    session: State<'_, VaultSession>,
    retention_days: i64,
    max_versions: i64,
) -> Result<vault::ItemHistorySettings, String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::set_item_history_settings(&unlocked.database_path, retention_days, max_versions)
}

#[tauri::command]
pub fn get_record_history(
    session: State<'_, VaultSession>,
    record_id: String,
) -> Result<Vec<vault::VaultRecordHistorySummary>, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_record_history(&unlocked.database_path, &unlocked.key, &record_id)
}

#[tauri::command]
pub fn restore_record_history(
    session: State<'_, VaultSession>,
    record_id: String,
    history_id: i64,
) -> Result<(), String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::restore_record_history(
        &unlocked.database_path,
        &unlocked.key,
        &record_id,
        history_id,
    )
}

#[tauri::command]
pub fn change_master_password(
    session: State<'_, VaultSession>,
    current_password: String,
    new_password: String,
) -> Result<(), String> {
    let current_password = Zeroizing::new(current_password);
    let new_password = Zeroizing::new(new_password);
    if new_password.chars().count() < 12 {
        return Err("The new master password must contain at least 12 characters".into());
    }
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    let verified_key = Zeroizing::new(vault::unlock(&unlocked.database_path, &current_password)?);
    if verified_key
        .as_slice()
        .ct_eq(unlocked.key.as_slice())
        .unwrap_u8()
        != 1
    {
        return Err("The current password does not match this unlocked vault session".into());
    }
    vault::change_master_password(&unlocked.database_path, &unlocked.key, &new_password)
}

#[tauri::command]
pub async fn check_password_breaches(
    session: State<'_, VaultSession>,
) -> Result<vault::PasswordBreachReport, String> {
    let candidates = {
        let guard = session
            .unlocked
            .lock()
            .map_err(|_| "Vault session is unavailable".to_string())?;
        let unlocked = guard
            .as_ref()
            .ok_or_else(|| "Unlock the vault first".to_string())?;
        vault::password_hashes(&unlocked.database_path, &unlocked.key)?
    };
    let checked = candidates.len();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|_| "Could not initialize the secure breach-check connection".to_string())?;
    let mut ranges: std::collections::HashMap<String, std::collections::HashMap<String, u64>> =
        std::collections::HashMap::new();
    for (_, hash) in &candidates {
        let prefix = hash
            .get(..5)
            .ok_or_else(|| "A password hash had an invalid format".to_string())?
            .to_owned();
        if ranges.contains_key(&prefix) {
            continue;
        }
        let response = client
            .get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
            .header("Add-Padding", "true")
            .header("User-Agent", "MasterKey/1.0.0")
            .send()
            .await
            .map_err(|_| {
                "The breach-check service could not be reached. No result was assumed.".to_string()
            })?
            .error_for_status()
            .map_err(|_| {
                "The breach-check service returned an error. No result was assumed.".to_string()
            })?;
        let body = response
            .text()
            .await
            .map_err(|_| "Could not read the breach-check response".to_string())?;
        let mut suffixes = std::collections::HashMap::new();
        for line in body.lines() {
            if let Some((suffix, count)) = line.trim().split_once(':') {
                if let Ok(count) = count.trim().parse::<u64>() {
                    if count > 0 {
                        suffixes.insert(suffix.trim().to_ascii_uppercase(), count);
                    }
                }
            }
        }
        ranges.insert(prefix, suffixes);
    }
    let mut exposed = Vec::new();
    for (item, hash) in candidates {
        let prefix = hash
            .get(..5)
            .ok_or_else(|| "A password hash had an invalid format".to_string())?;
        let suffix = hash
            .get(5..)
            .ok_or_else(|| "A password hash had an invalid format".to_string())?;
        if let Some(count) = ranges.get(prefix).and_then(|range| range.get(suffix)) {
            exposed.push(vault::PasswordBreachItem {
                id: item.id,
                title: item.title,
                category: item.category,
                occurrences: *count,
            });
        }
    }
    Ok(vault::PasswordBreachReport { checked, exposed })
}


#[tauri::command]
pub fn get_clipboard_history_settings(
    session: State<'_, VaultSession>,
) -> Result<vault::ClipboardHistorySettings, String> {
    let guard = session.unlocked.lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_clipboard_history_settings(&unlocked.database_path)
}

#[tauri::command]
pub fn set_clipboard_history_settings(
    session: State<'_, VaultSession>,
    retention_days: i64,
    max_entries: i64,
) -> Result<vault::ClipboardHistorySettings, String> {
    let guard = session.unlocked.lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::set_clipboard_history_settings(&unlocked.database_path, retention_days, max_entries)
}

#[tauri::command]
pub fn save_clipboard_entry(
    session: State<'_, VaultSession>,
    value: String,
) -> Result<vault::ClipboardEntrySummary, String> {
    let value = Zeroizing::new(value);
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::add_clipboard_entry(&unlocked.database_path, &unlocked.key, &value)
}

#[tauri::command]
pub fn get_clipboard_history(
    session: State<'_, VaultSession>,
) -> Result<Vec<vault::ClipboardEntrySummary>, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_clipboard_history(&unlocked.database_path)
}

#[tauri::command]
pub fn restore_clipboard_entry(
    session: State<'_, VaultSession>,
    entry_id: i64,
) -> Result<String, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    let value = vault::get_clipboard_entry(&unlocked.database_path, &unlocked.key, entry_id)?;
    Ok(value.to_string())
}

#[tauri::command]
pub fn delete_clipboard_entry(
    session: State<'_, VaultSession>,
    entry_id: i64,
) -> Result<(), String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::delete_clipboard_entry(&unlocked.database_path, entry_id)
}

#[tauri::command]
pub fn clear_clipboard_history(session: State<'_, VaultSession>) -> Result<(), String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::clear_clipboard_history(&unlocked.database_path)
}

#[tauri::command]
pub fn add_generator_history(session: State<'_, VaultSession>, mode: String, value: String) -> Result<vault::GeneratorHistoryEntry, String> {
    let value = Zeroizing::new(value);
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::add_generator_history(&unlocked.database_path, &unlocked.key, &mode, &value)
}
#[tauri::command]
pub fn get_generator_history(session: State<'_, VaultSession>) -> Result<Vec<vault::GeneratorHistoryEntry>, String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_generator_history(&unlocked.database_path)
}
#[tauri::command]
pub fn get_generator_history_value(session: State<'_, VaultSession>, entry_id: i64) -> Result<Zeroizing<String>, String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_generator_history_value(&unlocked.database_path, &unlocked.key, entry_id)
}
#[tauri::command]
pub fn delete_generator_history(session: State<'_, VaultSession>, entry_id: i64) -> Result<(), String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::delete_generator_history(&unlocked.database_path, entry_id)
}
#[tauri::command]
pub fn clear_generator_history(session: State<'_, VaultSession>) -> Result<(), String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::clear_generator_history(&unlocked.database_path)
}
#[tauri::command]
pub fn export_standalone_backup(session: State<'_, VaultSession>, master_password: String) -> Result<Vec<u8>, String> {
    let master_password = Zeroizing::new(master_password);
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::export_standalone_backup(&unlocked.database_path, &unlocked.key, &master_password)
}
#[tauri::command]
pub fn restore_standalone_backup(app: AppHandle, session: State<'_, VaultSession>, master_password: String, backup: Vec<u8>) -> Result<(), String> {
    let master_password = Zeroizing::new(master_password);
    let mut guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    if guard.is_some() { return Err("Lock the current vault before restoring a standalone backup".into()); }
    let path = database_path(&app)?;
    let key = vault::restore_standalone_backup(&path, &master_password, &backup)?;
    *guard = Some(UnlockedVault { key: Zeroizing::new(key), database_path: path });
    if let Ok(mut throttle) = session.unlock_throttle.lock() { throttle.failures = 0; throttle.blocked_until = None; }
    Ok(())
}

#[tauri::command]
pub fn get_password_health(
    session: State<'_, VaultSession>,
) -> Result<vault::PasswordHealthReport, String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::password_health(&unlocked.database_path, &unlocked.key)
}

#[tauri::command]
pub fn delete_record(session: State<'_, VaultSession>, record_id: String) -> Result<(), String> {
    let guard = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::delete_record(&unlocked.database_path, &record_id)
}
#[tauri::command]
pub fn get_trash_records(
    session: State<'_, VaultSession>,
) -> Result<Vec<vault::TrashedRecordSummary>, String> {
    let g = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let u = g
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::get_trash_records(&u.database_path, &u.key)
}
#[tauri::command]
pub fn restore_deleted_record(
    session: State<'_, VaultSession>,
    record_id: String,
) -> Result<(), String> {
    let g = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let u = g
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::restore_deleted_record(&u.database_path, &record_id)
}
#[tauri::command]
pub fn restore_all_trash(session: State<'_, VaultSession>) -> Result<usize, String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::restore_all_trash(&unlocked.database_path)
}

#[tauri::command]
pub fn empty_trash(session: State<'_, VaultSession>) -> Result<usize, String> {
    let guard = session.unlocked.lock().map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::empty_trash(&unlocked.database_path)
}

#[tauri::command]
pub fn permanently_delete_record(
    session: State<'_, VaultSession>,
    record_id: String,
) -> Result<(), String> {
    let g = session
        .unlocked
        .lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let u = g
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::permanently_delete_record(&u.database_path, &record_id)
}

#[cfg(test)]
mod authentication_throttle_tests {
    use super::retry_delay;
    use std::time::Duration;

    #[test]
    fn retry_delay_increases_and_is_bounded() {
        assert_eq!(retry_delay(0), Duration::ZERO);
        assert_eq!(retry_delay(1), Duration::ZERO);
        assert_eq!(retry_delay(2), Duration::from_secs(1));
        assert_eq!(retry_delay(3), Duration::from_secs(2));
        assert_eq!(retry_delay(4), Duration::from_secs(4));
        assert_eq!(retry_delay(5), Duration::from_secs(8));
        assert_eq!(retry_delay(6), Duration::from_secs(16));
        assert_eq!(retry_delay(7), Duration::from_secs(30));
        assert_eq!(retry_delay(100), Duration::from_secs(30));
    }
}


#[tauri::command]
pub fn export_vault_backup(session: State<'_, VaultSession>) -> Result<Vec<u8>, String> {
    let guard = session.unlocked.lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::export_encrypted_backup(&unlocked.database_path, &unlocked.key)
}

#[tauri::command]
pub fn restore_vault_backup(
    session: State<'_, VaultSession>,
    backup: Vec<u8>,
) -> Result<(), String> {
    let guard = session.unlocked.lock()
        .map_err(|_| "Vault session is unavailable".to_string())?;
    let unlocked = guard.as_ref().ok_or_else(|| "Unlock the vault first".to_string())?;
    vault::restore_encrypted_backup(&unlocked.database_path, &unlocked.key, &backup)
}
