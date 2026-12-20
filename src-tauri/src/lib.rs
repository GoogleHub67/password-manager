mod commands;
mod vault;

use commands::{
    add_record, delete_record, get_record, get_records, is_unlocked, lock_vault, unlock_vault, update_record, change_master_password,
    vault_exists, create_vault, reauthenticate_vault, generate_totp, get_record_history, restore_record_history, get_password_health, check_password_breaches,
};
use commands::VaultSession;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(VaultSession::default())
        .invoke_handler(tauri::generate_handler![
            vault_exists,
            create_vault,
            unlock_vault,
            reauthenticate_vault,
            generate_totp,
            lock_vault,
            is_unlocked,
            add_record,
            get_records,
            get_record,
            delete_record,
            update_record,
            change_master_password,
            get_record_history,
            restore_record_history,
            get_password_health,
            check_password_breaches
        ])
        .run(tauri::generate_context!())
        .expect("error while running MasterKey");
}
