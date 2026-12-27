mod commands;
pub mod vault;

use commands::VaultSession;
use commands::{
    add_record, export_vault_csv, add_generator_history, change_master_password, check_password_breaches, clear_generator_history, delete_generator_history, clear_clipboard_history,
    create_vault, delete_clipboard_entry, export_vault_backup, export_standalone_backup, get_generator_history, get_generator_history_value, get_clipboard_history_settings, delete_record, generate_totp, get_clipboard_history,
    get_password_health, get_record, get_record_history, get_item_history_settings, get_records, get_trash_records, empty_trash,
    is_unlocked, lock_vault, permanently_delete_record, reauthenticate_vault,
    restore_clipboard_entry, restore_deleted_record, restore_all_trash, restore_standalone_backup, restore_vault_backup, restore_record_history, save_clipboard_entry, set_clipboard_history_settings, set_item_history_settings,
    unlock_vault, update_record, vault_exists,
};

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
            export_vault_csv,
            get_record,
            delete_record,
            update_record,
            change_master_password,
            get_record_history,
            get_item_history_settings,
            set_item_history_settings,
            restore_record_history,
            get_password_health,
            add_generator_history,
            get_generator_history,
            get_generator_history_value,
            delete_generator_history,
            clear_generator_history,
            export_standalone_backup,
            restore_standalone_backup,
            check_password_breaches,
            save_clipboard_entry,
            get_clipboard_history_settings,
            set_clipboard_history_settings,
            get_clipboard_history,
            restore_clipboard_entry,
            delete_clipboard_entry,
            clear_clipboard_history,
            get_trash_records,
            restore_all_trash,
            empty_trash,
            restore_deleted_record,
            permanently_delete_record,
            export_vault_backup,
            restore_vault_backup
        ])
        .run(tauri::generate_context!())
        .expect("error while running MasterKey");
}
