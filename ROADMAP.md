# MasterKey Development Roadmap

**Legend**
- ✅ Implemented in this working branch.
- ❌ Planned or not yet implemented.
- ⚠️ Basic implementation exists; additional validation, platform testing, or security review remains.

> Status describes code currently present in this working branch, not production readiness. MasterKey is still a development project. Use sample data only and do not store real credentials until the application has undergone independent security review.

## 1. Core Vault and Item Management

- ✅ Local vault creation and master-password unlock
- ✅ Rust backend and SQLite storage foundation
- ✅ Encrypted record storage
- ✅ Typed item creation and detail views
- ✅ Edit existing vault items
- ✅ Login, secure note, payment card, identity, bank account, and developer credential item types
- ✅ Reveal and hide secret fields
- ✅ Explicit copy controls for protected secret fields
- ✅ Delete items using recoverable Trash
- ✅ Restore individual items from Trash
- ✅ Restore all trashed items in one operation
- ✅ Empty Trash in one confirmed, transactional operation, including each item's encrypted version history
- ✅ Permanently delete trashed items and their stored history
- ✅ Category navigation and counts
- ✅ Search by title, username, website, and category
- ✅ Clear search and keyboard shortcuts (Ctrl+K / Cmd+K, Escape)
- ✅ In-app keyboard shortcut reference (press `?` or use the top-bar Shortcuts control)
- ✅ Alphabetical, username, and website sorting in both directions
- ✅ Filters for username and website presence
- ✅ Expiry filters and expiry-date sorting
- ✅ Tag filtering
- ✅ Grid and list layouts
- ✅ Compact and comfortable list density
- ✅ Folders and folder navigation
- ✅ Favorites
- ✅ Multi-select browsing and selection counter
- ✅ Select visible items and select visible items by username or website presence
- ✅ Bulk favorite/unfavorite, move selected items to Trash, move selected items between folders, and add tags to selected items
- ✅ Copy selected item names, usernames, and website URLs as newline-separated lists
- ❌ Multiple independent vaults
- ⚠️ User-defined per-item text and sensitive fields (up to 30 per item), encrypted with the parent vault record; fully custom item templates remain planned
- ❌ Encrypted file attachments
- ✅ Item duplication
- ⚠️ Bulk folder assignment is available; advanced collection permissions and richer folder management remain planned

## 2. Password and Credential Generators

- ✅ Cryptographically secure password generation using the browser cryptographic random source
- ✅ Passphrase generation with configurable word separators (hyphen, space, underscore, or period), preserved in saved profiles and portable JSON imports/exports
- ✅ Username generation
- ✅ Password length and independent uppercase, lowercase, number, and symbol character-set controls; generated passwords include at least one character from every selected set
- ✅ Saved generator profiles and presets (up to 20 device-local password/passphrase configurations, including character-set selections; profiles can be applied, duplicated, renamed, deleted, and imported/exported as versioned JSON; imports validate settings, skip duplicate names, and enforce the profile limit; older profiles remain compatible)
- ⚠️ Encrypted generator history (up to 20 recent passwords/passphrases), with copy/delete/clear controls; generated secrets remain retrievable while the vault is unlocked

## 3. Authentication and Account Security

- ✅ Master-password authentication
- ✅ Vault lock and unlock
- ✅ Master-password change with rewrapping of the existing vault key
- ⚠️ Reauthentication for selected sensitive actions
- ⚠️ Authentication retry throttling (in-memory exponential backoff; resets when the app process exits)
- ✅ Configurable automatic vault lock (5, 10, 15, 30, or 60 minutes; persistent device-local preference, with an explicit disabled option)
- ❌ MasterKey TOTP-based login verification and enrollment
- ❌ PIN or platform biometric convenience unlock
- ❌ Hardware security key support
- ❌ Passkeys
- ❌ Recovery key and emergency access
- ❌ Device and session management
- ❌ Remote session revocation

## 4. TOTP and Two-Factor Codes

- ✅ TOTP code generation from an authenticator secret
- ✅ TOTP countdown display
- ⚠️ TOTP generation is an authenticator feature, not MasterKey account authentication
- ❌ TOTP provisioning and enrollment workflow
- ❌ TOTP import and export
- ❌ TOTP autofill
- ❌ Hardware-backed protection for authenticator secrets

## 5. Password Health

- ✅ Local password-strength and reuse analysis
- ✅ Password-health summary and issue navigation
- ⚠️ Breached-password lookup using the Have I Been Pwned k-anonymity range approach
- ❌ Password-age analysis
- ⚠️ Local password-health recommendations for short and reused passwords, with links to affected items; automatic password changes are intentionally not performed
- ❌ Scheduled security audits

## 6. History and Recovery

- ✅ Encrypted item version-history storage and history viewing
- ✅ Restore a previous item version
- ✅ Recoverable deleted-item Trash
- ✅ Restore items from Trash
- ⚠️ Permanent deletion is implemented; storage-level secure erasure cannot be guaranteed on SSDs, snapshots, or backups
- ⚠️ Configurable encrypted item-history retention (0/7/30/90/180/365 days) and per-item version limits (10/25/50/100/200); changes prune existing history
- ❌ Vault-wide recovery workflow

## 7. Clipboard Manager

- ✅ Explicit copy controls for item names, usernames, website URLs, and protected secret fields
- ✅ Encrypted clipboard-history storage in the Rust/SQLite layer
- ✅ Metadata-only clipboard-history listing
- ✅ Explicit restore/copy of a selected history entry
- ✅ User-configurable encrypted clipboard-history retention (1, 3, 7, 14, 30, or 90 days) and maximum entry count (10, 25, 50, 100, or 200), enforced and pruned in Rust storage
- ⚠️ Configurable automatic clipboard clearing for MasterKey copy actions (15/30/60/120 seconds or disabled); clears only if the clipboard still contains the exact copied value and read permission is available
- ✅ Configurable clipboard auto-clear interval persisted as a device-local preference
- ⚠️ Clipboard access uses platform clipboard APIs and temporarily exposes copied values to the operating system and frontend runtime

## 8. Browser Integration

- ⚠️ Experimental Chrome Manifest V3 extension with native messaging to the local vault
- ⚠️ Native host unlocks the local vault in its own process and drops the in-memory key when the browser connection closes
- ⚠️ User-initiated login autofill with exact scheme/host/port matching; form submission is never automatic
- ❌ Payment-card and identity autofill
- ❌ Save and update credentials
- ⚠️ Exact-origin matching is implemented; broader phishing protection and iframe handling remain outstanding
- ⚠️ Windows Chrome native-host registration script and setup documentation; Linux registration and Edge testing remain outstanding
- ❌ Independent browser-bridge security review and runtime verification

## 9. Sync and Sharing

- ❌ Optional end-to-end encrypted sync
- ❌ Multi-device synchronisation and conflict resolution
- ❌ Secure sharing and shared vaults
- ❌ Shared folders and access controls
- ❌ Expiring and revocable secure links

## 10. Backup and Migration

- ⚠️ Versioned authenticated encrypted same-vault snapshots plus standalone Argon2id/password-encrypted recovery files; recovery validates the decrypted vault and restores only to an empty destination
- ❌ Automatic backup scheduling
- ⚠️ Import plaintext Bitwarden JSON exports and common CSV login exports into the encrypted vault; source files are not retained by the app
- ❌ KeePass/KDBX import/export
- ⚠️ Plaintext CSV export of active records, including standard and custom fields; explicit confirmation, formula-injection mitigation, and warning that the file is unencrypted
- ❌ Bitwarden JSON export
- ⚠️ Backup authentication, vault-identity checks, SQLite integrity checks, and encrypted-record/history/clipboard validation are implemented; import formats and migration validation remain planned

## 11. Secrets Manager

- ⚠️ Developer Secret item type with project, environment, secret name/value, provider, rotation date and notes; values are encrypted inside the local vault record
- ⚠️ Secrets Manager supports project and environment filters plus metadata search across project, environment, service/provider and secret name; only non-secret metadata is exposed in list summaries
- ✅ Dedicated Secrets Manager workspace filters Developer Secret items into a focused view, provides a direct New secret action, and supports project/environment filtering
- ⚠️ Project/environment dashboards with per-project and per-environment counts, grouped navigation, and rotation overview metrics; unassigned-project grouping and richer dashboard controls remain planned
- ⚠️ Secret version history uses the encrypted item-history store and supports restoring prior encrypted record versions; dedicated labels and version annotations remain planned
- ⚠️ Rotation tracking with overdue/due-soon indicators and a manual Mark rotated workflow that records the next rotation date; automatic rotation and expiration enforcement remain planned
- ❌ Fine-grained secret access permissions
- ❌ CLI and application/API integration
- ❌ Optional team sharing for secrets

## 12. Admin Console and Small-Team Features

- ❌ Workspace creation and settings
- ❌ Member invitations and lifecycle management
- ❌ Shared organisation vaults and collections
- ❌ Group permissions and role-based access control
- ❌ Member access revocation
- ❌ Basic team activity history
- ❌ Organization recovery and ownership transfer

**Excluded enterprise functionality:** enterprise SSO/SCIM, enterprise policy administration, and enterprise compliance/audit administration.

## 13. Developer Tools

- ❌ Command-line interface
- ❌ CLI authentication and vault operations
- ❌ SSH Agent integration
- ❌ Developer API and SDK
- ❌ Script integration and environment-variable injection
- ❌ CI/CD secrets integration

## 14. Desktop Application and UX

- ✅ Tauri 2 desktop foundation
- ✅ TypeScript frontend
- ✅ Basic navigation and category views
- ✅ Dark and light appearance
- ✅ Device-local appearance preference persists across app restarts
- ✅ Platform-native font stack and improved typography
- ✅ Improved spacing, readable controls, and visible keyboard focus states
- ✅ Clearer interface copy and typed-item form corrections
- ⚠️ Responsive list and detail layout
- ❌ Complete settings interface
- ❌ System-tray integration
- ❌ Native notifications and background operation
- ❌ Application update system
- ❌ First-run onboarding

## 15. Platform Support

- ⚠️ Windows development target
- ❌ Complete Windows release validation
- ❌ Complete Linux support
- ❌ Android application
- ❌ Cross-platform sync and secure-storage testing

## 16. Privacy and Security Hardening

- ⚠️ Encrypted record and clipboard-history storage are implemented; full threat-model validation remains outstanding
- ⚠️ Secret copy operations use the platform clipboard and cannot protect clipboard contents from other permitted processes
- ⚠️ Breach checking uses a k-anonymity lookup; SHA-1 is used only for compatibility with that service, never for vault encryption
- ❌ Independent security audit
- ❌ Formal threat-model review
- ❌ Memory-dump and secure-deletion review
- ❌ Side-channel review
- ❌ Dependency security auditing
- ❌ Comprehensive penetration testing
- ❌ Security incident response documentation
- ❌ Production authentication-flow review

## 17. Testing and CI/CD

- ⚠️ Validation workflow exists; the full project has not yet been declared release-verified
- ❌ Full Rust test suite verified
- ❌ Frontend TypeScript build verified
- ❌ Full CI passing
- ❌ Integration and end-to-end tests
- ❌ Browser-extension and Android tests
- ❌ Cross-platform build verification
- ❌ Release pipeline verification

## 18. Documentation and Release

- ✅ Product roadmap
- ✅ Product scope and requirements documentation
- ✅ Architecture documentation
- ✅ Security settings design
- ✅ Clipboard security design
- ✅ Human-centered design system
- ❌ Requirements and architecture review against every current implementation detail
- ❌ Complete user manual
- ❌ Installation documentation for all platforms
- ❌ Security whitepaper
- ⚠️ Backup and recovery guide (standalone recovery workflow implemented; documentation still needed)
- ❌ Privacy policy
- ❌ Final release checklist
- ❌ Production release

---

## PR #5 Integration

PR #5 has been merged into `main`. Its typed-item corrections, human-centered UX and typography updates, design and security documentation, product-scope expansion, and branch additions for selecting/copying usernames and website URLs are now part of the main branch.

## Development Status

This working branch contains persistent device-local security/appearance preferences, saved generator profiles, encrypted generator history, user-defined encrypted item fields, configurable item-history and clipboard-history retention, configurable clipboard auto-clear for MasterKey copy actions, bulk Trash restore/empty operations, guided password-health recommendations, plaintext Bitwarden JSON and common CSV import, and confirmed plaintext CSV export of active vault records. It also includes authenticated encrypted same-vault snapshots and standalone password-encrypted recovery files. Standalone recovery requires the original master password and restores only when no vault database exists at the destination. CSV exports are unencrypted and should be treated as sensitive migration files, not backups. The vault remains local-first; generator profiles store configuration only, never generated passwords, and can be transferred between installations using validated JSON exports.

The major remaining product areas are KDBX import/export, richer Secrets Manager dashboards and automated rotation, browser save/update prompts and broader autofill, optional sync and sharing, small-team Admin Console, platform completion, and independent security review. The settings interface still needs expansion beyond the current security controls.

**Do not store real credentials in this development build.**
