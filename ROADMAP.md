# MasterKey Development Roadmap

**Legend**
- ✅ Implemented in the current `main` branch.
- ❌ Planned or not yet implemented.
- ⚠️ Implemented as a basic development feature; requires additional testing or security review.

> Roadmap status is based on the current main branch. A feature is not production-ready merely because its interface exists. Use sample data only until the application has been independently reviewed.

## 1. Core Vault and Item Management

- ✅ Local vault creation and master-password unlock
- ✅ Rust backend and SQLite storage foundation
- ✅ Encrypted record storage
- ✅ Typed item creation
- ✅ Item detail view
- ✅ Reveal and hide secret fields
- ✅ Delete vault items
- ✅ Category navigation and counts
- ✅ Search by title, username, website, and category
- ✅ Clear search control
- ✅ Search keyboard shortcut (Ctrl+K / Cmd+K)
- ✅ Escape clears and closes the focused search
- ✅ Alphabetical sorting (A–Z and Z–A)
- ✅ Username sorting (A–Z and Z–A)
- ✅ Website sorting (A–Z and Z–A)
- ✅ Filter items with or without a username
- ✅ Filter items with or without a website
- ✅ Grid and list browsing layouts
- ✅ Compact and comfortable list density
- ✅ Empty-search recovery action
- ❌ Editing and duplicating existing items
- ❌ Favorites, tags, and folders
- ❌ Multiple independent vaults
- ❌ Custom item types and fields
- ❌ Attachments
- ⚠️ Multi-select browsing and copy selected item names
- ❌ Bulk delete, move, and favourite management

## 2. Supported Item Types

- ✅ Login credentials
- ✅ Secure notes
- ✅ Payment cards
- ✅ Identities
- ✅ Additional developer and infrastructure credential templates
- ❌ Custom templates
- ❌ Expanded specialised credential types

## 3. Password and Credential Generators

- ❌ Cryptographically secure password generator
- ❌ Passphrase generator
- ❌ Username generator
- ❌ Generator profiles and presets
- ❌ Saved generator history

## 4. Authentication and Account Security

- ✅ Master-password authentication
- ✅ Vault lock and unlock
- ⚠️ Secure-note opening requires master-password reauthentication
- ❌ Authentication retry throttling
- ❌ Automatic vault lock
- ❌ Master-password change
- ❌ MasterKey two-factor authentication
- ❌ PIN or platform biometric unlock
- ❌ Hardware security key support
- ❌ Passkeys
- ❌ Recovery key and emergency access
- ❌ Device and session management
- ❌ Remote session revocation

## 5. TOTP and Two-Factor Codes

- ❌ TOTP provisioning and generation
- ❌ TOTP import and export
- ❌ TOTP autofill
- ❌ Hardware-backed protection for authenticator secrets

## 6. Password Health

- ❌ Weak-password detection
- ❌ Reused-password detection
- ❌ Breached-password checking
- ❌ Password-age analysis
- ❌ Security recommendations and remediation workflow
- ❌ Scheduled security audits

## 7. History and Recovery

- ❌ Encrypted item version history
- ❌ Deleted-item recovery / Trash
- ❌ Configurable retention
- ❌ Vault recovery workflow

## 8. Clipboard Manager

- ⚠️ Explicit copy controls for item name, username, and website URL
- ❌ Encrypted clipboard history
- ❌ Clipboard history interface
- ❌ Automatic clipboard clearing
- ❌ Configurable clipboard retention
- ❌ Native clipboard bridge and frontend hardening

## 9. Browser Integration

- ❌ Browser extension
- ❌ Browser vault unlocking
- ❌ Username and password autofill
- ❌ Payment-card and identity autofill
- ❌ Save and update credentials
- ❌ Domain matching and phishing protection
- ❌ Secure extension-to-desktop communication

## 10. Sync and Sharing

- ❌ Optional end-to-end encrypted sync
- ❌ Multi-device synchronisation and conflict resolution
- ❌ Secure sharing and shared vaults
- ❌ Shared folders and access controls
- ❌ Expiring and revocable secure links

## 11. Backup and Migration

- ❌ Encrypted backups and restoration
- ❌ Automatic backup scheduling
- ❌ Bitwarden import/export
- ❌ KeePass/KDBX import/export
- ❌ CSV import/export
- ❌ Migration and backup integrity validation

## 12. Secrets Manager

- ❌ Developer secrets vault
- ❌ API and environment-variable management
- ❌ Project-based secret organisation
- ❌ Secret versioning and rotation
- ❌ Secret sharing and access permissions
- ❌ CLI and application/API integration

## 13. Admin Console and Small-Team Features

- ❌ Organisation creation
- ❌ Member invitations and management
- ❌ Shared organisation vaults
- ❌ Group permissions and role-based access control
- ❌ Member access revocation
- ❌ Basic team activity history

**Excluded enterprise functionality:** enterprise SSO/SCIM, enterprise policy administration, and enterprise compliance/audit administration.

## 14. Developer Tools

- ❌ Command-line interface
- ❌ CLI authentication and vault operations
- ❌ SSH Agent integration
- ❌ Developer API and SDK
- ❌ Script integration and environment-variable injection
- ❌ CI/CD secrets integration

## 15. Desktop Application

- ✅ Tauri 2 desktop foundation
- ✅ TypeScript frontend
- ✅ Basic navigation and category views
- ✅ Dark and light appearance
- ⚠️ Responsive list and detail layout
- ❌ Complete settings interface
- ❌ System-tray integration
- ❌ Native notifications and background operation
- ❌ Application update system
- ❌ First-run onboarding

## 16. Platform Support

- ⚠️ Windows development target
- ❌ Complete Windows release validation
- ❌ Complete Linux support
- ❌ Android application
- ❌ Cross-platform sync and secure-storage testing

## 17. Privacy and Security Hardening

- ⚠️ Encrypted record storage is implemented; full threat-model validation remains outstanding
- ⚠️ Clipboard copy uses the platform browser clipboard API and depends on platform permissions
- ❌ Independent security audit
- ❌ Formal threat model review
- ❌ Memory-dump and secure-deletion review
- ❌ Side-channel review
- ❌ Dependency security auditing
- ❌ Comprehensive penetration testing
- ❌ Security incident response documentation
- ❌ Production authentication-flow review

## 18. Testing and CI/CD

- ⚠️ Validation workflow exists; current main branch has not been declared fully verified
- ❌ Full Rust test suite verified
- ❌ Frontend TypeScript build verified
- ❌ Full CI passing
- ❌ Integration and end-to-end tests
- ❌ Browser-extension and Android tests
- ❌ Cross-platform build verification
- ❌ Release pipeline verification

## 19. Documentation and Release

- ✅ Product roadmap
- ❌ Requirements and architecture documentation review against current implementation
- ❌ Complete user manual
- ❌ Installation documentation for all platforms
- ❌ Security whitepaper
- ❌ Backup and recovery guide
- ❌ Privacy policy
- ❌ Final release checklist
- ❌ Production release

---

## PR #5 Branch Additions (not yet merged into main)

- ✅ Select visible vault items that have a username.
- ✅ Select visible vault items that have a website URL.
- ✅ Copy usernames from selected items as a newline-separated list.
- ✅ Copy website URLs from selected items as a newline-separated list.

These additions are on `feat/security-secrets-admin-human-ux`. They become part of `main` only after PR #5 is merged.

## Development Status

The current main branch contains the initial local-vault application, typed item creation, category navigation, search, keyboard search controls, sorting, compact list display, and basic copy actions for non-secret item metadata.

Major work remains in the areas of vault lifecycle and recovery, credential generation, password health, TOTP, encrypted clipboard management, browser integration, optional sync and sharing, backups, Secrets Manager, small-team administration, and independent security review.

**Do not store real credentials in this development build.**
