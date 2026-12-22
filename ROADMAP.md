# MasterKey Development Roadmap

**Legend:**
- ✅ Done: Implemented and committed.
- ❌ Not done: Planned, incomplete, or not yet implemented.

> **Note:** Implemented does not necessarily mean CI-verified or production-ready. Security-sensitive features require further testing and review.

## 1. Core Vault

- ✅ Encrypted local vault foundation
- ✅ Rust-based security-critical backend
- ✅ SQLite local storage
- ✅ Master-password authentication
- ✅ Vault lock and unlock
- ✅ Typed vault items
- ✅ Sensitive-field masking
- ✅ Edit existing vault items
- ✅ Duplicate vault items
- ✅ Favorites
- ✅ Tags
- ✅ Folders
- ✅ Nested folders
- ✅ Sorting and searching
- ✅ Keyboard shortcut for vault search (`Ctrl+K` / `Cmd+K`)
- ❌ Multiple independent vaults
- ❌ Custom item types and fields
- ❌ File attachments
- ❌ Item sharing permissions
- ❌ Advanced bulk operations

## 2. Supported Vault Item Types

- ✅ Login credentials
- ✅ Secure notes
- ✅ Payment cards
- ✅ Identities
- ✅ SSH keys
- ✅ GPG keys
- ✅ API credentials
- ✅ Wi-Fi credentials
- ✅ Software licences
- ✅ Database credentials
- ✅ Certificates
- ✅ Bank accounts
- ❌ Custom item templates
- ❌ Additional specialised credential types

## 3. Password and Credential Generators

- ✅ Cryptographically secure password generator
- ✅ Configurable password length
- ✅ Character selection
- ✅ Secure random selection
- ❌ Passphrase generator
- ❌ Username generator
- ❌ Generator profiles and presets
- ❌ Saved generator history

## 4. Authentication and Account Security

- ✅ Master-password change
- ✅ Authentication retry throttling
- ✅ Automatic vault lock
- ✅ Automatic secret re-masking after 30 seconds
- ❌ MasterKey two-factor authentication
- ❌ TOTP-based account authentication
- ❌ PIN unlock
- ❌ Windows Hello integration
- ❌ Biometric authentication
- ❌ Hardware security key support
- ❌ Passkeys
- ❌ Recovery key
- ❌ Emergency access
- ❌ Device and session management
- ❌ Remote session revocation
- ❌ Trusted-device management
- ❌ Security notifications

## 5. TOTP and Two-Factor Codes

- ✅ TOTP generation
- ✅ TOTP countdown interface
- ❌ TOTP provisioning and scanning workflow
- ❌ TOTP import and export
- ❌ TOTP autofill
- ❌ Hardware-backed protection for relevant secrets

## 6. Password Health and Security Auditing

- ✅ Password health checks
- ✅ Weak-password detection
- ✅ Reused-password detection
- ✅ Breached-password checking using Have I Been Pwned's k-anonymity approach
- ❌ Full security dashboard
- ❌ Password age analysis
- ❌ Exposed credentials monitoring
- ❌ Security recommendations and remediation workflow
- ❌ Scheduled security audits

## 7. History and Recovery

- ✅ Encrypted item version history
- ✅ View previous versions
- ✅ Restore previous versions
- ✅ Expiry metadata
- ✅ Expiry filtering
- ❌ Deleted-item recovery / trash
- ❌ Configurable retention policies
- ❌ Full vault recovery workflow
- ❌ Recovery-key-based restoration

## 8. Clipboard Manager

- ✅ Encrypted clipboard history storage
- ✅ Clipboard history interface
- ✅ Manually save clipboard entries
- ✅ Restore clipboard entries
- ✅ Delete individual entries
- ✅ Clear clipboard history
- ❌ Automatic clipboard monitoring
- ❌ Automatic clipboard clearing
- ❌ Configurable clipboard retention
- ❌ Native Rust clipboard bridge
- ❌ Complete hardening of frontend clipboard handling

## 9. Browser Integration

- ❌ Browser extension
- ❌ Browser vault unlocking
- ❌ Autofill usernames
- ❌ Autofill passwords
- ❌ Autofill payment cards
- ❌ Autofill identities
- ❌ Save new credentials
- ❌ Update existing credentials
- ❌ Password generator integration
- ❌ TOTP autofill
- ❌ Passkey integration
- ❌ Domain matching and phishing protection
- ❌ Extension-to-desktop secure communication

## 10. Sync and Sharing

- ❌ Optional encrypted cloud sync
- ❌ End-to-end encrypted synchronisation
- ❌ Conflict resolution
- ❌ Multi-device synchronisation
- ❌ Secure sharing
- ❌ Shared vaults
- ❌ Shared folders
- ❌ Secure Send-like sharing
- ❌ Expiring shared links
- ❌ Sharing access controls
- ❌ Revocable sharing links

## 11. Backup and Migration

- ❌ Encrypted backups
- ❌ Automatic backups
- ❌ Backup scheduling
- ❌ Backup restoration
- ❌ Bitwarden import
- ❌ KeePass/KDBX import
- ❌ CSV import
- ❌ Bitwarden export
- ❌ KeePass/KDBX export
- ❌ CSV export
- ❌ Migration validation
- ❌ Backup integrity verification

## 12. Secrets Manager

- ❌ Developer secrets vault
- ❌ API secret management
- ❌ Environment-variable management
- ❌ Project-based secret organisation
- ❌ Secret versioning
- ❌ Secret rotation workflows
- ❌ Secret sharing
- ❌ Access permissions
- ❌ CLI integration
- ❌ Application/API integration
- ❌ Audit history for secret access

## 13. Admin Console and Small-Team Features

- ❌ Small-team administration
- ❌ Organisation creation
- ❌ Member invitations
- ❌ Member management
- ❌ Shared organisation vaults
- ❌ Group permissions
- ❌ Role-based access control
- ❌ Member access revocation
- ❌ Organisation-level sharing controls
- ❌ Basic team activity history

**Excluded enterprise functionality:**
- Enterprise SSO and SCIM provisioning
- Enterprise policy administration
- Enterprise compliance and audit administration

## 14. Developer Tools

- ❌ Command-line interface
- ❌ CLI authentication
- ❌ CLI vault operations
- ❌ SSH Agent integration
- ❌ Developer API
- ❌ SDK
- ❌ Script integration
- ❌ Environment-variable injection
- ❌ CI/CD secrets integration

## 15. Desktop Application

- ✅ Tauri 2 desktop foundation
- ✅ TypeScript frontend
- ✅ Basic navigation
- ✅ Themes
- ✅ Search
- ❌ Complete settings interface
- ❌ System-tray integration
- ❌ Global keyboard shortcuts beyond current search shortcut
- ❌ Native OS credential integration
- ❌ Native notifications
- ❌ Background operation
- ❌ Application update system
- ❌ Polished first-run onboarding

## 16. Platform Support

- ❌ Complete Windows support
- ❌ Complete Linux support
- ❌ Android application
- ❌ Cross-platform sync testing
- ❌ Platform-specific biometric integration
- ❌ Platform-specific secure storage integration

## 17. Privacy and Security Hardening

- ✅ Encrypted vault records
- ✅ Fresh nonces for relevant encryption operations
- ✅ Authenticated encryption
- ✅ Password hashing for breach checks performed locally
- ✅ Breach-check API receives only a partial hash prefix
- ✅ Clipboard history encrypted at rest
- ❌ Independent security audit
- ❌ Formal threat model validation
- ❌ Memory-dump resistance review
- ❌ Secure deletion review
- ❌ Side-channel review
- ❌ Dependency security auditing
- ❌ Comprehensive penetration testing
- ❌ Security incident response documentation
- ❌ Production security review of all authentication flows

## 18. Testing and CI/CD

- ✅ GitHub Actions validation workflow
- ✅ Rust unit tests for several security-sensitive features
- ✅ Clipboard storage tests
- ✅ Password-health tests
- ✅ Master-password-change tests
- ❌ All Rust tests passing on current PR head
- ❌ Frontend TypeScript build passing on current PR head
- ❌ Full CI passing
- ❌ Complete integration tests
- ❌ Browser-extension tests
- ❌ Android tests
- ❌ Cross-platform build verification
- ❌ Automated release pipeline fully verified

## 19. Documentation and Release

- ✅ Product roadmap
- ✅ Requirements documentation
- ✅ Architecture documentation
- ✅ Security settings documentation
- ✅ Design system documentation
- ✅ Clipboard security documentation
- ❌ Complete user manual
- ❌ Installation documentation for all platforms
- ❌ Security whitepaper
- ❌ Backup and recovery guide
- ❌ Privacy policy
- ❌ Final release checklist
- ❌ Production release

---

## Development Status

MasterKey has an implemented foundation covering encrypted vault storage, credential management, password health, TOTP generation, authentication protections, encrypted clipboard history, and secret visibility controls.

Further work is required across browser integration, synchronisation, sharing, backups, Secrets Manager, team administration, platform support, and security hardening.

**A feature marked as done is not automatically production-ready.** Security-sensitive functionality must pass appropriate tests and reviews before being considered production-ready.
