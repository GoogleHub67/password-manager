# MasterKey product requirements

**Specification version:** 1.0.0  
**Project target version:** 1.0.0  
**Status:** Initial agreed scope; implementation is not implied.

## Product vision

MasterKey is a local-first password and secrets manager combining useful personal-user capabilities from Bitwarden and KeePassXC with a first-class encrypted clipboard manager and the owner's explicit requirements.

Reference products are feature inspiration only. MasterKey must have its own branding, interface, implementation, and product identity.

## Priority order

1. Explicit user requirements.
2. Security, privacy, data integrity, and platform constraints.
3. Compatible personal-user features inspired by Bitwarden and KeePassXC.
4. Sensible defaults for unspecified behavior.

A requested feature must not be implemented by weakening a security property. Conflicts must be documented and resolved explicitly.

## In scope

### Vault and records
- Multiple local vaults and a personal vault.
- Optional shared personal and small-group vaults.
- Logins, usernames, passwords, passkeys, secure notes, cards, identities, bank details, Wi-Fi credentials, software licences, documents, API credentials, SSH keys, certificates, and custom records.
- Folders, nested folders, groups, collections, tags, favorites, search, filters, and custom fields.
- Custom item templates and icons.
- Attachments, entry history, restore, and optional expiry reminders.

### Password tools and reports
- Password and passphrase generation.
- Configurable character sets and ambiguous-character exclusions.
- Password strength estimation.
- Weak and reused password detection.
- Exposed-password checks only through a documented privacy-preserving method.
- Local vault hygiene reports.

### Authentication and security
- Master-password unlock and configurable reauthentication.
- TOTP and supported security keys.
- Windows Hello and platform biometrics.
- PIN convenience unlock with a separately reviewed key-protection design.
- Recovery key and emergency access.
- Configurable auto-lock and lock-on-exit/device-lock behavior.
- A documented key hierarchy, authenticated encryption, key rotation, format versioning, and safe nonce management.
- Minimized plaintext lifetime and best-effort clearing of sensitive memory on lock.

### KeePass-style local capabilities
- Native MasterKey encrypted vault format.
- KDBX import and tested export compatibility.
- Key-file support where compatible.
- Database merging, integrity checks, backups, entry history, and portable encrypted vault files.
- Auto-Type and SSH Agent integration where supported.

### Browser and desktop
- Browser extensions, save prompts, autofill, password generation, and passkey-related support where platform APIs permit.
- Exact-origin verification and protection against lookalike domains, malicious frames, and accidental credential disclosure.
- Tauri desktop application, system tray, keyboard shortcuts, quick access, CLI, and desktop integration.
- Browser-to-desktop communication with minimal privileges.

### Clipboard
- Visible, user-controlled clipboard monitoring.
- Manual capture and encrypted clipboard history.
- Explicit normal-note and secure-note handling.
- Configurable reauthentication for secure notes.
- Search, retention, maximum history size, exclusions, pause/resume, clear-all, and per-item deletion.
- Automatic clipboard clearing with configurable behavior.
- Classification suggestions that require user confirmation.

Clipboard capture must never be hidden or covert.

### Sharing and synchronization
- Secure Send-like sharing of selected text and files.
- Individual credential/note sharing.
- Shared personal vaults and small-group collaboration.
- Expiration, access limits, and revocation where supported by the sharing design.
- Local-only mode and optional synchronization.
- Self-hosted sync as a planned option; hosted sync is not approved by this specification and requires a separate decision.
- Offline local vault use must remain available regardless of sync state.

### Import, export, backup
- Bitwarden export import.
- KeePass/KeePassXC KDBX import.
- CSV import.
- Encrypted backup and restore.
- Plaintext export only with explicit warning and confirmation.
- Portable encrypted vaults and versioned migrations.
- Backup integrity checks and restore tests.

### Developer secrets
- API keys, tokens, certificates, SSH credentials, and environment-specific secrets.
- CLI workflows with safe output defaults.
- SSH Agent integration.
- Future developer-tool integrations through documented interfaces.

### Platforms
- Windows, Linux, and macOS desktop.
- Android and iOS.
- Supported browser extensions.
- Platform differences must be documented; identical behavior across operating systems must not be assumed.

### Customization
- Original MasterKey visual identity.
- Light and dark themes.
- Search, categories, folders, tags, custom templates, icons, shortcuts, accessible navigation, and privacy-conscious notifications.

## Explicitly excluded

Enterprise-only functionality is excluded:
- Enterprise administration consoles.
- Enterprise SSO and SCIM provisioning.
- Enterprise-wide policy management.
- Enterprise organizational audit and compliance administration.
- Enterprise licensing/subscription administration.

Personal sharing and small-group collaboration remain in scope.

## Implementation status note

The current development branch includes an experimental Chrome native-messaging autofill prototype, a Developer Secret encrypted item type, and import support for plaintext Bitwarden JSON and common CSV login exports. These are not complete implementations of every browser, migration, or Secrets Manager requirement above. KDBX import/export, browser save/update prompts, payment-card and identity autofill, dedicated project/environment workspaces, secret versioning, and rotation automation remain outstanding.

## Privacy and network defaults

- No telemetry by default.
- No mandatory cloud account for local vault use.
- No network dependency for core local vault operations.
- Network access only for explicitly enabled optional features.
- Clear disclosure of data sent to external services.
- No secret content in logs, crash reports, or diagnostics.

## Acceptance principles

- A user can create and use a local vault without an account or cloud.
- Core local functionality works offline.
- Secrets are not stored in plaintext in persistent storage.
- Clipboard capture is visible and controllable.
- Browser autofill is origin-aware and user-controlled.
- Backups, restore, and recovery are tested and documented.
- Sharing and sync do not compromise the local-first model.
- Import/export compatibility is tested and limitations are disclosed.
- Security-sensitive functionality receives independent review before production use.

## Decisions still open

- Final sync modes and whether hosted sync will ever be operated.
- Sharing recipient authentication and key distribution.
- Clipboard retention, maximum size, and default exclusions.
- Backup frequency and retention.
- Plaintext export policy and confirmation flow.
- Recovery and emergency-access details.
- Whether TOTP is stored in the same vault by default.
- Open-source contribution and release governance.
- Minimum supported OS versions.
- First usable release feature cut.

This document describes intended scope, not implemented or audited functionality.


## Scope amendment: Secrets Manager and Admin Console

This amendment supersedes earlier exclusions of enterprise-style administration where they conflict with the expanded MasterKey product direction.

MasterKey includes a Secrets Manager for developer and infrastructure secrets, and an Admin Console for individuals and small organizations. Planned administration includes workspace management, member invitations and removal, roles, collection permissions, shared vault administration, security policies, device/session review, access reviews, and activity/audit events.

These features must be implemented with backend authorization and an explicit identity, synchronization, and key-distribution design. A frontend-only console or local role selector is not sufficient. Hosted enterprise identity provisioning, enterprise SSO/SCIM, compliance administration, and vendor-operated enterprise control planes are not assumed.

All planned premium-style product capabilities should be available without premium feature gating where feasible. Optional hosting and infrastructure costs, if introduced, must be disclosed separately and must not make local vault use dependent on a subscription.

Initial supported platforms remain Windows, Linux, and Android. macOS and iOS are not included in the initial platform commitment.
