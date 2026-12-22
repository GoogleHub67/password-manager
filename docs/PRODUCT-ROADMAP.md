# MasterKey Product Scope and Roadmap

## Product direction

MasterKey is a local-first password manager and encrypted secrets platform for individuals, developers, families, and small teams. The product should combine a dependable personal vault, developer Secrets Manager, and a carefully permissioned Admin Console. Core capabilities should not be split into paid and premium tiers: features are included without artificial premium gating where platform support and operating costs allow.

This document describes the intended product. It is not a claim that every listed feature is already implemented.

## Product areas

### 1. Personal Vault

- Logins, passkeys, secure notes, payment cards, identities, bank accounts, Wi-Fi, software licences, documents, certificates, SSH/GPG keys, API credentials, and custom item types.
- Folders, nested folders, collections, tags, favourites, custom fields, templates, search, sorting, and filtering.
- Password and passphrase generation, password history, strength feedback, and user-controlled reuse/exposure checks.
- Multiple local vaults, encrypted attachments, entry history, import/export, encrypted backups, restore, and format migrations.
- Secure sharing of selected items and files with expiration, access limits, and revocation where supported.

### 2. Secrets Manager

A distinct workspace for application, infrastructure, and developer secrets. It must not be merely another label on a personal Login item.

- Projects, environments, and secret collections.
- API keys, access tokens, environment variables, database credentials, connection strings, certificates, SSH credentials, signing keys, and machine identities.
- Secret versions and change history, with explicit retention and deletion rules.
- Expiration dates, rotation reminders, and rotation workflows where provider APIs support them.
- Fine-grained read, create, update, delete, and administer permissions.
- CLI and documented local integration interfaces.
- Copy/reveal controls, short-lived access, and safeguards against accidental terminal history or log exposure.
- Import/export for common dotenv and structured formats, with plaintext export warnings.
- Optional team sharing and environment-specific access.

Secret values must remain encrypted at rest and must never appear in logs, analytics, crash reports, URLs, or ordinary list responses. A secret list should return metadata only; retrieving a value must be a deliberate action.

### 3. Admin Console

The Admin Console is included in the product scope for individuals and small organizations. It is not a promise of a hosted enterprise control plane.

- Organization/workspace creation and settings.
- Member invitations, membership lifecycle, and device/session review.
- Roles such as owner, administrator, manager, and member, with explicit permission matrices.
- Shared vaults, collections, groups, and collection-level membership.
- Policies for sharing, export, clipboard, autofill, session duration, and authentication requirements.
- Activity and security event history, with clear retention and privacy rules.
- Access reviews and member removal/revocation.
- Organization recovery and ownership-transfer workflows.
- Self-hosted or optional sync coordination for shared workspaces, designed separately from the local-only vault.

The first implementation should support local development and a single-device administrator model. Multi-user collaboration requires a separately designed sync service, identity model, authorization layer, and cryptographic key distribution. Do not simulate multi-user security with frontend-only role checks.

### 4. Security and account access

- Master-password unlock and explicit full logout.
- Optional PIN and platform biometric convenience unlock, backed by OS-protected key material.
- Auto-lock, auto-logout, device-lock response, reauthentication, failed-attempt throttling, and session controls.
- TOTP and supported passkeys/security keys.
- Recovery keys, emergency access, encrypted backups, restore verification, and key rotation.
- Security reports, password health checks, and user-controlled breach/exposure checks.
- Security settings must explain what each option protects and what it does not protect.

PIN and biometrics must never replace the master-password-derived vault encryption key. Logout must discard local convenience-unlock material and require the full master password at the next unlock.

### 5. Platform and integrations

Initial supported platforms:
- Windows desktop.
- Linux desktop.
- Android.

Browser extensions are a separate deliverable. Platform capabilities must be detected and explained; unsupported features must not appear as working controls. macOS and iOS are not part of the initial platform commitment.

### 6. Preferences and accessibility

- Light, dark, and system themes.
- Accessible typography, keyboard navigation, visible focus, screen-reader labels, and sufficient contrast.
- Localization-ready interface copy.
- Configurable clipboard behavior, privacy controls, notifications, and startup behavior.
- Consistent settings across platforms where the underlying platform supports them.

## Delivery sequence

1. **Security foundation:** threat model, format/versioning, reviewed cryptographic design, session lifecycle, secure note authorization, tests.
2. **Personal vault completeness:** typed item models, edit flows, folders/tags, history, generator, import/export, backup/restore.
3. **Settings engine:** persisted preferences, authentication policy, PIN/biometric key protection, lock/logout state machine, accessible settings UI.
4. **Secrets Manager foundation:** project/environment/secret data model, encrypted values, metadata-only listing, CLI design and tests.
5. **Admin Console foundation:** workspace/member/role/collection models and authorization tests. Multi-user functionality waits for the sync and key-distribution design.
6. **Browser and clipboard:** origin-safe autofill and visible, user-controlled encrypted clipboard history.
7. **Sharing and sync:** end-to-end encrypted sharing, device enrollment/revocation, conflict handling, self-hosted sync.
8. **Platform polish and hardening:** Windows/Linux/Android packaging, accessibility, dependency review, fuzzing, independent security review.

## Release gates

- No feature is complete because a button or toggle exists.
- Each feature requires persistence, backend enforcement, error handling, tests, and documentation.
- Authorization must be enforced in the Rust/service layer, not only in React.
- No production release should claim independent security assurance before independent review.
- Development builds must clearly warn users not to store real credentials.
- All premium-style features in scope are intended to be available without premium gating, subject to technical/platform constraints and any separately documented hosting costs.
