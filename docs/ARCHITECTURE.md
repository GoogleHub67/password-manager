# Architecture

## Current status

This is a proposed architecture for an early scaffold. It is not a finalized cryptographic design.

## Components

| Component | Responsibility | Constraint |
| --- | --- | --- |
| Tauri 2 | Desktop shell and IPC boundary | Expose only narrowly scoped commands |
| Rust | Security-sensitive core and OS integration | Keep small, testable, and reviewable |
| TypeScript + React | Desktop UI and browser extension | Never treat frontend state as a security boundary |
| SQL database | Structured local persistence | Use an encrypted database configuration for production |
| Python | Optional auxiliary services | Not required for app startup |
| Scala | Optional on-demand classification | Not a persistent background JVM |

## Data flow direction

The UI should call a narrow Rust command/API layer. The Rust core owns authorization checks and security-sensitive operations. Auxiliary Python or Scala processes, if ever needed, must receive only the minimum data required and must not become alternate sources of truth.

The encrypted vault is the source of truth. Avoid storing the same vault state in multiple independent databases.

## Storage boundary

The initial migration defines only an opaque encrypted-record envelope. It intentionally does not define plaintext username, password, URL, title, or note columns.

A production implementation must decide whether to use SQLCipher or another reviewed encrypted-storage design. Encrypting selected columns is not equivalent to encrypting a database file. SQLite journals, WAL files, temporary files, backups, indexes, and metadata must be included in the storage threat model.

## Cryptography boundary

Do not implement cryptographic primitives in the frontend, Python, or Scala. A small Rust security core should use established, maintained cryptographic libraries and documented protocols.

Before implementation, document:
- Threat model and attacker capabilities.
- Password-based key derivation and calibration strategy.
- Key hierarchy and key wrapping.
- Authenticated encryption and nonce lifecycle.
- Per-item key strategy, if retained.
- Metadata confidentiality and leakage.
- Memory handling and lock behavior.
- Recovery and key rotation.
- Backup, import, export, and migration security.

No cryptographic algorithm or parameter choice is approved merely by appearing in a placeholder or example.

## Tauri boundary

- Keep IPC commands narrow and typed.
- Validate every command argument.
- Do not expose arbitrary filesystem or shell execution to the frontend.
- Do not expose secrets through debug logs.
- Keep capabilities and permissions minimal.
- Review browser-to-desktop communication as a separate trust boundary.

## Optional components

Python and Scala are optional and must be invoked only when a real feature requires them. Avoid a permanently running Python service or JVM on resource-constrained devices.

## Build strategy

The first milestone is a launchable desktop shell and documented module boundaries. Vault cryptography, clipboard capture, autofill, sharing, and synchronization are later security-reviewed milestones.
