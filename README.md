# MasterKey

**Your secrets. Your vault. Your control.**

MasterKey is a local-first password and secrets manager inspired by the personal-user capabilities of Bitwarden and KeePassXC, with an encrypted clipboard manager planned as a first-class feature.

> **Development status: early engine milestone.** A first local encrypted vault engine and connected UI now exist, but this is not a production-ready or independently audited password manager. Do not use it to protect real-world credentials.

## Current implementation

- Tauri 2 + Rust vault core.
- Argon2id master-password key derivation and a randomly generated vault key.
- XChaCha20-Poly1305 authenticated encryption for vault-key wrapping and individual records.
- SQLite persistence with secret record fields stored as authenticated ciphertext.
- Local vault create/unlock/lock and encrypted record add/list/delete operations.
- React UI connected to the Rust engine.
- Rust tests for vault round-trip, wrong-password rejection, and ciphertext-at-rest checks.

SQLite itself is **not** encrypted with SQLCipher. Database structure, record count, random record identifiers, and some filesystem metadata remain visible. Backups/recovery, key rotation, secure-note reauthentication, clipboard monitoring, browser integration, sharing, and sync are not implemented. See [Vault engine v1 notes](docs/SECURITY-ENGINE.md).

## Product principles

- Local-first and offline-capable; no account or mandatory cloud.
- No telemetry by default.
- Visible, user-controlled clipboard monitoring only.
- Established cryptographic libraries and documented protocols; no home-grown cryptography.
- Personal and small-group features are in scope. Enterprise-only administration, SSO/SCIM provisioning, and enterprise policy systems are out of scope.

## Technology

| Technology | Intended role |
| --- | --- |
| Tauri 2 + Rust | Desktop shell, security-critical core, OS integration |
| TypeScript + React | Desktop interface and browser extension |
| SQLite | Structured local persistence; secret fields encrypted by the Rust engine |
| Python | Optional auxiliary services and integrations |
| Scala | Optional on-demand classification and analysis |

Python and Scala are not required to launch the application.

## Repository layout

- `src/`: TypeScript + React frontend.
- `src-tauri/`: Tauri 2 and Rust desktop application.
- `python/`: optional Python auxiliary package.
- `scala/`: optional Scala auxiliary module.
- `migrations/`: versioned database migrations.
- `docs/`: requirements, architecture and security notes.

## Development setup

Prerequisites: Git, Rust stable, Node.js LTS with npm, and Tauri 2 platform prerequisites. Python 3.11+ and JDK 21 are optional.

```cmd
npm install
npm run tauri:dev
```

Frontend-only development:

```cmd
npm run dev
```

## Security status

The initial engine is a development implementation, not an audited security product. Do not enter real credentials. Read [SECURITY.md](SECURITY.md) and [docs/SECURITY-ENGINE.md](docs/SECURITY-ENGINE.md).

## Project documents

- [Product requirements](docs/REQUIREMENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Vault engine v1 notes](docs/SECURITY-ENGINE.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT. See [LICENSE](LICENSE).


## Product areas

MasterKey is being developed around three connected areas:

- **Personal Vault** for passwords, passkeys, secure notes, cards, identities, and other private records.
- **Secrets Manager** for API keys, tokens, environment variables, database credentials, certificates, and infrastructure secrets.
- **Admin Console** for workspace members, roles, collections, access policies, devices, and activity review.

These are planned capabilities, not a statement that every feature is available in the current development build. See [the product roadmap](docs/PRODUCT-ROADMAP.md), [security settings design](docs/SECURITY-SETTINGS.md), and [design system](docs/DESIGN-SYSTEM.md) for scope and implementation status.
