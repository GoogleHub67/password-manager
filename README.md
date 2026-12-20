# MasterKey

**Your secrets. Your vault. Your control.**

MasterKey is a planned local-first password and secrets manager inspired by the personal-user capabilities of Bitwarden and KeePassXC, with encrypted clipboard history as a first-class feature.

> **Development status: early scaffold.** This repository does not yet contain a working password manager. Do not store real passwords, recovery keys, API tokens, or other secrets in this application.

## Product principles

- Useful local vault functionality without an account or mandatory cloud.
- Offline-capable by design.
- No telemetry by default.
- Visible, user-controlled clipboard monitoring only.
- Established cryptographic libraries and reviewed protocols; no home-grown cryptography.
- Personal and small-group features are in scope. Enterprise-only administration, SSO/SCIM provisioning, and enterprise policy systems are out of scope.
- Explicit project requirements take priority over reference-product conventions, subject to security and feasibility.

## Planned technology

| Technology | Intended role |
| --- | --- |
| Tauri 2 + Rust | Desktop shell, security-critical core, OS integration |
| TypeScript + React | Desktop interface and browser extension |
| SQL / encrypted SQLite-compatible storage | Structured local persistence |
| Python | Optional auxiliary services and integrations |
| Scala | Optional on-demand classification and analysis |

The stack may be simplified when a component does not justify its maintenance or resource cost.

## Repository layout

- `src/`: TypeScript + React frontend.
- `src-tauri/`: Tauri 2 and Rust desktop application.
- `python/`: optional Python auxiliary package.
- `scala/`: optional Scala auxiliary module.
- `migrations/`: versioned database migrations.
- `docs/`: requirements, architecture and security notes.

## Development setup

Prerequisites: Git, Rust stable, Node.js LTS with npm, Tauri 2 platform prerequisites, Python 3.11+ (optional), and JDK 21 (optional for Scala).

```cmd
npm install
npm run tauri:dev
```

Frontend-only development:

```cmd
npm run dev
```

Python and Scala are optional and are not required to launch the initial desktop shell.

## Security status

The current scaffold does **not** implement vault encryption, password derivation, recovery, synchronization, sharing, browser autofill, or clipboard monitoring. Placeholder files are not implementations.

Read [SECURITY.md](SECURITY.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before contributing to security-sensitive code.

## Project documents

- [Product requirements](docs/REQUIREMENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security policy and limitations](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT. See [LICENSE](LICENSE).
