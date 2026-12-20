# Contributing

MasterKey is an early-stage security-sensitive project. Contributions should favor clarity, small changes, tests, and documented decisions.

## Before contributing

- Read [README.md](README.md), [SECURITY.md](SECURITY.md), and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- Do not submit real credentials, personal secrets, private keys, or production vault files.
- Do not add custom cryptographic algorithms or undocumented security shortcuts.
- Do not claim a feature is secure merely because data is encoded or stored in a database.

## Development principles

- Keep changes focused.
- Document new dependencies and why they are needed.
- Add tests for behavior and failure paths.
- Avoid unnecessary background processes and memory use.
- Keep optional Python and Scala modules out of the critical application startup path.
- Never commit local vaults, databases, backups, build output, or environment secrets.

## Commit guidance

Use clear imperative commit messages, for example:

- `docs: define vault threat model`
- `feat(ui): add vault navigation shell`
- `test(storage): cover migration validation`

## Security-sensitive changes

Changes to cryptography, authentication, recovery, synchronization, sharing, clipboard capture, or browser autofill require a design note and focused review before implementation.
