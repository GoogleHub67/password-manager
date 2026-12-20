# Security policy

## Current status

MasterKey has an initial local vault engine with Argon2id key derivation, XChaCha20-Poly1305 authenticated encryption, encrypted record persistence, and a connected desktop UI. It is still an early development build and is **not safe for storing real-world secrets**.

Not yet implemented:
- SQLCipher/full-database encryption and comprehensive metadata/journal/backup protection.
- Independent cryptographic and application security audit.
- Backup, recovery-key, emergency-access, and key-rotation workflows.
- Secure-note-specific reauthentication.
- Clipboard monitoring and encrypted clipboard history.
- Browser autofill or credential injection.
- Encrypted synchronization and sharing.

See [docs/SECURITY-ENGINE.md](docs/SECURITY-ENGINE.md) for the current format and limitations.

## Reporting a vulnerability

Do not publish real credentials, private keys, recovery codes, personal data, or exploit details involving another person's systems in an issue.

For now, use a private security contact configured by the repository owner before reporting sensitive findings. If no private contact is published, do not include secrets or sensitive proof-of-concept data in a public issue.

## Security engineering rules

1. Do not design or implement custom cryptographic primitives.
2. Use maintained, reviewed cryptographic libraries and documented protocols.
3. Keep plaintext secret lifetime as short as practical.
4. Do not log secrets, tokens, clipboard contents, or decrypted vault data.
5. Do not add hidden clipboard capture or covert monitoring.
6. Browser credential filling must validate the exact origin and resist frame and lookalike-domain abuse.
7. Recovery, sharing, and synchronization require explicit threat models and key-management designs.
8. Treat database migrations, importers, parsers, and backup restoration as security-sensitive.
9. Add tests for security properties and failure cases, not only successful flows.
10. Obtain independent review before recommending that users store important real-world secrets.

## Design review gate

The current engine milestone is not approved for production use. Production readiness requires a documented threat model, cryptographic design review, comprehensive tests, platform-specific storage review, and independent security assessment.
