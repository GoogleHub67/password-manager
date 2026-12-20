# Security policy

## Current status

MasterKey is an early development scaffold. It is **not a functioning password manager and is not safe for storing real secrets**.

The repository currently does not provide:
- A reviewed key hierarchy or vault encryption implementation.
- Master-password verification or secure key derivation.
- Recovery-key or emergency-access implementation.
- Encrypted synchronization or sharing.
- Browser autofill or credential injection.
- Clipboard monitoring or clipboard storage.
- An independent security audit.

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

No production vault encryption or credential autofill should be considered complete until the threat model, cryptographic design, implementation, tests, and independent review have been documented.
