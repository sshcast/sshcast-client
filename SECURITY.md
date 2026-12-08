# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `sshcast-client` or any Sshcast component, please **do not** open a public GitHub issue.

Report vulnerabilities privately via:
- GitHub Security Advisories on the repository: https://github.com/sshcast/sshcast-client/security/advisories/new
- Email: `security@sshcast.net`

Please include reproduction steps, affected versions, and impact assessment.

## Security Model Summary

- **Zero-trust coordinator routing:** Coordinators cannot sign SSH challenges or forge `SignRequest` messages. `sshcast-client` independently verifies the relay's `NodeGrant` signature (`UserCert` when operator-certified), `ProcessContext.hostname == NodeGrant.node_id`, and the relay's Protocol v2 hybrid **ECDSA P-384 + ML-DSA-65** (or legacy v1 Ed25519) signature over every `SignRequest` before prompting the user or touching local SSH keys.
- **Hybrid post-quantum pairing, recovery vault & transport:** Cross-device pairing uses ephemeral **ECDH P-384 + ML-KEM-768** key agreement with local 6-digit SAS verification (`HKDF-SHA256` + `ChaCha20-Poly1305`), recovery vaults use `scrypt` + `ChaCha20-Poly1305`, built-in SSH keygen defaults to **ECDSA P-384**, and HTTPS connections prefer post-quantum hybrid **`X25519MLKEM768`** (`rustls`/`aws-lc-rs`).
- **Explicit human & session policy authorization:** Private keys never leave your workstation; every signature requires interactive approval or an explicit scoped 15-minute session rule.

## Verifying Release Artifacts

Release artifacts include `SHA256SUMS.txt` and GitHub Artifact Build Provenance Attestations:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify <artifact> --owner sshcast
```
