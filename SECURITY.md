# Security Policy — MRC-AES (`KxSx+p` / `K5S5+1`)

## Reporting a Vulnerability
If you discover a cryptographic weakness, side-channel leak, memory safety issue, or implementation bug in MRC-AES:
- **Do NOT open a public GitHub issue** with exploit details before coordinated disclosure.
- Email **`braga.vinicius00@gmail.com`** with the subject `[SECURITY] MRC-AES Disclosure` including a clear reproduction or mathematical proof.
- You will receive an acknowledgment within **72 hours** and a coordinated disclosure timeline.

## Explicit Threat Model & Known Boundaries
MRC-AES is designed for **static data and backups (data-at-rest)** under dual custody (cloud shards + offline `.mrckey`). Implementers and auditors should account for:
1. **Offline `.mrckey` Custody:** Loss or unbacked corruption of `.mrckey` causes permanent data loss (unlike threshold Shamir secret sharing).
2. **Passphrase Entropy vs. Break-the-Glass Key:** If an attacker steals both cloud shards and a passphrase-wrapped `.mrckey`, weak human passwords can be offline-tested against Block 0 (`0x01` sentinel + 128-bit GCM tag). High-assurance vaults should use a randomly generated **256-bit physical "Break-the-Glass" recovery key** stored offline in a safe.
3. **Layer 1 Confidentiality Prerequisite:** CRT projection relies on Layer 1 `AES-256-CTR` + Whole-File `SHA-256` AONT to prevent known-plaintext pairs $(X_c, r_{c,i})$ from reaching modular reduction.
4. **Tier 3 Pad Discipline:** Any reuse of a Tier 3 `.mrcsecret` (`MSV3`) pad immediately collapses its information-theoretic guarantee.
5. **Side-Channel Hygiene:** Custom big-integer modular reduction requires constant-time care on untrusted/shared hosts.
