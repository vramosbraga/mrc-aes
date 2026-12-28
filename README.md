# MRC-AES (`KxSx+p` / `K5S5+1`) — Constant-Memory Multi-Residue Cryptographic Streaming & Low-Overhead Shard Dispersal

[[https://img.shields.io/badge/License-AGPL_v3-blue.svg]](https://www.gnu.org/licenses/agpl-3.0)
[[https://img.shields.io/badge/Spec-CC_BY_4.0-lightgrey.svg]](https://creativecommons.org/licenses/by/4.0/)

**MRC-AES** is an open-source, constant-memory (**4 MiB RAM**) multi-threaded C streaming encryption and low-overhead information-dispersal engine engineered specifically for **static data and archival backups (data-at-rest)**.

The general architecture is parameterized as **`KxSx+p`** ($k$ secret pairwise-coprime $L$-bit moduli, $n$ data shards, and $p$ parity shards). Its v4.1 reference instantiation — **`K5S5+1`** (internal 4-byte binary header magic `MKV5`, commercial desktop app **MRCVault v4.1**) — encrypts and stripes arbitrarily large archives into **5 data shards + 1 XOR parity shard (`parity6.bin`)** at **`~1.202×`** total storage footprint (**~76% smaller** than 5-share Shamir Secret Sharing's `5.00×`).

## Intended Scope: Data-at-Rest (Static Data & Backups)

MRC-AES is purpose-built for **static data**: multi-gigabyte cold backups, legal and financial archives, medical records, source-code vaults, and zero-knowledge hybrid-cloud storage. Because it performs a streaming Whole-File All-or-Nothing Transformation (AONT) pass before emitting dispersed shards, it is **not** intended to replace low-latency transport protocols such as TLS, VoIP, or real-time messaging.

## Cryptographic Pipeline (`KxSx+p`)

1. **Multi-Key Session Header (`.mrckey`):** Draws 9 independent 256-bit OS-CSPRNG keys (2,304 bits of session entropy) stored strictly offline inside a 408-byte binary header (`MKV5`).
2. **Whole-File AONT (`SHA-256`):** Streaming Pass 1 binds $k_{\text{file}} = k_{\text{aes}} \oplus \text{SHA-256}(M)$ so any single modified or missing byte breaks keystream reconstruction.
3. **Layer 1 — Stream-Cipher Vernam Masking (`AES-256-CTR`):** Byte-wise modular masking $c_j = (m_j + s_j) \bmod 256$ establishing a 256-bit classical / $\ge 128$-bit post-quantum computational confidentiality floor.
4. **Layer 2 — Multi-Residue Projection (CRT) & Linear Modulus Scaling:** Appends a mandatory non-zero sentinel byte (`0x01`) to each $B$-byte super-block and projects $X_c$ across $k \ge 2$ secret $L$-bit pairwise-coprime moduli ($\gcd(m_i, m_j) = 1$) with shared quotient $q_c = \lfloor X_c / P \rfloor$.
   - **Zero-Expansion Super-Block Rule (`8B >= k * L`):** Scaling modulus bit-width linearly ($L = 768, 1024, 2048+$ bits) adds **zero CRT block expansion** ($\approx 1.00\times$ before parity) as long as $8B \ge k \cdot L$ (e.g., $B=512\text{ B}$ for `5×768b`, $B=1\text{ KiB}$ for `5×1024b`, $B=2\text{ KiB}$ for `7×2048b`), while remaining inside the constant 4 MiB RAM streaming buffer.
5. **Per-Chunk Fisher–Yates Shuffle, Delimiter-Free Raw Join & Zero-Pair Derangement Gate:** Strips structural boundaries from dispersed cloud shards and stores masked cut lengths offline in `.mrckey` (`<= 1.17%`).
6. **Optional Tier 3 Single-Use Offline Pad (`MSV3`):** Strictly single-use, full-entropy 1:1 offline pad for air-gapped archival. *(Information-theoretic security holds strictly if and only if the pad is never reused.)*
7. **Hashless Memory-Hard KDF (`scrypt` 64 MiB):** Optional passphrase or **256-bit physical "Break-the-Glass" recovery key** verified solely via Block 0 sentinel and GCM tag — no password verifier hash is stored on disk.
8. **Low-Overhead Self-Healing Dispersal:** Stripes ciphertext across $n$ data shards + $p$ parity shards (`K5S5+1`: 5 shards + `parity6.bin`), automatically healing any missing/corrupted shard within the parity bound.

## Dynamic `KxSx+p` Scaling (`8B >= k * L`)

| Profile / Scheme | Moduli ($k \times L$) | Super-Block $B$ | MRC Keyspace ($P$) | PQ MRC Bound* | Total Output |
| :--- | :---: | :---: | :---: | :---: | :---: |
| MRC-AES `K3S3+1` (Compact) | `3 × 768 b` | `512 B` | `2,304 b` | `1,152 b` | `~1.34×` |
| **MRC-AES `K5S5+1` (Default)** | **`5 × 768 b`** | **`512 B`** | **`3,840 b`** | **`1,920 b`** | **`~1.21×`** |
| MRC-AES `K5S5+1` (High) | `5 × 1,024 b` | `1 KiB` | `5,120 b` | `2,560 b` | `~1.21×` |
| MRC-AES `K7S7+1` (Extreme) | `7 × 2,048 b` | `2 KiB` | `14,336 b` | `7,168 b` | `~1.15×` |
| Shamir Secret Sharing (`n=5`) | GF polynomial | N/A | N/A | ITS (quorum $t$) | `5.00×` |

*\*All MRC-AES profiles combine Layer 1 AES-256-CTR ($\ge 128$-bit PQ floor under Grover) with the scalable MRC coprime modulus layer above. With $p=1$ parity shard, parity overhead scales as $1/n$ (`+33.3%` $\to$ `+20.0%` $\to$ `+14.3%`).*

## Verified v4.1 Native C Benchmarks (`K5S5+1`, 4 MiB Constant RAM)

| Workload | Configuration & Recovery Test | Encryption | Decryption |
| :--- | :--- | :---: | :---: |
| **34 GB Archive** | Constant 4 MiB RAM streaming pass | `54.2 MiB/s` hash / `17.5 MiB/s` enc | Constant 4 MiB RAM |
| **39.71 MiB Folder** | 5-shard dispersal; Shard 3 deleted & healed via `parity6.bin` | `2.30 s` | `2.05 s` |
| **0.72 MiB Payload** | Full Tier 3 single-use pad + 5-shard + 64 MiB `scrypt` | `316.0 ms` | `306.1 ms` |

## Post-Quantum Security Summary

- **No Shor Attack:** MRC-AES uses zero public-key cryptography (no RSA, DH, or ECC) for vault encryption.
- **Cloud-Shards-Only Adversary:** Without offline `.mrckey`, astronomical spurious-key ambiguity (exceeding unicity distance) + Whole-File AONT defeat Grover amplitude amplification.
- **Simultaneous Cloud + `.mrckey` Theft:** Protect `.mrckey` with a randomly generated **256-bit physical "Break-the-Glass" recovery key** (e.g., 44 random alphanumeric characters or 24-word sheet stored in a physical safe), forcing $\approx 2^{128}$ quantum Grover iterations compounded by 64 MiB `scrypt`.

## Licensing & Commercial Dual-Licensing

- **Open-Source Core:** Released under **GNU AGPLv3** (`LICENSE`) to guarantee public auditability and establish permanent worldwide prior art.
- **Technical Specification & Whitepaper:** Released under **CC BY 4.0**.
- **Commercial Dual-License:** Closed-source enterprise embedding, signed Windows Desktop builds (**MRCVault**), and managed Canadian multi-region cloud hosting are available separately. See [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).

## Citation

If you reference MRC-AES in academic work, audits, or derivative systems, please cite this repository via [`CITATION.cff`](CITATION.cff) and its permanent Zenodo DOI once minted.
