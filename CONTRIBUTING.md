# Contributing to MRC-AES

Independent cryptographic audits, constant-time hardening, test vectors, and bug reports are warmly welcomed!

## Contributor License Agreement (CLA)
Because MRC-AES is dual-licensed (GNU AGPLv3 for open-source use and separate commercial licenses for proprietary enterprise deployments), submitting a Pull Request or patch constitutes your agreement that:
1. Your contribution is your original work and you have the legal right to submit it.
2. You grant `Vinicius Ramos Braga` (the project maintainer) a perpetual, worldwide, non-exclusive, irrevocable, royalty-free license to use, modify, redistribute, and re-license your contribution under both **GNU AGPLv3** and commercial licenses.

## Contribution Guidelines
- Keep core streaming memory strictly **$O(1)$ (4 MiB RAM target)**.
- Preserve the zero-expansion super-block invariant (**$8B \ge k \cdot L$**) and pairwise-coprimality checks (**$\gcd(m_i, m_j) = 1$**) across any `KxSx+p` profile changes.
- Never commit private keys, test `.mrckey` files containing real secrets, or proprietary Windows GUI/installer files to this repository.
- Include reproducible test vectors and round-trip parity-healing verification (`parity6.bin`) for any change to the encryption or dispersal pipeline.
