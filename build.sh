#!/usr/bin/env bash
set -e
echo "Building mrcvault v4.1 (MRC-AES K5S5+1 Constant-RAM Streaming Engine)..."
if [[ "$(uname -s)" == "Darwin" ]]; then
  OSSL="$(brew --prefix openssl@3 2>/dev/null || echo /usr/local/opt/openssl@3)"
  gcc -O3 -Wall -Wextra -pthread mrcvault.c -I"$OSSL/include" -L"$OSSL/lib" -lcrypto -o mrcvault
else
  gcc -O3 -Wall -Wextra -pthread mrcvault.c -lcrypto -o mrcvault
fi
echo "Build complete! Run './mrcvault' for usage."
