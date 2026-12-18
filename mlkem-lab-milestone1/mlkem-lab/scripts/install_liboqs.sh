#!/usr/bin/env bash
# Build and install a pinned liboqs as a shared library (Linux / macOS).
#
#   bash scripts/install_liboqs.sh
#
# Environment overrides:
#   LIBOQS_VERSION   git tag to build             (default 0.16.0)
#   OQS_INSTALL_PATH install prefix               (default $HOME/_oqs, no sudo needed)
#   OQS_MINIMAL      1 = build only ML-KEM-512/768/1024 (faster), 0 = everything (default 1)
set -euo pipefail

LIBOQS_VERSION="${LIBOQS_VERSION:-0.16.0}"
OQS_INSTALL_PATH="${OQS_INSTALL_PATH:-$HOME/_oqs}"
OQS_MINIMAL="${OQS_MINIMAL:-1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/build/liboqs-$LIBOQS_VERSION"
BLD="$SRC/build"

for tool in git cmake; do
  command -v "$tool" >/dev/null || { echo "error: $tool not found (see docs/SETUP.md)"; exit 1; }
done
GEN=()
command -v ninja >/dev/null && GEN=(-G Ninja)

if [ ! -d "$SRC" ]; then
  git clone --depth 1 --branch "$LIBOQS_VERSION" https://github.com/open-quantum-safe/liboqs.git "$SRC"
fi

EXTRA=()
if [ "$OQS_MINIMAL" = "1" ]; then
  EXTRA+=(-DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024")
fi

cmake -S "$SRC" -B "$BLD" "${GEN[@]}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_DIST_BUILD=ON \
  -DCMAKE_INSTALL_PREFIX="$OQS_INSTALL_PATH" \
  "${EXTRA[@]}"
cmake --build "$BLD" --parallel
cmake --build "$BLD" --target install

LIBDIR="$OQS_INSTALL_PATH/lib"
[ -d "$OQS_INSTALL_PATH/lib64" ] && LIBDIR="$OQS_INSTALL_PATH/lib64"
cat <<EOF

liboqs $LIBOQS_VERSION installed to $OQS_INSTALL_PATH
Add these to your shell (or to .venv/bin/activate):

  export OQS_INSTALL_PATH="$OQS_INSTALL_PATH"
  export LD_LIBRARY_PATH="$LIBDIR\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"     # Linux
  export DYLD_LIBRARY_PATH="$LIBDIR\${DYLD_LIBRARY_PATH:+:\$DYLD_LIBRARY_PATH}" # macOS
EOF
