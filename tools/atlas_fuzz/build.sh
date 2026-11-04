#!/bin/bash
# Build the LibAFL QEMU driver used by generated harnesses.
#
# The driver must be compiled inside a LibAFL checkout because its Cargo.toml
# uses path dependencies (../../../crates/...). This script copies the crate
# into <LIBAFL_DIR>/fuzzers/binary_only/atlas_fuzz and builds it there.
#
#   LIBAFL_DIR=/path/to/LibAFL ./tools/atlas_fuzz/build.sh
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
LIBAFL_DIR=${LIBAFL_DIR:?set LIBAFL_DIR to a LibAFL checkout (tag 0.16.1)}
DEST="$LIBAFL_DIR/fuzzers/binary_only/atlas_fuzz"

rm -rf "$DEST"
mkdir -p "$DEST"
cp -r "$HERE/Cargo.toml" "$HERE/src" "$DEST/"
cd "$DEST"

export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release

echo "atlas-fuzz: $DEST/target/release/atlas-fuzz"
