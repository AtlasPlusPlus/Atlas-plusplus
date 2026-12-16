#!/bin/bash
rm -rf out/
mkdir in &> /dev/null
dd if=/dev/urandom of=in/sample.bin bs=16 count=16 &> /dev/null
[ -e "main" ] || exit 1

export LD_LIBRARY_PATH=
export ATLAS_INST_LIBS=
export ATLAS_LIBAFL=1
export ATLAS_FORCE_DFL=${ATLAS_FORCE_DFL:-1}

ATLAS_FUZZ_BIN=${ATLAS_FUZZ_BIN:-atlas-fuzz}
ATLAS_TIMEOUT_MS=${ATLAS_TIMEOUT_MS:-2000}

args=()
for lib in $ATLAS_INST_LIBS; do
    args+=(--inst-lib "$lib")
done

"$ATLAS_FUZZ_BIN" -i in -o out -t "$ATLAS_TIMEOUT_MS" "${args[@]}" -- ./main
