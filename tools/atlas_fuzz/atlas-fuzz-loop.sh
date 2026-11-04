#!/bin/bash
# Supervise atlas-fuzz: restart the client after a crash and keep fuzzing until the
# wall-clock budget is exhausted. Corpus and crashes stay in $OUT across restarts.
#
# usage: atlas-fuzz-loop.sh <duration_secs> <seed_dir> <out_dir> <harness_binary> [harness args...]
set -u

DUR=${1:?duration}
IN=${2:?seed dir}
OUT=${3:?out dir}
HARNESS=${4:?harness binary}
shift 4
EXTRA_ARGS=("$@")

BIN=${ATLAS_FUZZ_BIN:?set ATLAS_FUZZ_BIN to the atlas-fuzz binary}
TIMEOUT_MS=${ATLAS_FUZZ_TIMEOUT_MS:-5000}

mkdir -p "$OUT"
END=$(( $(date +%s) + DUR ))
ITER=0

while :; do
    REMAIN=$(( END - $(date +%s) ))
    [ "$REMAIN" -le 0 ] && break
    ITER=$(( ITER + 1 ))
    timeout "$REMAIN" "$BIN" -i "$IN" -o "$OUT" -t "$TIMEOUT_MS" -- "$HARNESS" "${EXTRA_ARGS[@]}"
    rc=$?
    printf '[loop] iter=%d rc=%d corpus=%s crashes=%s\n' \
        "$ITER" "$rc" \
        "$(ls "$OUT/queue" 2>/dev/null | wc -l)" \
        "$(ls "$OUT/crashes" 2>/dev/null | wc -l)"
    sleep 1
done

printf '[loop] done iterations=%d corpus=%s crashes=%s\n' \
    "$ITER" \
    "$(ls "$OUT/queue" 2>/dev/null | wc -l)" \
    "$(ls "$OUT/crashes" 2>/dev/null | wc -l)"
