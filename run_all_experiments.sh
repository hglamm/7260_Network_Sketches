#!/usr/bin/env bash
# Runs every experiment across all 10 sketch folders (the 3 you already
# had, plus the 7 new ones in this package), saving each script's output
# to experiment_output/<folder>/<script>.txt as well as printing it.
#
# Run this from the root of your project directory (the folder that
# directly contains count_min/, hyperloglog/, salsa/, elastic/, etc.).
#
# Usage:
#   bash run_all_experiments.sh
#
# To run just one folder's experiments, cd into it and run the scripts
# directly, e.g.:
#   cd elastic && python3 harness.py && python3 baseline.py

set -u

OUT_DIR="experiment_output"
mkdir -p "$OUT_DIR"

# Existing folders (order matches the sequence you've already been
# running them in: self-test, baseline, then attacks/defenses).
EXISTING_FOLDERS_AND_FILES=(
  "count_min:harness.py baseline.py public_hash_attack.py blackbox_attack.py semi_adaptive_attack.py keyed_defense.py disagreement_defense.py"
  "hyperloglog:harness.py baseline.py public_hash_attack.py keyed_defense.py"
  "salsa:harness.py baseline.py public_hash_attack.py merge_exploit_attack.py"
)

# New folders added by this package.
NEW_FOLDERS_AND_FILES=(
  "elastic:harness.py baseline.py light_part_attack.py heavy_part_eviction_attack.py"
  "hashpipe:harness.py baseline.py eviction_erasure_attack.py"
  "nitrosketch:harness.py baseline.py sampling_schedule_attack.py"
  "univmon:harness.py baseline.py level_rescaling_attack.py"
  "fcm_sketch:harness.py baseline.py probabilistic_counter_attack.py"
  "countless:harness.py baseline.py conservative_update_attack.py"
  "beaucoup:harness.py baseline.py coupon_cover_attack.py"
)

run_folder() {
  local entry="$1"
  local folder="${entry%%:*}"
  local files="${entry#*:}"

  if [ ! -d "$folder" ]; then
    echo "SKIP: folder '$folder' not found in current directory (run this script from your project root)."
    return
  fi

  mkdir -p "$OUT_DIR/$folder"
  for f in $files; do
    if [ ! -f "$folder/$f" ]; then
      echo "SKIP: $folder/$f not found."
      continue
    fi
    echo ""
    echo "################################################################"
    echo "### $folder/$f"
    echo "################################################################"
    ( cd "$folder" && python3 "$f" ) 2>&1 | tee "$OUT_DIR/$folder/${f%.py}.txt"
  done
}

echo "=== Existing folders (count_min, hyperloglog, salsa) ==="
for entry in "${EXISTING_FOLDERS_AND_FILES[@]}"; do
  run_folder "$entry"
done

echo ""
echo "=== New folders (elastic, hashpipe, nitrosketch, univmon, fcm_sketch, countless, beaucoup) ==="
for entry in "${NEW_FOLDERS_AND_FILES[@]}"; do
  run_folder "$entry"
done

echo ""
echo "All done. Output also saved under $OUT_DIR/<folder>/<script>.txt"
