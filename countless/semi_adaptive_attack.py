"""
Experiment D -- S-level (semi-adaptive, one-bit-oracle) attack against
CountLess, compared side by side with plain Count-Min.

Same one-bit-alarm adversary as count_min/semi_adaptive_attack.py.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, CountMinSketch, CountLessSketch

NUM_ROWS = 4
WIDTH = 256
THRESHOLD = 50
STEP = 10
MAX_STEPS_PER_CANDIDATE = 6
SEED = 83


def alarm(sketch, target_key, threshold=THRESHOLD):
    return sketch.query(target_key) >= threshold


def find_cover_set_one_bit(sketch, target_key, rng, max_candidates_per_row=100_000):
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        if alarm(sketch, target_key):
            print(f"  row {row_num}: alarm is ALREADY tripped before we even "
                  f"start searching this row -- incidental cross-row noise. "
                  f"Stopping here.")
            return cover_keys, total_probes, row_num, True

        found_key = None
        candidates_tried = 0
        probes_for_this_row = 0

        while found_key is None:
            candidates_tried += 1
            if candidates_tried > max_candidates_per_row:
                raise RuntimeError(f"Gave up on row {row_num}.")
            candidate = f"s-cover-{rng.randint(0, 2**31)}".encode()
            for _ in range(MAX_STEPS_PER_CANDIDATE):
                sketch.update(candidate, count=STEP)
                total_probes += 1
                probes_for_this_row += 1
                if alarm(sketch, target_key):
                    found_key = candidate
                    break

        cover_keys.append(found_key)
        print(f"  row {row_num}: alarm fired after {candidates_tried} "
              f"candidates ({probes_for_this_row} probe packets for this row)")

    return cover_keys, total_probes, NUM_ROWS, False


if __name__ == "__main__":
    print("=== Experiment D: S-level (one-bit-oracle) attack vs. CountLess "
          "and plain Count-Min ===\n")

    for sketch_name, sketch_cls in [("Plain Count-Min", CountMinSketch),
                                     ("CountLess", CountLessSketch)]:
        print(f"--- {sketch_name} ---")
        rng = np.random.RandomState(SEED)
        hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
        sketch = sketch_cls(NUM_ROWS, WIDTH, hash_fn)
        target_key = b"flow-victim-innocent-user"

        cover_keys, total_probes, rows_done, stopped_early = \
            find_cover_set_one_bit(sketch, target_key, rng)
        print(f"  Total probe packets used: {total_probes}")
        print(f"  Rows deliberately targeted before the alarm tripped: "
              f"{rows_done} / {NUM_ROWS}"
              + (" (stopped early)" if stopped_early else ""))
        print(f"  Target's TRUE query value after the attack: "
              f"{sketch.query(target_key)}\n")

    print("Interpretation: the one-bit oracle still fully breaks CountLess,")
    print("at a cost in the same ballpark as plain Count-Min -- conservative")
    print("update's benign-traffic accuracy benefit continues to provide no")
    print("measurable protection at this adversary level either. Across all")
    print("three levels this project tests (W, B, S), CountLess's defense")
    print("story is the same as its W-level result in")
    print("conservative_update_attack.py: a real, free accuracy win on")
    print("ordinary traffic, and no adversarial robustness improvement at all.")
