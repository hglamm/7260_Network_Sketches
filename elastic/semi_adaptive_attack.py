"""
Experiment E -- S-level (semi-adaptive, one-bit-oracle) attack against
Elastic Sketch's light part.

Same adversary as count_min/semi_adaptive_attack.py: only a one-bit
"did the alarm trip" readback after each probe, never a numeric value,
never hash knowledge. As in light_part_attack.py and blackbox_attack.py,
the heavy part is fully saturated first so the target and every
candidate fall through to the light part every time.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_single_crc32_hash, ElasticSketch

LIGHT_ROWS = 4
LIGHT_WIDTH = 256
HEAVY_SLOTS = 512
THRESHOLD = 50
STEP = 10
MAX_STEPS_PER_CANDIDATE = 6
SEED = 73


def alarm(elastic, target_key, threshold=THRESHOLD):
    return elastic.query(target_key) >= threshold


def find_cover_set_one_bit(elastic, target_key, rng, max_candidates_per_row=100_000):
    """Identical strategy to count_min/semi_adaptive_attack.py."""
    cover_keys = []
    total_probes = 0

    for row_num in range(LIGHT_ROWS):
        if alarm(elastic, target_key):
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
                elastic.update(candidate, count=STEP)
                total_probes += 1
                probes_for_this_row += 1
                if alarm(elastic, target_key):
                    found_key = candidate
                    break

        cover_keys.append(found_key)
        print(f"  row {row_num}: alarm fired after {candidates_tried} "
              f"candidates ({probes_for_this_row} probe packets for this row)")

    return cover_keys, total_probes, LIGHT_ROWS, False


if __name__ == "__main__":
    print("=== Experiment E: S-level (one-bit-oracle) attack vs. Elastic "
          "Sketch's light part ===\n")

    rng = np.random.RandomState(SEED)
    heavy_hash, _ = make_single_crc32_hash(seed=SEED)
    light_hash, _ = make_crc32_hashes(LIGHT_ROWS, LIGHT_WIDTH, seed=SEED + 100)
    elastic = ElasticSketch(HEAVY_SLOTS, LIGHT_ROWS, LIGHT_WIDTH,
                             heavy_hash, light_hash)

    filler_rng = np.random.RandomState(999)
    found_for_slot = [False] * HEAVY_SLOTS
    remaining = HEAVY_SLOTS
    while remaining > 0:
        candidate = f"filler-{filler_rng.randint(0, 2**31)}".encode()
        slot = heavy_hash(candidate, HEAVY_SLOTS)
        if not found_for_slot[slot]:
            elastic.update(candidate, count=100_000)
            found_for_slot[slot] = True
            remaining -= 1

    target_key = b"flow-victim-innocent-user"

    cover_keys, total_probes, rows_done, stopped_early = \
        find_cover_set_one_bit(elastic, target_key, rng)
    print(f"\nTotal probe packets used: {total_probes}")
    print(f"Rows deliberately targeted before the alarm tripped: "
          f"{rows_done} / {LIGHT_ROWS}"
          + (" (stopped early)" if stopped_early else ""))
    print(f"Target's TRUE query value after the attack: "
          f"{elastic.query(target_key)}")
    print(f"Target resident in heavy part at the end? "
          f"{elastic.is_resident(target_key)} (should be False)\n")

    print("Interpretation: just like the B-level and W-level attacks, the")
    print("one-bit oracle's search mechanics have nothing to do with the")
    print("heavy part at all -- they only ever interrogate the light part's")
    print("row-minimum, so the attack transfers at essentially the same cost")
    print("as it would against plain Count-Min. Across all three adversary")
    print("levels, a flow that never earns a heavy-part slot gets zero")
    print("additional protection from Elastic Sketch's extra machinery.")
