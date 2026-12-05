"""
Experiment E -- S-level (semi-adaptive, one-bit-oracle) attacker against
SALSA-CMS, compared side by side with plain Count-Min.

Same adversary as count_min/semi_adaptive_attack.py: the attacker gets
exactly ONE BIT per probe -- whether a simulated rate-limiter alarm has
tripped for the target -- never a numeric estimate, never hash
knowledge. The attacker repeatedly bumps a candidate by a small, fixed
STEP and checks the alarm; if the candidate collides with the row
currently binding the target's minimum, enough repeated bumps will
eventually cross the alarm threshold (guaranteed, since counters only
grow); if not, the alarm never fires and the attacker gives up on that
candidate after a capped number of tries.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_keyed_hashes, CountMinSketch, SalsaCMS

NUM_ROWS = 4
WIDTH = 256
OVERFLOW_THRESHOLD = 50
THRESHOLD = 50       # the rate-limiter's alarm threshold
STEP = 10            # bump size per probe
MAX_STEPS_PER_CANDIDATE = 6
SEED = 67


def alarm(sketch, target_key, threshold=THRESHOLD):
    return sketch.query(target_key) >= threshold


def find_cover_set_one_bit(sketch, target_key, rng, max_candidates_per_row=100_000):
    """Identical strategy to count_min/semi_adaptive_attack.py."""
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        if alarm(sketch, target_key):
            print(f"  row {row_num}: alarm is ALREADY tripped before we even "
                  f"start searching this row -- incidental cross-row noise "
                  f"(see count_min/semi_adaptive_attack.py for why this "
                  f"happens). Stopping here.")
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
    print("=== Experiment E: S-level (one-bit-oracle) attack vs. SALSA-CMS "
          "and plain Count-Min ===\n")

    for sketch_name, sketch_cls in [("Plain Count-Min", CountMinSketch),
                                     ("SALSA-CMS", SalsaCMS)]:
        print(f"--- {sketch_name} ---")
        rng = np.random.RandomState(SEED)
        hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
        if sketch_cls is SalsaCMS:
            sketch = sketch_cls(NUM_ROWS, WIDTH, hash_fn,
                                 overflow_threshold=OVERFLOW_THRESHOLD)
        else:
            sketch = sketch_cls(NUM_ROWS, WIDTH, hash_fn)

        target_key = b"flow-victim-innocent-user"

        cover_keys, total_probes, rows_done, stopped_early = \
            find_cover_set_one_bit(sketch, target_key, rng)
        print(f"  Total probe packets used: {total_probes}")
        print(f"  Rows deliberately targeted before the alarm tripped: "
              f"{rows_done} / {NUM_ROWS}"
              + (" (stopped early)" if stopped_early else ""))
        print(f"  Target's TRUE query value after the attack: "
              f"{sketch.query(target_key)}")
        if sketch_cls is SalsaCMS:
            print(f"  Merge fraction at the end: {sketch.merge_fraction():.4f}")
        print()

    print("Interpretation: the one-bit oracle only ever needs to know")
    print("whether the alarm has tripped, which is true (or not) regardless")
    print("of whether the bucket it just bumped happens to be merged with a")
    print("neighbor -- so, just like the B-level and W-level attacks already")
    print("in this folder, the S-level attack transfers to SALSA-CMS at")
    print("essentially the same cost as it costs against plain Count-Min.")
    print("Across all three adversary levels this project defines, SALSA's")
    print("merging mechanism has never once reduced attacker cost for the")
    print("classic cover-set style attack -- its only measured security")
    print("property specific to this project is the one in")
    print("merge_exploit_attack.py, which is a DIFFERENT attack altogether,")
    print("not extra resistance to this one.")
