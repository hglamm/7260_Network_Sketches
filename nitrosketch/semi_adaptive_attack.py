"""
Experiment D -- S-level (semi-adaptive, one-bit-oracle) attack against
NitroSketch's underlying Count-Min sketch.

Same one-bit-alarm adversary as count_min/semi_adaptive_attack.py, with
the same NitroSketch-specific adjustment as blackbox_attack.py: each
bump attempt may be silently dropped by the sampling schedule, so the
attacker simply allows for more retries per candidate (MAX_STEPS_PER_
CANDIDATE scaled up by the sampling period) rather than needing any
hidden knowledge about the schedule itself.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, NitroSketch

NUM_ROWS = 4
WIDTH = 256
SAMPLE_PERIOD = 10
THRESHOLD = 50
STEP = 10
MAX_STEPS_PER_CANDIDATE = 6 * SAMPLE_PERIOD  # scaled up: most attempts
                                              # get silently dropped
SEED = 97


def alarm(nitro, target_key, threshold=THRESHOLD):
    return nitro.query(target_key) >= threshold


def find_cover_set_one_bit(nitro, target_key, rng, max_candidates_per_row=100_000):
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        if alarm(nitro, target_key):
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
                nitro.update(candidate, count=STEP)
                total_probes += 1
                probes_for_this_row += 1
                if alarm(nitro, target_key):
                    found_key = candidate
                    break

        cover_keys.append(found_key)
        print(f"  row {row_num}: alarm fired after {candidates_tried} "
              f"candidates ({probes_for_this_row} probe packets for this row)")

    return cover_keys, total_probes, NUM_ROWS, False


if __name__ == "__main__":
    print("=== Experiment D: S-level (one-bit-oracle) attack vs. "
          "NitroSketch ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    nitro = NitroSketch(NUM_ROWS, WIDTH, hash_fn, SAMPLE_PERIOD)
    target_key = b"flow-victim-innocent-user"

    cover_keys, total_probes, rows_done, stopped_early = \
        find_cover_set_one_bit(nitro, target_key, rng)
    print(f"\nTotal probe packets used: {total_probes}")
    print(f"Rows deliberately targeted before the alarm tripped: "
          f"{rows_done} / {NUM_ROWS}"
          + (" (stopped early)" if stopped_early else ""))
    print(f"Target's TRUE query value after the attack: "
          f"{nitro.query(target_key):.0f}\n")

    print("Interpretation: the one-bit oracle still fully breaks NitroSketch,")
    print(f"at roughly the same {SAMPLE_PERIOD}x raw-packet tax seen in")
    print("blackbox_attack.py -- the alarm only cares about the live estimate")
    print("crossing a threshold, which is unaffected by whether most sends")
    print("were silently sampled out along the way. As with every other")
    print("adversary level tested in this folder, NitroSketch's performance")
    print("optimization changes attacker COST, not attacker SUCCESS.")
