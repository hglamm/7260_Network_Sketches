"""
Experiment D -- S-level (semi-adaptive, one-bit-oracle) attack against
UnivMon's per-key frequency query.

Same one-bit-alarm adversary as count_min/semi_adaptive_attack.py,
applied to UnivMon's per-key Count-Min layer, with the same level-tax
wrinkle explained in blackbox_attack.py: a candidate only has a chance
of mattering at all if it happens to land on the target's own pyramid
level first.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_single_crc32_hash, make_row_hashes, UnivMon

MAX_LEVEL = 6
NUM_ROWS, WIDTH = 4, 256
THRESHOLD = 50
STEP = 10
MAX_STEPS_PER_CANDIDATE = 6
SEED = 71


def alarm(univ, target_key, threshold=THRESHOLD):
    return univ.query(target_key) >= threshold


def find_cover_set_one_bit(univ, target_key, rng, max_candidates_per_row=200_000):
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        if alarm(univ, target_key):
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
                univ.update(candidate, count=STEP)
                total_probes += 1
                probes_for_this_row += 1
                if alarm(univ, target_key):
                    found_key = candidate
                    break

        cover_keys.append(found_key)
        print(f"  row {row_num}: alarm fired after {candidates_tried} "
              f"candidates ({probes_for_this_row} probe packets for this row)")

    return cover_keys, total_probes, NUM_ROWS, False


if __name__ == "__main__":
    print("=== Experiment D: S-level (one-bit-oracle) attack vs. UnivMon's "
          "per-key frequency query ===\n")

    rng = np.random.RandomState(SEED)
    level_hash, _ = make_single_crc32_hash(seed=SEED)
    row_hash, _ = make_row_hashes(NUM_ROWS, WIDTH, seed=SEED + 100)
    univ = UnivMon(MAX_LEVEL, level_hash, row_hash, NUM_ROWS, WIDTH)

    bg = np.random.RandomState(1)
    for _ in range(2000):
        univ.update(f"benign-{bg.randint(0, 2000)}".encode())

    target_key = None
    probe = 0
    while target_key is None:
        candidate = f"flow-victim-{probe}".encode()
        if univ.level_of(candidate) == 0:
            target_key = candidate
        probe += 1
    print(f"Target key lands at pyramid level {univ.level_of(target_key)}")
    print(f"Target's TRUE query value (not visible to this attacker): "
          f"{univ.query(target_key)}")
    print(f"Alarm already tripped? {alarm(univ, target_key)}\n")

    cover_keys, total_probes, rows_done, stopped_early = \
        find_cover_set_one_bit(univ, target_key, rng)
    print(f"\nTotal probe packets used: {total_probes}")
    print(f"Rows deliberately targeted before the alarm tripped: "
          f"{rows_done} / {NUM_ROWS}"
          + (" (stopped early)" if stopped_early else ""))
    print(f"Target's TRUE query value after the attack: "
          f"{univ.query(target_key)}\n")

    print("Interpretation: the one-bit oracle still fully breaks UnivMon's")
    print("per-key frequency query, at a cost in the same ballpark as the")
    print("numeric-oracle attack in blackbox_attack.py, carrying the same")
    print("level-landing tax discussed there. As with the distinct-count")
    print("query (see hyperloglog/semi_adaptive_attack.py for the directly")
    print("transferable argument), only a W-level attacker who knows the")
    print("public hash can skip the level tax entirely, by choosing keys")
    print("that are guaranteed to land on the right level before ever")
    print("sending them.")
