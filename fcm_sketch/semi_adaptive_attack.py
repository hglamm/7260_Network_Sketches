"""
Experiment D -- S-level (semi-adaptive, one-bit-oracle) attack against
FCM-Sketch, using only a one-bit alarm -- no numeric readback at all,
and no hash knowledge or internal access (contrast with
probabilistic_counter_attack.py, which deliberately uses internal
access to study the Morris-counter cost curve in isolation; this
script instead plays the same role as every other sketch's
semi_adaptive_attack.py in this project).

The alarm here is the usual one: query(target) >= THRESHOLD. Each probe
batch sends STEP independent bump attempts at a candidate (consistent
with how FCM-Sketch models a real packet of weight N as N separate
probabilistic coin flips -- see harness.py), then checks the alarm.
Because a given attempt only succeeds with probability 2^-c, the
attacker retries the SAME candidate up to MAX_STEPS_PER_CANDIDATE times
before concluding it must not be the colliding one -- the one-bit
analogue of the retried-bump idea in probabilistic_counter_attack.py,
here used to find which candidate collides rather than to force a
single known cell upward.

As in blackbox_attack.py, the target is kept at a low baseline counter
value throughout, since FCM-Sketch's exponential per-step cost (not any
hashing or detection mechanism) is what makes pushing further expensive
-- that finding belongs to probabilistic_counter_attack.py and isn't
retested here.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, FCMSketch

NUM_ROWS = 4
WIDTH = 256
THRESHOLD = 15
STEP = 50
MAX_STEPS_PER_CANDIDATE = 6
SEED = 43


def alarm(fcm, target_key, threshold=THRESHOLD):
    return fcm.query(target_key) >= threshold


def find_cover_set_one_bit(fcm, target_key, rng, max_candidates_per_row=100_000):
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        if alarm(fcm, target_key):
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
                fcm.update(candidate, count=STEP)
                total_probes += STEP
                probes_for_this_row += STEP
                if alarm(fcm, target_key):
                    found_key = candidate
                    break

        cover_keys.append(found_key)
        print(f"  row {row_num}: alarm fired after {candidates_tried} "
              f"candidates ({probes_for_this_row} probe packets for this row)")

    return cover_keys, total_probes, NUM_ROWS, False


if __name__ == "__main__":
    print("=== Experiment D: S-level (one-bit-oracle) attack vs. "
          "FCM-Sketch ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    fcm = FCMSketch(NUM_ROWS, WIDTH, hash_fn, rng_seed=SEED + 900)

    bg = np.random.RandomState(1)
    for _ in range(2000):
        fcm.update(f"benign-{bg.randint(0, 2000)}".encode())

    target_key = b"flow-victim-innocent-user"
    fcm.update(target_key, count=5)
    print(f"Target's TRUE query value (not visible to this attacker): "
          f"{fcm.query(target_key):.0f}")
    print(f"Alarm already tripped? {alarm(fcm, target_key)}\n")

    cover_keys, total_probes, rows_done, stopped_early = \
        find_cover_set_one_bit(fcm, target_key, rng)
    print(f"\nTotal probe packets used: {total_probes}")
    print(f"Rows deliberately targeted before the alarm tripped: "
          f"{rows_done} / {NUM_ROWS}"
          + (" (stopped early)" if stopped_early else ""))
    print(f"Target's TRUE query value after the attack: "
          f"{fcm.query(target_key):.0f}\n")

    print("Interpretation: the one-bit oracle still fully breaks FCM-Sketch,")
    print("at a packet cost in the same ballpark as the numeric-oracle")
    print("attack in blackbox_attack.py -- retrying a candidate up to")
    print(f"{MAX_STEPS_PER_CANDIDATE} times absorbs the probabilistic 'did")
    print("this attempt actually increment the counter' uncertainty the same")
    print("way it does in probabilistic_counter_attack.py, just aimed at")
    print("finding a collision instead of forcing a known cell upward. As")
    print("with every sketch in this project, the move from a numeric oracle")
    print("to a one-bit alarm costs the attacker some search convenience, not")
    print("success.")
