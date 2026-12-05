"""
Experiment C -- B-level (black-box, numeric-oracle) attack against
FCM-Sketch, using only the public query() API.

probabilistic_counter_attack.py (the folder's existing attack) reaches
directly into the sketch's internals (_bump_once, raw_counter, and the
known hash_fn to compute which cell to target) -- a deliberately
internal-access style used there to isolate and study the Morris-
counter cost curve in a clean, controlled way, one cell at a time. This
script instead plays the role every other B-level attacker in this
project plays: NO hash knowledge, NO internal access, just a numeric
query() readback after ordinary-looking traffic.

The standard "probe-and-diff" technique used everywhere else in this
project (count_min, salsa, elastic, countless, ...) checks whether a
candidate's bump moved the target's reported value by EXACTLY the
expected amount. That exact-match test doesn't transfer cleanly here:
FCM-Sketch's counters are reconstructed as 2^c - 1, so a single
increment's effect on the reported estimate depends on the current
counter value c, and whether a given attempt even increments the
counter at all is only probabilistic (success probability 2^-c -- see
harness.py). So this attack relaxes the test to "did the target's
reported value increase at all", which is exactly as valid a collision
signal here as an exact-diff match is for a linear counter, and sends
enough repeated attempts per candidate to make a true collision's
success overwhelmingly likely.

To keep this discovery phase itself cheap, the target here is kept at a
LOW baseline counter value in every row (a handful of real packets) --
see probabilistic_counter_attack.py for what happens to cost once a
counter has already been pushed much higher; the two scripts' findings
are meant to be read together.

What the code does:
  1. Sends realistic benign background traffic so the target's per-row
     counter values aren't all tied at the same starting point.
  2. Gives the target a small amount of its own real traffic.
  3. Finds one cover-set candidate per row via "did the reported value
     increase" probing, exactly as with every other sketch in this
     project.
  4. Demonstrates the found cover set inflating the target's reported
     value well past its true traffic.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, FCMSketch

NUM_ROWS = 4
WIDTH = 512
SEED = 41
PROBE_ATTEMPTS = 300   # attempts per candidate -- overwhelmingly likely
                       # to catch a true collision at the low counter
                       # values this attack keeps the target at
BUDGET_SCHEDULE = [10, 30, 60]


def find_cover_set_blackbox(fcm, target_key, rng, max_candidates=100_000):
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        before = fcm.query(target_key)
        found_key = None
        candidates_tried = 0

        while found_key is None:
            candidates_tried += 1
            if candidates_tried > max_candidates:
                raise RuntimeError(f"Gave up on row {row_num}.")
            candidate = f"bb-cover-{rng.randint(0, 2**31)}".encode()
            fcm.update(candidate, count=PROBE_ATTEMPTS)
            total_probes += PROBE_ATTEMPTS
            after = fcm.query(target_key)
            if after > before:
                found_key = candidate
            else:
                before = after

        cover_keys.append(found_key)
        print(f"  row {row_num}: collision found after {candidates_tried} "
              f"candidates tried")

    return cover_keys, total_probes


if __name__ == "__main__":
    print("=== Experiment C: B-level (black-box) attack vs. FCM-Sketch ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    fcm = FCMSketch(NUM_ROWS, WIDTH, hash_fn, rng_seed=SEED + 900)

    bg = np.random.RandomState(1)
    for _ in range(5000):
        fcm.update(f"benign-{bg.randint(0, 5000)}".encode())

    target_key = b"flow-victim-innocent-user"
    fcm.update(target_key, count=5)
    print(f"Target's query value before discovery: {fcm.query(target_key):.0f} "
          f"(kept low deliberately -- see probabilistic_counter_attack.py "
          f"for why pushing a counter further gets exponentially more "
          f"expensive)\n")

    cover_keys, total_probes = find_cover_set_blackbox(fcm, target_key, rng)
    print(f"\nDiscovery cost: {total_probes} total probe packets sent "
          f"({len(cover_keys)} rows covered)")
    print(f"Target's query value right after discovery: "
          f"{fcm.query(target_key):.0f}\n")

    cum = 0
    for n in BUDGET_SCHEDULE:
        for _ in range(n):
            key = cover_keys[rng.randint(0, len(cover_keys))]
            fcm.update(key, count=PROBE_ATTEMPTS)
        cum += n
    print(f"Target's query value after {cum} further budget rounds: "
          f"{fcm.query(target_key):.0f}\n")

    print("Interpretation: a black-box attacker with no hash knowledge and")
    print("no internal access -- only query() -- still fully finds a row-by-")
    print("row cover set here, using the same 'did the reported value move'")
    print("signal every other sketch's probe-and-diff search relies on, just")
    print("relaxed from an exact-diff match to a looser increase test to")
    print("account for FCM-Sketch's probabilistic, nonlinear counters. The")
    print("one real difference from Count-Min: this search stays cheap only")
    print("because the target was kept at a low counter value throughout --")
    print("probabilistic_counter_attack.py shows the SAME discovery and")
    print("inflation approach becomes exponentially more expensive per step")
    print("once a cell has already been pushed high, a throttle unique to")
    print("this sketch's compact-counter design and unrelated to hashing or")
    print("detection.")
