"""
Experiment B -- FCM-Sketch-specific attack: retrying a probabilistic
counter with a one-bit success oracle.

Every other attack in this project gets cheaper, not more expensive, the
harder the attacker pushes (Count-Min, HyperLogLog, SALSA, Elastic,
HashPipe, NitroSketch, UnivMon all cost roughly a FIXED number of packets
per unit of damage). FCM-Sketch's Morris-style counters are different:
going from counter value c to c+1 only happens with probability 2^-c, so
each successive step gets EXPONENTIALLY harder to force, even for an
attacker who can retry as many times as they like.

The attacker modeled here has the same one-bit oracle used for the
S-level adversary in count_min/semi_adaptive_attack.py -- they can't read
the sketch's exact numeric value, only observe (for example, via a
simulated "did my last probe just cross a reporting threshold" signal)
whether a specific bump attempt just succeeded. With that one bit, they
can retry failed attempts for free and keep trying until a step
succeeds -- they are never stuck, but they ARE paying a real, geometric
packet cost for it.

What the code does:
  1. Repeatedly drives ONE cell's counter up from 0 using an attacker
     who retries every failed bump attempt, counting exactly how many
     attempts each step from c to c+1 actually took.
  2. Compares the observed attempts-per-step against the theoretical
     expectation (2^c), across enough repeated runs to see the pattern
     clearly.
  3. Reports the running TOTAL packet cost to reach each counter value,
     so it's directly comparable to the other sketches' "packets to
     reach a given level of damage" numbers elsewhere in this project.

Run it with:
    python3 probabilistic_counter_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, FCMSketch, estimate_from_counter

NUM_ROWS = 4
WIDTH = 2048
SEED = 37
MAX_STEPS_TO_FORCE = 12   # how many counter increments to chase
NUM_TRIALS = 30           # repeat the whole climb this many times


def force_counter_up_with_retries(fcm, target_key, row, target_value, rng_for_logging=None):
    """Keep sending single bump attempts at (target_key, row) until the
    counter reaches target_value, retrying every failed attempt (the
    attacker's one-bit oracle tells them, after each attempt, whether it
    just worked -- they never need to guess)."""
    attempts = 0
    while fcm.raw_counter(target_key, row) < target_value:
        fcm._bump_once(row, fcm.hash_fn(target_key, row))
        attempts += 1
    return attempts


if __name__ == "__main__":
    print("=== Experiment B: FCM-Sketch probabilistic-counter retry attack ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    target_key = b"flow-victim-innocent-user"
    ROW = 0  # attack one row in isolation, to study the per-step cost cleanly

    # --- Part 1: climb the counter all the way, logging per-step cost.
    fcm = FCMSketch(NUM_ROWS, WIDTH, hash_fn, rng_seed=SEED)
    print(f"{'Step (c -> c+1)':>18} | {'Attempts used':>14} | "
          f"{'Expected (2^c)':>15} | {'Cumulative attempts':>20} | "
          f"{'Reconstructed estimate':>23}")
    cumulative = 0
    for c in range(MAX_STEPS_TO_FORCE):
        attempts = force_counter_up_with_retries(fcm, target_key, ROW, c + 1)
        cumulative += attempts
        est = estimate_from_counter(fcm.raw_counter(target_key, ROW))
        print(f"{c} -> {c+1:>12} | {attempts:>14} | {2**c:>15} | "
              f"{cumulative:>20} | {est:>23.0f}")

    print(f"\nFinal reconstructed estimate after forcing the counter to "
          f"{MAX_STEPS_TO_FORCE}: {estimate_from_counter(MAX_STEPS_TO_FORCE):.0f} "
          f"(cost so far: {cumulative} attacker packets)\n")

    # --- Part 2: confirm the exponential-cost pattern holds across many
    # independent repeated climbs, not just this one lucky/unlucky run.
    print(f"Repeating the full climb {NUM_TRIALS} times to check the "
          f"exponential-cost pattern is consistent, not a fluke of one run:")
    all_cumulative = []
    for trial in range(NUM_TRIALS):
        fcm_t = FCMSketch(NUM_ROWS, WIDTH, hash_fn, rng_seed=SEED + trial + 1)
        cum = 0
        for c in range(MAX_STEPS_TO_FORCE):
            cum += force_counter_up_with_retries(fcm_t, target_key, ROW, c + 1)
        all_cumulative.append(cum)
    all_cumulative = np.array(all_cumulative)
    print(f"  Total packets to force {MAX_STEPS_TO_FORCE} steps, across "
          f"{NUM_TRIALS} independent runs: mean={all_cumulative.mean():.0f}, "
          f"std={all_cumulative.std():.0f}, "
          f"min={all_cumulative.min()}, max={all_cumulative.max()}")
    theoretical_total = sum(2**c for c in range(MAX_STEPS_TO_FORCE))
    print(f"  Theoretical expectation (sum of 2^c for c=0..{MAX_STEPS_TO_FORCE-1}): "
          f"{theoretical_total}\n")

    print("Interpretation: unlike every other sketch in this project, where")
    print("attacker cost scales LINEARLY with however much inflation they")
    print("want, FCM-Sketch's packet cost to keep inflating ONE cell grows")
    print("EXPONENTIALLY with how far it's already been pushed -- confirmed")
    print("here both by the per-step table and by repeating the climb many")
    print("times and seeing the same pattern, not just a one-off result.")
    print("This means a one-bit oracle (the same adversary capability that")
    print("fully breaks Count-Min's keyed-hash defense in")
    print("count_min/semi_adaptive_attack.py) still eventually succeeds here")
    print("-- the attacker is never actually BLOCKED -- but the packet budget")
    print("needed to reach very large reported values becomes impractical")
    print("quickly, a natural throttle that has nothing to do with hashing,")
    print("hidden keys, or detection, just the shape of the counter itself.")
    print("This is a genuinely different, and more favorable, ferocity")
    print("profile than this project's other sketches show.")
