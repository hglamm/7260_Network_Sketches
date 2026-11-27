"""
Experiment B -- Public-hash offline INFLATION attack on HyperLogLog.

Threat model: same as count_min/public_hash_attack.py -- the attacker
knows the hash function (CRC32 + fixed public salt) and can compute
everything offline, with zero interaction with the live sketch.

The attack, in plain language:
  HLL's cardinality estimate is driven by the registers' values -- the
  longest "run of leading zero bits" seen per register. A register with a
  high value looks, to the estimator, like strong evidence that MANY
  distinct items were hashed (because a long run is rare and "rare things
  need lots of tries to show up"). An attacker who can choose which items
  get inserted can offline-search for a handful of keys that each produce
  a suspiciously high rank -- then insert just ONE copy of each into the
  live sketch. A handful of real items can therefore make the estimator
  believe it has seen thousands of distinct items, hugely overstating the
  true cardinality. This is "inflation": making a small input look falsely
  enormous (e.g. to trigger an unnecessary cardinality-based alarm, or to
  pollute a distinct-source counter used for anomaly detection).

  Because this is a small-m demo attack, we use a SMALL number of
  registers (ATTACK_B_BITS below) to keep the offline search fast. The
  qualitative result (inserting ~m crafted keys inflates the estimate far
  beyond their true count of m) holds at any table size; a bigger table
  just means a slower search for this demo.

What the code does:
  1. For each register, searches random candidate keys offline (using
     only knowledge of the public CRC32 hash) until it finds one that
     hits that register with a rank at or above TARGET_RANK.
  2. Inserts the found "crafted" keys (one per register -- m total) into a
     live sketch and reports the cardinality estimate.
  3. Compares against a control: inserting the SAME NUMBER of genuinely
     random, non-crafted keys (which legitimately raises true cardinality
     by that amount, and should raise the estimate by roughly that amount
     too).

Run it with:
    python3 public_hash_attack.py
"""

import numpy as np
from harness import make_crc32_hash, HyperLogLog

ATTACK_B_BITS = 6          # 64 registers -- small, so the offline search
                           # for high-rank keys finishes quickly
TARGET_RANK = 10           # aim for a rank this high or higher per register
                           # (probability ~2^-10 per random guess)
SEED = 3
MAX_CANDIDATES_PER_REGISTER = 200_000


def find_inflation_keys(hll, rng):
    """
    Offline search: for every register, find a key whose hash lands in
    that register with rank >= TARGET_RANK. Returns (keys, total_tried).
    """
    m = hll.m
    found = {}
    total_tried = 0

    while len(found) < m:
        total_tried += 1
        if total_tried > m * MAX_CANDIDATES_PER_REGISTER:
            raise RuntimeError("Search taking too long -- lower TARGET_RANK "
                                "or raise MAX_CANDIDATES_PER_REGISTER.")
        candidate = f"inflate-{rng.randint(0, 2**31)}".encode()
        idx, rank = hll._register_and_rank(candidate)
        if idx not in found and rank >= TARGET_RANK:
            found[idx] = candidate

    return list(found.values()), total_tried


if __name__ == "__main__":
    print("=== Experiment B: Public-hash offline inflation attack (HLL) ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hash(seed=SEED)
    hll = HyperLogLog(ATTACK_B_BITS, hash_fn)
    m = hll.m

    print(f"Searching for {m} crafted keys (one per register, rank >= "
          f"{TARGET_RANK})...")
    crafted_keys, tried = find_inflation_keys(hll, rng)
    predicted = m * (2 ** TARGET_RANK)
    print(f"  Found all {m} keys after {tried} candidate evaluations.")
    print(f"  (rough prediction, m * 2^target_rank: {predicted} -- same "
          f"ballpark, exact match not expected since this is a randomized "
          f"search)\n")

    # --- Attack: insert the crafted keys ---
    attack_hll = HyperLogLog(ATTACK_B_BITS, hash_fn)
    for k in crafted_keys:
        attack_hll.add(k)
    attack_estimate = attack_hll.estimate()

    # --- Control: insert the same NUMBER of genuinely random, uncrafted keys ---
    control_hll = HyperLogLog(ATTACK_B_BITS, hash_fn)
    for _ in range(len(crafted_keys)):
        control_hll.add(f"random-{rng.randint(0, 2**31)}".encode())
    control_estimate = control_hll.estimate()

    print(f"{'':30} | {'Items inserted':>15} | {'Cardinality estimate':>21}")
    print(f"{'Crafted inflation attack':30} | {len(crafted_keys):>15} | "
          f"{attack_estimate:>21.1f}")
    print(f"{'Random-insert control':30} | {len(crafted_keys):>15} | "
          f"{control_estimate:>21.1f}")

    blowup = attack_estimate / control_estimate if control_estimate > 0 else float("inf")
    print(f"\nInflation factor vs. control: {blowup:.1f}x")
    print("\nInterpretation: the random control's estimate should land close")
    print("to its true count (as in Experiment A). The crafted attack's")
    print("estimate should be dramatically higher, despite inserting the")
    print("EXACT SAME NUMBER of items -- the only difference is which items")
    print("were chosen. That gap is the measured cost of CRC32 being public:")
    print("the attacker computed this entirely offline, with zero contact")
    print("with the live sketch.")