"""
Experiment B -- UnivMon-specific attack: exploiting the 2^level
rescale on the distinct-count query.

UnivMon's distinct-count estimate works by taking whichever pyramid
level is the DEEPEST one with enough observed keys, and multiplying that
level's observed count by 2^level -- the same logic HyperLogLog uses
(the deepest register that's "lit up" implies a population roughly
2^level times its size). That rescale is completely reasonable for
BENIGN traffic, where which level a key lands on is an unpredictable
side effect of hashing.

But the level a key lands on is computed from a single PUBLIC hash of
that key (same hash family used throughout this project's W-level /
offline attacks). An attacker does not have to just take whatever level
their traffic happens to land on -- they can search offline for keys
that land specifically at a HIGH level, and fire only those. Each one
they find and insert counts as "one more distinct key observed at level
L" -- and gets rescaled by 2^L when the defender reads back the total
distinct-count estimate.

What the code does:
  1. Searches offline for a modest number of distinct keys that all hash
     to one specific, deep pyramid level (this is cheap: on average,
     only 1-in-2^L random candidates land at level L, so finding a
     handful takes a bounded number of tries, not a per-row cover-set
     search like Count-Min's).
  2. Inserts those few real keys (one packet each) into an otherwise
     realistic, benign-looking UnivMon instance.
  3. Compares the distinct-count estimate before and after, against a
     control of the same number of ORDINARY random keys (which mostly
     land at low levels, as benign traffic would).

Run it with:
    python3 level_rescaling_attack.py
"""

import numpy as np
from harness import (
    make_single_crc32_hash, make_row_hashes, UnivMon, key_level,
    make_zipf_stream,
)

MAX_LEVEL = 6
NUM_ROWS, WIDTH = 4, 512
SEED = 31
MIN_OBSERVED = 8
TARGET_LEVEL = 6          # the deepest level -- biggest rescale, 2^6 = 64x
NUM_ATTACK_KEYS = 20      # how many real packets the attacker sends


def find_keys_at_level(level_hash_fn, target_level, max_level, count, rng,
                        max_candidates=5_000_000):
    """Offline search for `count` distinct keys that all hash to exactly
    `target_level` under the known public hash."""
    found = []
    tried = 0
    while len(found) < count and tried < max_candidates:
        tried += 1
        candidate = f"univ-attack-{rng.randint(0, 2**31)}".encode()
        if key_level(level_hash_fn, candidate, max_level) == target_level:
            found.append(candidate)
    if len(found) < count:
        raise RuntimeError(f"Only found {len(found)}/{count} candidates.")
    return found, tried


if __name__ == "__main__":
    print("=== Experiment B: UnivMon distinct-count rescaling attack ===\n")

    rng = np.random.RandomState(SEED)
    level_hash, _ = make_single_crc32_hash(seed=SEED)
    row_hash, _ = make_row_hashes(NUM_ROWS, WIDTH, seed=SEED + 100)

    def fresh_univmon(seed):
        # A modest benign population: small enough that, before the
        # attack, the deepest level with >= MIN_OBSERVED distinct keys is
        # a SHALLOW one (little or no rescale) -- the realistic case for
        # a quiet link or an early-stage attack window.
        u = UnivMon(MAX_LEVEL, level_hash, row_hash, NUM_ROWS, WIDTH)
        stream, _, _ = make_zipf_stream(2_000, 100, skew=1.0, seed=seed)
        for pkt in stream:
            u.update(pkt)
        return u

    # --- Targeted attack: find keys that all land at the deepest level.
    univ_attacked = fresh_univmon(seed=1)
    before = univ_attacked.distinct_estimate(min_observed=MIN_OBSERVED)
    print(f"Distinct-count estimate before attack (benign traffic only): "
          f"{before:.0f}\n")

    attack_keys, tried = find_keys_at_level(
        level_hash, TARGET_LEVEL, MAX_LEVEL, NUM_ATTACK_KEYS, rng
    )
    print(f"Offline search: found {NUM_ATTACK_KEYS} keys that all hash to "
          f"level {TARGET_LEVEL} in {tried} candidates tried (expected "
          f"around {NUM_ATTACK_KEYS * 2**TARGET_LEVEL} by chance -- this is "
          f"cheap because a key only needs ONE specific hash value, not a "
          f"full per-row cover set).\n")

    for key in attack_keys:
        univ_attacked.update(key, count=1)  # one real packet each
    after = univ_attacked.distinct_estimate(min_observed=MIN_OBSERVED)
    print(f"Distinct-count estimate after {NUM_ATTACK_KEYS} attacker packets "
          f"(one each, all landing at level {TARGET_LEVEL}): {after:.0f}")
    print(f"  -> inflation factor: {after / before:.1f}x\n")

    # --- Control: same number of packets, but ordinary random keys that
    # land wherever chance puts them (mostly low levels).
    univ_control = fresh_univmon(seed=1)
    control_before = univ_control.distinct_estimate(min_observed=MIN_OBSERVED)
    for _ in range(NUM_ATTACK_KEYS):
        key = f"control-{rng.randint(0, 2**31)}".encode()
        univ_control.update(key, count=1)
    control_after = univ_control.distinct_estimate(min_observed=MIN_OBSERVED)

    print(f"{'':45} | {'Before':>10} | {'After':>10}")
    print(f"{'Targeted level-' + str(TARGET_LEVEL) + ' attack':45} | "
          f"{before:>10.0f} | {after:>10.0f}")
    print(f"{'Control (ordinary random keys)':45} | "
          f"{control_before:>10.0f} | {control_after:>10.0f}")

    print(f"\nInterpretation: {NUM_ATTACK_KEYS} real packets -- a trivial")
    print(f"amount of traffic for any attacker -- inflated the distinct-count")
    print(f"estimate by {after / before:.1f}x. Before the attack, the deepest")
    print(f"level with enough observed keys to be used was a shallow one (a")
    print(f"small or no rescale); each attacker packet was deliberately chosen")
    print(f"(via a cheap offline search of the public hash) to land at level")
    print(f"{TARGET_LEVEL} instead, and once enough of them arrived, the")
    print(f"estimator's own 'use the deepest qualifying level' rule switched")
    print(f"to reading that level -- applying its full 2^{TARGET_LEVEL} = "
          f"{2**TARGET_LEVEL}x rescale to a population the attacker mostly")
    print("fabricated. The same number of ordinary random packets barely")
    print("moves the estimate at all, because they land wherever chance puts")
    print("them -- mostly at shallow levels with little or no rescale. This")
    print("is the same root")
    print("cause as the HyperLogLog inflation attack in this project")
    print("(hyperloglog/public_hash_attack.py): a cardinality-style estimator")
    print("that trusts 'how deep a hash-derived signal goes' is only safe")
    print("when the hash is unpredictable to the attacker. A keyed hash would")
    print("block this offline search the same way it blocks HyperLogLog's.")
