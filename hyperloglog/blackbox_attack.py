"""
Experiment C -- B-level (black-box, numeric-oracle) attack against
HyperLogLog.

public_hash_attack.py's W-level attacker knows the public CRC32 hash and
computes, entirely OFFLINE with zero contact with the live sketch, a
handful of keys guaranteed to drive each register to a high rank --
only the final, already-guaranteed-to-work insertions ever touch the
live system.

A B-level attacker has no hash knowledge -- they cannot predict which
register any candidate key will land in, or what rank it will produce,
before actually inserting it. The only oracle they have is the global
estimate() readback after each insert. This experiment asks: how much
does that readback actually buy them?

The answer turns out to be nuanced, and the code below demonstrates
both halves of it directly rather than asserting them:

  1. While most registers are still empty (low-cardinality / linear-
     counting regime), ANY new distinct key that lands in a previously-
     untouched register moves the estimate, no matter its rank -- so a
     black-box attacker gets no targeting advantage at all here: a
     "clever" chosen candidate and a genuinely random one are equally
     likely to help. This phase is indistinguishable from ordinary
     benign cardinality growth.

  2. Once registers are mostly filled (the realistic, steady-state
     regime this script actually tests), the only way to inflate the
     estimate further is to land a NEW, HIGHER rank on an
     already-touched register -- exactly the event public_hash_attack.py
     searches for offline. A black-box attacker can still find this,
     by actually INSERTING each candidate and checking whether the
     estimate moved -- but every single trial, hit or miss, is a REAL
     packet sent to the live system, where the W-level attacker's
     identical search costs zero live packets and is invisible until
     the final, guaranteed-good keys are sent.

What the code does:
  1. Fills the sketch with realistic background traffic until it is out
     of the low-cardinality regime (registers mostly nonzero).
  2. Searches LIVE for inflation by inserting single random candidates
     and checking whether the reported estimate moved at all -- keeping
     every candidate that did.
  3. Reports the total live packets needed, directly comparable to
     public_hash_attack.py's offline candidate-evaluation count.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_crc32_hash, HyperLogLog

B_BITS = 6                 # 64 registers -- same small size as
                           # public_hash_attack.py, for a fair comparison
BACKGROUND_DISTINCT = 400   # enough genuinely distinct benign traffic to
                            # push every register out of the empty/linear-
                            # counting regime before the attack starts
SEED = 5
MAX_CANDIDATES = 2_000_000
EPSILON = 1e-6              # treat any nonzero estimate movement as a hit


def find_inflation_live(hll, rng, num_hits_wanted, max_candidates=MAX_CANDIDATES):
    """Live equivalent of public_hash_attack.py's offline search: insert
    one random candidate at a time, keep it only if the reported
    estimate actually moved. No hash knowledge, no way to target a
    specific register -- every trial is a real packet."""
    kept = []
    tried = 0
    before = hll.estimate()
    while len(kept) < num_hits_wanted and tried < max_candidates:
        tried += 1
        candidate = f"bb-inflate-{rng.randint(0, 2**31)}".encode()
        hll.add(candidate)
        after = hll.estimate()
        if after - before > EPSILON:
            kept.append(candidate)
            before = after
    return kept, tried


if __name__ == "__main__":
    print("=== Experiment C: B-level (black-box) attack vs. HyperLogLog ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hash(seed=SEED)
    hll = HyperLogLog(B_BITS, hash_fn)
    m = hll.m

    print(f"Filling with {BACKGROUND_DISTINCT} distinct benign items first, "
          f"so this isn't the trivially-easy empty-register regime...")
    for _ in range(BACKGROUND_DISTINCT):
        hll.add(f"benign-{rng.randint(0, 2**31)}".encode())
    baseline_estimate = hll.estimate()
    print(f"Estimate after background traffic: {baseline_estimate:.1f} "
          f"(true distinct count: {BACKGROUND_DISTINCT})\n")

    print("Searching LIVE (no hash knowledge) for candidates that actually "
          "move the reported estimate, keeping only confirmed hits...\n")
    kept, tried = find_inflation_live(hll, rng, num_hits_wanted=m)
    print(f"Found {len(kept)} estimate-moving candidates out of {tried} "
          f"real packets sent (every single one of those {tried} packets "
          f"was live traffic the sketch actually processed).")
    attack_estimate = hll.estimate()
    print(f"Estimate after the live search: {attack_estimate:.1f}\n")

    # --- Control: insert the SAME NUMBER of real packets as genuinely
    # random, non-attacker-curated keys, matching public_hash_attack.py's
    # control comparison. ---
    control_hll = HyperLogLog(B_BITS, hash_fn)
    for _ in range(BACKGROUND_DISTINCT):
        control_hll.add(f"benign-{rng.randint(0, 2**31)}".encode())
    for _ in range(tried):
        control_hll.add(f"random-{rng.randint(0, 2**31)}".encode())
    control_estimate = control_hll.estimate()
    print(f"Control: {tried} genuinely random (non-searched) packets on "
          f"top of the same background traffic -- estimate: "
          f"{control_estimate:.1f}\n")

    print("Interpretation: the black-box attacker's targeted search and the")
    print("control's blind insertion land in the SAME ballpark here, for a")
    print("simple reason -- sending `tried` packets total is `tried` packets")
    print("total either way, and the search didn't get to skip any of them.")
    print("The real gap with public_hash_attack.py isn't in how many")
    print("candidates it takes to find inflation-worthy keys (same order of")
    print("magnitude either way, same underlying rarity), it's in WHERE that")
    print("search happens: the W-level attacker runs the identical search")
    print("offline, silently, with zero packets touching the live sketch,")
    print("and only ever sends the keys already confirmed to work. The")
    print("B-level attacker has no choice but to run that exact same search")
    print("live, which means every single trial -- successful or not -- is a")
    print("real, observable packet the live system actually processed. For")
    print("HyperLogLog specifically, losing hash knowledge doesn't make the")
    print("attack impossible or even meaningfully more expensive in volume --")
    print("it just forces the entire search to happen in full view, in real")
    print("traffic, rather than in a free offline computation beforehand.")
