"""
Experiment D -- S-level (semi-adaptive, one-bit-oracle) erasure attack
against HashPipe.

A one-bit oracle here is even more clearly just "has the target been
erased yet, yes or no" -- for example, a simulated monitoring alarm that
fires once a previously-tracked flow silently drops out of the top-N
dashboard (query() reads 0). This is the SAME blind-flood strategy as
blackbox_attack.py, because that script's numeric oracle never actually
used any information beyond that same yes/no signal either (a partial
eviction that only moves the target one stage down leaves the numeric
value unchanged, so the "extra" precision a numeric readback could in
principle offer was never actually usable here).

What the code does:
  1. Gives the target steady, real traffic so it earns and holds a
     stage-0 slot.
  2. Floods batches of distinct, overwhelming-count random candidates,
     checking the one-bit "has it been erased" alarm after each batch.
  3. Reports the total packets needed for a full erasure.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_stage_hashes, HashPipe

NUM_STAGES = 4
WIDTH = 512
SEED = 103
TARGET_VOLUME = 200
OVERWHELMING_COUNT = 10_000
BATCH_SIZE = 500
MAX_BATCHES = 200


def alarm_erased(hp, target_key) -> bool:
    """The one bit available to an S-level attacker here: has the target
    fallen out of the structure entirely?"""
    return not hp.is_tracked(target_key)


if __name__ == "__main__":
    print("=== Experiment D: S-level (one-bit-oracle) erasure attack vs. "
          "HashPipe ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_stage_hashes(NUM_STAGES, seed=SEED)
    hp = HashPipe(NUM_STAGES, WIDTH, hash_fn)

    target_key = b"flow-victim-innocent-user"
    hp.update(target_key, count=TARGET_VOLUME)
    print(f"Target's own traffic: {TARGET_VOLUME} packets' worth of volume")
    print(f"Erased-alarm tripped? {alarm_erased(hp, target_key)} "
          f"(should be False)\n")

    total_packets = 0
    erased = False
    for batch in range(1, MAX_BATCHES + 1):
        for _ in range(BATCH_SIZE):
            candidate = f"s-flood-{rng.randint(0, 2**31)}-{batch}-{_}".encode()
            hp.update(candidate, count=OVERWHELMING_COUNT)
            total_packets += 1
        if alarm_erased(hp, target_key):
            erased = True
            print(f"Erased-alarm tripped after {batch} batches "
                  f"({total_packets} total flood packets).")
            break

    if not erased:
        print(f"Not erased within {total_packets} flood packets -- try a "
              f"larger MAX_BATCHES.")

    print(f"\nTarget's query answer now: {hp.query(target_key)}\n")

    print("Interpretation: the one-bit attacker needs essentially the SAME")
    print("blind-coverage strategy and the SAME packet cost as the numeric-")
    print("oracle attacker in blackbox_attack.py -- for HashPipe's erasure")
    print("goal, a full numeric readback never actually carried more useful")
    print("information than a single yes/no bit, because an eviction that")
    print("only relocates the target (rather than erasing it outright)")
    print("changes nothing either oracle can observe. This is the opposite")
    print("of count_min's story, where the B-level and S-level attackers")
    print("need meaningfully different strategies and costs -- here, both")
    print("adversary levels collapse to the same blind flood, and only the")
    print("W-level attacker's hash knowledge actually changes the picture.")
