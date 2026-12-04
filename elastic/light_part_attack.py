"""
Experiment B -- Does the classic Count-Min cover-set attack still work
once a flow has fallen through to Elastic Sketch's light part?

The light part IS a plain Count-Min sketch, so once a flow is not
resident in the heavy part (because it's small, or because it was
evicted -- see heavy_part_eviction_attack.py), it should be just as
vulnerable to the offline cover-set attack as plain Count-Min is.

What the code does:
  1. Picks a target flow that's deliberately kept OUT of the heavy part
     (too small to ever win a slot), so it is guaranteed to live in the
     light part the whole time -- isolating "how does the light part
     alone hold up" from "did the attack also have to fight for a heavy
     slot."
  2. Finds an offline cover set for that target (identical strategy to
     count_min/public_hash_attack.py).
  3. Fires an increasing budget of cover-set packets and tracks the
     target's reported estimate, exactly like the Count-Min experiment.

Run it with:
    python3 light_part_attack.py
"""

import numpy as np
from harness import (
    make_crc32_hashes, make_single_crc32_hash, CountMinSketch, ElasticSketch,
)

LIGHT_ROWS = 4
LIGHT_WIDTH = 2048
HEAVY_SLOTS = 512
SEED = 11
BUDGET_SCHEDULE = [10, 20, 30, 40, 50]


def find_cover_set(sketch, target_key, rng, max_candidates=2_000_000):
    """Identical offline strategy to count_min/public_hash_attack.py,
    applied to the light part's hash_fn (the sketch's own .light.hash_fn)."""
    target_buckets = sketch.light.buckets_for(target_key)
    needed_rows = set(row for row, col in target_buckets)
    bucket_for_row = dict(target_buckets)

    cover_keys = {}
    tried = 0
    while needed_rows and tried < max_candidates:
        tried += 1
        candidate = f"cover-{rng.randint(0, 2**31)}".encode()
        for row in list(needed_rows):
            if sketch.light.hash_fn(candidate, row) == bucket_for_row[row]:
                cover_keys[row] = candidate
                needed_rows.discard(row)

    if needed_rows:
        raise RuntimeError(f"Could not cover rows {needed_rows}")
    return cover_keys, tried


if __name__ == "__main__":
    print("=== Experiment B: cover-set attack against Elastic Sketch's light part ===\n")

    rng = np.random.RandomState(SEED)
    heavy_hash, _ = make_single_crc32_hash(seed=SEED)
    light_hash, _ = make_crc32_hashes(LIGHT_ROWS, LIGHT_WIDTH, seed=SEED + 100)
    elastic = ElasticSketch(HEAVY_SLOTS, LIGHT_ROWS, LIGHT_WIDTH,
                             heavy_hash, light_hash)

    # Saturate EVERY heavy-part slot with a high-count filler flow first.
    # This matters for isolating the light part: if a slot were left empty,
    # the very first cover-set packet to land there would simply become
    # resident (claim the empty slot outright) instead of challenging an
    # occupant and falling through to the light part like a real "loses
    # the heavy part" flow does. With all slots full and heavily defended,
    # the target and every cover-set key are guaranteed to challenge and
    # lose, landing in the light part every time -- the scenario this
    # experiment is actually testing.
    filler_rng = np.random.RandomState(999)
    found_for_slot = [False] * HEAVY_SLOTS
    remaining = HEAVY_SLOTS
    tries = 0
    while remaining > 0:
        tries += 1
        candidate = f"filler-{filler_rng.randint(0, 2**31)}".encode()
        slot = heavy_hash(candidate, HEAVY_SLOTS)
        if not found_for_slot[slot]:
            elastic.update(candidate, count=100_000)
            found_for_slot[slot] = True
            remaining -= 1
    print(f"Saturated all {HEAVY_SLOTS} heavy slots ({tries} candidates tried).")
    bg = np.random.RandomState(1)
    for _ in range(5000):
        elastic.update(f"benign-{bg.randint(0, 5000)}".encode())

    target_key = b"flow-victim-innocent-user"
    elastic.update(target_key, count=1)
    print(f"Target resident in heavy part? {elastic.is_resident(target_key)} "
          f"(should be False)")
    print(f"Target's estimate before attack: {elastic.query(target_key)}\n")

    cover_keys, tried = find_cover_set(elastic, target_key, rng)
    cover_key_list = list(cover_keys.values())
    print(f"Offline cover-set search against the light part: {tried} "
          f"candidates tried.\n")

    print(f"{'Cumulative budget':>18} | {'Target estimate':>16}")
    cum = 0
    for n in BUDGET_SCHEDULE:
        for _ in range(n):
            key = cover_key_list[rng.randint(0, len(cover_key_list))]
            elastic.update(key)
        cum += n
        print(f"{cum:>18} | {elastic.query(target_key):>16}")

    print(f"\nTarget resident in heavy part after attack? "
          f"{elastic.is_resident(target_key)} (should still be False -- the")
    print("cover-set keys only ever touch the light part's hash buckets, "
          "never the heavy part's.)")
    print("\nInterpretation: a flow that never earns a heavy-part slot gets no")
    print("protection at all from Elastic Sketch's extra machinery -- it is")
    print("exactly as exposed to the classic offline cover-set attack as it")
    print("would be under plain Count-Min, because the light part IS plain")
    print("Count-Min. Elastic Sketch's security story, such as it is, rests")
    print("entirely on being resident in the heavy part; see")
    print("heavy_part_eviction_attack.py for what happens when an attacker")
    print("targets that residency directly.")
