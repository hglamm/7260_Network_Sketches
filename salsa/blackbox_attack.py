"""
Experiment D -- B-level (black-box, numeric-oracle) attacker against
SALSA-CMS, compared side by side with plain Count-Min.

This is the same adversary as count_min/blackbox_attack.py: no hash
knowledge at all, restricted to inserting packets and reading back the
sketch's EXACT numeric estimate after each one. The attacker uses
"probe-and-diff": bump a candidate by a large, distinctive amount and
check whether the target's reported estimate moved by exactly that
amount, which reveals a collision in whichever row is CURRENTLY setting
the minimum (the "binding" row), without ever looking at a hash
function.

Because SALSA's pre-merge layout is bucket-for-bucket identical to plain
Count-Min, the search mechanics are unchanged -- the only question is
whether merging (which SALSA might trigger from the probe bumps
themselves, since PROBE_BUMP is large) makes the live attacker's job
easier, harder, or no different.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_keyed_hashes, CountMinSketch, SalsaCMS

NUM_ROWS = 4
WIDTH = 512          # reduced from 2048, same tradeoff as count_min's blackbox
                     # attack, to keep the probe-and-diff search's runtime sane
OVERFLOW_THRESHOLD = 50
PROBE_BUMP = 1000
SEED = 61
BUDGET_SCHEDULE = [10, 30, 60, 100, 150]


def find_cover_set_blackbox(sketch, target_key, rng, max_candidates=2_000_000):
    """Numeric-oracle probe-and-diff cover-set search -- identical
    strategy to count_min/blackbox_attack.py, generalized to any sketch
    exposing only update()/query() (no hash_fn access)."""
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        before = sketch.query(target_key)
        found_key = None
        candidates_tried = 0

        while found_key is None:
            candidates_tried += 1
            total_probes += 1
            if candidates_tried > max_candidates:
                raise RuntimeError(f"Gave up on row {row_num}.")
            candidate = f"bb-cover-{rng.randint(0, 2**31)}".encode()
            sketch.update(candidate, count=PROBE_BUMP)
            after = sketch.query(target_key)
            if after == before + PROBE_BUMP:
                found_key = candidate
            else:
                before = after  # incidental cross-row noise may have moved
                                 # the baseline; track it so later diffs
                                 # stay correct, exactly as in count_min's
                                 # blackbox_attack.py

        cover_keys.append(found_key)

    return cover_keys, total_probes


if __name__ == "__main__":
    print("=== Experiment D: B-level (black-box) attack vs. SALSA-CMS and "
          "plain Count-Min ===\n")

    for sketch_name, sketch_cls in [("Plain Count-Min", CountMinSketch),
                                     ("SALSA-CMS", SalsaCMS)]:
        print(f"--- {sketch_name} ---")
        rng = np.random.RandomState(SEED)
        hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
        if sketch_cls is SalsaCMS:
            sketch = sketch_cls(NUM_ROWS, WIDTH, hash_fn,
                                 overflow_threshold=OVERFLOW_THRESHOLD)
        else:
            sketch = sketch_cls(NUM_ROWS, WIDTH, hash_fn)

        # Benign background traffic FIRST, so the target's 4 bucket values
        # start out realistically different from each other (a unique
        # "currently binding" row) rather than all tied at 0 -- without
        # this, probe-and-diff has no well-defined minimum to detect
        # moving, the same reason count_min/blackbox_attack.py seeds
        # background traffic before attacking.
        bg = np.random.RandomState(1)
        for _ in range(5000):
            sketch.update(f"benign-{bg.randint(0, 5000)}".encode())

        target_key = b"flow-victim-innocent-user"
        sketch.update(target_key, count=1)
        print(f"  Target's query value before discovery: "
              f"{sketch.query(target_key)}")

        cover_keys, total_probes = find_cover_set_blackbox(sketch, target_key, rng)
        print(f"  Discovery cost: {total_probes} total probe packets")
        print(f"  Target's query value right after discovery: "
              f"{sketch.query(target_key)}")

        cum = 0
        for n in BUDGET_SCHEDULE:
            for _ in range(n):
                key = cover_keys[rng.randint(0, len(cover_keys))]
                sketch.update(key)
            cum += n
        print(f"  Target's query value after {cum} further budget packets: "
              f"{sketch.query(target_key)}")
        if sketch_cls is SalsaCMS:
            print(f"  Merge fraction at the end: {sketch.merge_fraction():.4f}")
        print()

    print("Interpretation: the B-level attacker's probe-and-diff search cares")
    print("only about whether the target's reported ESTIMATE moves by the")
    print("exact probe amount -- it never needs to know whether a bucket is")
    print("merged or not, so the search mechanics transfer to SALSA-CMS")
    print("completely unchanged from plain Count-Min. Any difference in final")
    print("numbers comes from whether the large PROBE_BUMP values themselves")
    print("happened to trigger merges along the way, not from any extra")
    print("resistance SALSA's design offers -- the same 'attack transfers")
    print("largely unchanged' finding as the W-level attack in")
    print("public_hash_attack.py, now confirmed for the B-level attacker too.")
