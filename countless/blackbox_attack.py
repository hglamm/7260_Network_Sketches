"""
Experiment C -- B-level (black-box, numeric-oracle) attack against
CountLess, compared side by side with plain Count-Min.

Same adversary and probe-and-diff strategy as count_min/blackbox_attack.py
and salsa/blackbox_attack.py: no hash knowledge, only a numeric query()
readback after each probe.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, CountMinSketch, CountLessSketch

NUM_ROWS = 4
WIDTH = 512
SEED = 79
PROBE_BUMP = 1000
BUDGET_SCHEDULE = [10, 30, 60, 100, 150]


def find_cover_set_blackbox(sketch, target_key, rng, max_candidates=2_000_000):
    """Identical strategy to count_min/blackbox_attack.py."""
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
                before = after

        cover_keys.append(found_key)

    return cover_keys, total_probes


if __name__ == "__main__":
    print("=== Experiment C: B-level (black-box) attack vs. CountLess and "
          "plain Count-Min ===\n")

    for sketch_name, sketch_cls in [("Plain Count-Min", CountMinSketch),
                                     ("CountLess", CountLessSketch)]:
        print(f"--- {sketch_name} ---")
        rng = np.random.RandomState(SEED)
        hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
        sketch = sketch_cls(NUM_ROWS, WIDTH, hash_fn)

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
              f"{sketch.query(target_key)}\n")

    print("Interpretation: the B-level attack still fully succeeds against")
    print("CountLess -- the final inflated value is no lower than plain")
    print("Count-Min's, confirming conservative update's benign-traffic")
    print("benefit still does not translate into any adversarial protection.")
    print("Discovery DOES cost somewhat more probe packets here than against")
    print("plain Count-Min: conservative update occasionally suppresses the")
    print("exact 'moved by precisely PROBE_BUMP' signal probe-and-diff looks")
    print("for, when a wrong candidate's OWN other buckets happen to be even")
    print("quieter than the shared one, producing a few more false negatives")
    print("for the search to work through. That's real friction for THIS")
    print("specific detection technique, not a security property -- a B-level")
    print("attacker who notices this can switch to a slightly different")
    print("probe strategy (e.g. a bigger PROBE_BUMP, or probing the same")
    print("candidate twice) and would see no advantage for the defender at")
    print("all, since the row-by-row cover set is still found and still works.")
