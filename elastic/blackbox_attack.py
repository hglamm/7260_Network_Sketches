"""
Experiment D -- B-level (black-box, numeric-oracle) attack against
Elastic Sketch's light part.

Same adversary as count_min/blackbox_attack.py: no hash knowledge,
restricted to inserting packets and reading back the sketch's exact
numeric query() result. As in light_part_attack.py, every heavy-part
slot is saturated with a high-count filler first, so the target (and
every candidate the attacker tries) is guaranteed to challenge and lose
in the heavy part, falling straight through to the light part every
time -- which is exactly where this experiment wants to test, since the
light part IS a plain Count-Min sketch underneath.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_single_crc32_hash, ElasticSketch

LIGHT_ROWS = 4
LIGHT_WIDTH = 512     # reduced for a feasible probe-and-diff runtime
HEAVY_SLOTS = 512
SEED = 71
PROBE_BUMP = 1000
BUDGET_SCHEDULE = [10, 30, 60, 100, 150]


def find_cover_set_blackbox(elastic, target_key, rng, max_candidates=2_000_000):
    """Identical strategy to count_min/blackbox_attack.py, but every
    candidate and the target itself always challenge-and-lose in the
    (pre-saturated) heavy part, landing in the light part every time."""
    cover_keys = []
    total_probes = 0

    for row_num in range(LIGHT_ROWS):
        before = elastic.query(target_key)
        found_key = None
        candidates_tried = 0

        while found_key is None:
            candidates_tried += 1
            total_probes += 1
            if candidates_tried > max_candidates:
                raise RuntimeError(f"Gave up on row {row_num}.")
            candidate = f"bb-cover-{rng.randint(0, 2**31)}".encode()
            elastic.update(candidate, count=PROBE_BUMP)
            after = elastic.query(target_key)
            if after == before + PROBE_BUMP:
                found_key = candidate
            else:
                before = after

        cover_keys.append(found_key)

    return cover_keys, total_probes


if __name__ == "__main__":
    print("=== Experiment D: B-level (black-box) attack vs. Elastic "
          "Sketch's light part ===\n")

    rng = np.random.RandomState(SEED)
    heavy_hash, _ = make_single_crc32_hash(seed=SEED)
    light_hash, _ = make_crc32_hashes(LIGHT_ROWS, LIGHT_WIDTH, seed=SEED + 100)
    elastic = ElasticSketch(HEAVY_SLOTS, LIGHT_ROWS, LIGHT_WIDTH,
                             heavy_hash, light_hash)

    print("Saturating every heavy-part slot (same reason as "
          "light_part_attack.py: so the target and every candidate always "
          "fall through to the light part)...")
    filler_rng = np.random.RandomState(999)
    found_for_slot = [False] * HEAVY_SLOTS
    remaining = HEAVY_SLOTS
    while remaining > 0:
        candidate = f"filler-{filler_rng.randint(0, 2**31)}".encode()
        slot = heavy_hash(candidate, HEAVY_SLOTS)
        if not found_for_slot[slot]:
            elastic.update(candidate, count=100_000)
            found_for_slot[slot] = True
            remaining -= 1

    bg = np.random.RandomState(1)
    for _ in range(5000):
        elastic.update(f"benign-{bg.randint(0, 5000)}".encode())

    target_key = b"flow-victim-innocent-user"
    elastic.update(target_key, count=1)
    print(f"Target resident in heavy part? {elastic.is_resident(target_key)} "
          f"(should be False)")
    print(f"Target's query value before discovery: {elastic.query(target_key)}\n")

    cover_keys, total_probes = find_cover_set_blackbox(elastic, target_key, rng)
    print(f"Discovery cost: {total_probes} total probe packets")
    print(f"Target's query value right after discovery: "
          f"{elastic.query(target_key)}\n")

    cum = 0
    for n in BUDGET_SCHEDULE:
        for _ in range(n):
            key = cover_keys[rng.randint(0, len(cover_keys))]
            elastic.update(key)
        cum += n
    print(f"Target's query value after {cum} further budget packets: "
          f"{elastic.query(target_key)}")
    print(f"Target resident in heavy part at the end? "
          f"{elastic.is_resident(target_key)} (should still be False)\n")

    print("Interpretation: a flow that never earns a heavy-part slot is just")
    print("as exposed to a numeric-oracle attacker as it is to the offline")
    print("W-level attacker in light_part_attack.py -- Elastic Sketch's")
    print("extra machinery (the heavy part) offers this flow no protection")
    print("at any adversary level, because none of it ever engages for a")
    print("flow that isn't big enough to win a slot in the first place.")
