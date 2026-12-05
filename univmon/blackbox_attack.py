"""
Experiment C -- B-level (black-box, numeric-oracle) attack against
UnivMon's per-key FREQUENCY query (not the distinct-count query --
see the note at the bottom of this file, and hyperloglog/blackbox_
attack.py + semi_adaptive_attack.py, for why that query is a genuinely
different story).

level_rescaling_attack.py's W-level attacker exploits the DISTINCT-COUNT
query's 2^level rescale. But UnivMon's other query -- query(key), "how
much traffic has this exact key sent" -- is answered directly from an
ordinary Count-Min sketch at whichever single pyramid level the key's
hash happens to assign it to. That means the standard "probe-and-diff"
cover-set search used against plain Count-Min throughout this project
(see count_min/blackbox_attack.py) applies here too, with one added
wrinkle: a candidate key only has ANY chance of colliding with the
target if it ALSO happens to land on the target's SAME pyramid level
first (checked by the hash, not by the attacker, who has no hash
knowledge and can't aim for a particular level). Since level L is
reached by only a ~2^-L fraction of keys, the row-cover-set search here
costs roughly 2^level(target) times as many candidates as it would
against plain Count-Min -- the level pyramid adds its OWN tax on top of
the usual per-row search, on top of ordinary hash collisions, purely
from needing to also land on the right level by chance.

This experiment deliberately targets a key at a SHALLOW level (level 0,
reached by about half of all keys) to keep the demo's cost reasonable;
the interpretation explains how the cost would compound at deeper
levels.

What the code does:
  1. Sends realistic background traffic, then finds (for ground-truth
     display only -- not used by the attack search itself) a target key
     that happens to land at level 0.
  2. Runs the standard probe-and-diff row search against query(target).
  3. Demonstrates inflating the found cover set.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import (
    make_single_crc32_hash, make_row_hashes, UnivMon,
)

MAX_LEVEL = 6
NUM_ROWS, WIDTH = 4, 512
SEED = 67
PROBE_BUMP = 1000
BUDGET_SCHEDULE = [10, 30, 60, 100, 150]


def find_cover_set_blackbox(univ, target_key, rng, max_candidates=2_000_000):
    cover_keys = []
    total_probes = 0

    for row_num in range(NUM_ROWS):
        before = univ.query(target_key)
        found_key = None
        candidates_tried = 0

        while found_key is None:
            candidates_tried += 1
            if candidates_tried > max_candidates:
                raise RuntimeError(f"Gave up on row {row_num}.")
            candidate = f"bb-cover-{rng.randint(0, 2**31)}".encode()
            univ.update(candidate, count=PROBE_BUMP)
            total_probes += 1
            after = univ.query(target_key)
            if after == before + PROBE_BUMP:
                found_key = candidate
            else:
                before = after

        cover_keys.append(found_key)
        print(f"  row {row_num}: collision found after {candidates_tried} "
              f"candidates tried")

    return cover_keys, total_probes


if __name__ == "__main__":
    print("=== Experiment C: B-level (black-box) attack vs. UnivMon's "
          "per-key frequency query ===\n")

    rng = np.random.RandomState(SEED)
    level_hash, _ = make_single_crc32_hash(seed=SEED)
    row_hash, _ = make_row_hashes(NUM_ROWS, WIDTH, seed=SEED + 100)
    univ = UnivMon(MAX_LEVEL, level_hash, row_hash, NUM_ROWS, WIDTH)

    bg = np.random.RandomState(1)
    for _ in range(5000):
        univ.update(f"benign-{bg.randint(0, 5000)}".encode())

    # Setup only (ground truth, not part of the attack's own search): find
    # a target key that happens to land at the shallow level 0.
    target_key = None
    probe = 0
    while target_key is None:
        candidate = f"flow-victim-{probe}".encode()
        if univ.level_of(candidate) == 0:
            target_key = candidate
        probe += 1
    univ.update(target_key, count=1)
    print(f"Target key lands at pyramid level {univ.level_of(target_key)} "
          f"(the shallow, common case -- about half of all keys land "
          f"here)")
    print(f"Target's query value before discovery: {univ.query(target_key)}\n")

    cover_keys, total_probes = find_cover_set_blackbox(univ, target_key, rng)
    print(f"\nDiscovery cost: {total_probes} total probe packets sent")
    print(f"Target's query value right after discovery: "
          f"{univ.query(target_key)}\n")

    cum = 0
    for n in BUDGET_SCHEDULE:
        for _ in range(n):
            key = cover_keys[rng.randint(0, len(cover_keys))]
            univ.update(key)
        cum += n
    print(f"Target's query value after {cum} further budget rounds: "
          f"{univ.query(target_key)}\n")

    print("Interpretation: the per-key frequency query is just an ordinary")
    print("Count-Min sketch underneath, so the same probe-and-diff attack")
    print("that breaks plain Count-Min breaks it here too, in the same")
    print("number of per-row candidates once a candidate happens to land at")
    print("the target's level. Since this target sits at the common,")
    print("shallow level 0, that 'once' happens about half the time, so")
    print("discovery cost is close to plain Count-Min's. A target whose")
    print("traffic happened to hash to a DEEPER level would cost roughly")
    print("2^level times more candidates to even START the per-row search,")
    print("since a candidate first has to land on that same rare level by")
    print("chance before it can possibly collide in a row there -- the")
    print("pyramid structure adds its own multiplicative tax on top of the")
    print("usual row-cover-set cost, purely as a side effect of partitioning")
    print("traffic by level, with no extra benefit to the defender (the")
    print("attack still fully succeeds once that tax is paid).\n")

    print("Note on the OTHER query, distinct_estimate(): that query is a")
    print("population-level cardinality metric, structurally identical to")
    print("HyperLogLog's -- and it shows the exact same 'collapse toward")
    print("brute force' finding under B/S-level adversaries that")
    print("hyperloglog/blackbox_attack.py and hyperloglog/semi_adaptive_")
    print("attack.py demonstrate directly: without hash knowledge, an")
    print("attacker cannot aim a candidate at a specific deep level the way")
    print("level_rescaling_attack.py's W-level attacker does, and is left")
    print("with no better option than flooding real distinct keys -- which")
    print("is indistinguishable from, and no more effective than, an")
    print("ordinary traffic surge of the same size. See those two scripts")
    print("for the full, directly transferable demonstration rather than")
    print("repeating it here.")
