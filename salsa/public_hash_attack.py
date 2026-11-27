"""
Experiment B -- Does the Count-Min cover-set attack transfer to SALSA-CMS?

SALSA-CMS uses the exact same hash functions and the exact same bucket
layout as plain Count-Min before any merging happens. So the offline
cover-set search from count_min/public_hash_attack.py should find the same
kind of cover set here -- the interesting question is what happens when
you FIRE it: does merging make the attack more effective (because merged
buckets are "bigger targets", being shared by two original buckets), less
effective (because a shared counter dilutes an attacker's inflation across
more legitimate traffic), or basically unchanged?

What the code does:
  1. Reuses the same offline cover-set search strategy as Count-Min's
     Experiment B (duplicated here so this folder is self-contained).
  2. Builds a SALSA-CMS and a plain Count-Min sketch, SAME hash function,
     SAME benign background traffic, SAME attack budget.
  3. Fires the same cover-set keys at both and compares the target's
     estimate growth side by side.

Run it with:
    python3 public_hash_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, CountMinSketch, SalsaCMS

NUM_ROWS = 4
WIDTH = 2048
SEED = 7
OVERFLOW_THRESHOLD = 50
BUDGET_SCHEDULE = [10, 20, 30, 40, 50]


def find_cover_set(sketch, target_key, rng, max_candidates=2_000_000):
    """Identical strategy to count_min/public_hash_attack.py's
    find_cover_set -- works against ANY sketch with .hash_fn and
    .buckets_for(), which both CountMinSketch and SalsaCMS provide."""
    target_buckets = sketch.buckets_for(target_key)
    needed_rows = set(row for row, col in target_buckets)
    bucket_for_row = dict(target_buckets)

    cover_keys = {}
    tried = 0
    while needed_rows and tried < max_candidates:
        tried += 1
        candidate = f"cover-{rng.randint(0, 2**31)}".encode()
        for row in list(needed_rows):
            if sketch.hash_fn(candidate, row) == bucket_for_row[row]:
                cover_keys[row] = candidate
                needed_rows.discard(row)

    if needed_rows:
        raise RuntimeError(f"Could not cover rows {needed_rows}")
    return cover_keys, tried


if __name__ == "__main__":
    print("=== Experiment B: Count-Min cover-set attack vs. SALSA-CMS ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    target_key = b"flow-victim-innocent-user"

    # Offline cover-set search (against the shared bucket layout -- valid
    # for both sketch types before any merging has happened).
    probe_cms = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
    cover_keys, tried = find_cover_set(probe_cms, target_key, rng)
    cover_key_list = list(cover_keys.values())
    print(f"Offline cover-set search: {tried} candidates tried.\n")

    # Build both sketches with identical benign background traffic.
    def fresh_cms(seed):
        s = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
        bg = np.random.RandomState(seed)
        for _ in range(5000):
            s.update(f"benign-{bg.randint(0, 5000)}".encode())
        return s

    def fresh_salsa(seed):
        s = SalsaCMS(NUM_ROWS, WIDTH, hash_fn, overflow_threshold=OVERFLOW_THRESHOLD)
        bg = np.random.RandomState(seed)
        for _ in range(5000):
            s.update(f"benign-{bg.randint(0, 5000)}".encode())
        return s

    cms = fresh_cms(seed=1)
    salsa = fresh_salsa(seed=1)

    print(f"{'Cumulative budget':>18} | {'Plain Count-Min':>16} | {'SALSA-CMS':>12}")
    cum = 0
    for n in BUDGET_SCHEDULE:
        for _ in range(n):
            key = cover_key_list[rng.randint(0, len(cover_key_list))]
            cms.update(key)
            salsa.update(key)
        cum += n
        print(f"{cum:>18} | {cms.query(target_key):>16} | {salsa.query(target_key):>12}")

    print(f"\nFinal merge fraction on the attacked SALSA sketch: "
          f"{salsa.merge_fraction():.4f}")
    print("\nInterpretation: if SALSA-CMS's numbers track plain Count-Min's")
    print("closely, the attack transfers unchanged -- SALSA's merging isn't")
    print("protecting anything here because this attack budget never")
    print("triggers merges on the LOW-traffic buckets it's using, so SALSA")
    print("is just behaving like plain Count-Min for this attack. That is")
    print("itself a useful finding: a defense's claimed benefit (a merge")
    print("event changing the layout) only kicks in once traffic actually")
    print("crosses the overflow threshold -- a targeted low-and-slow attack")
    print("may never trigger it. See merge_exploit_attack.py for what")
    print("happens when the attacker deliberately forces a merge instead.")