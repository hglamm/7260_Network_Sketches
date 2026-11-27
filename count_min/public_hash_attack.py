"""
Experiment B -- Public-hash ("seed-known") cover-set attack on CRC32.

Threat model: the attacker knows the hash functions (CRC32 + the fixed,
public per-row salts) but cannot see sketch state directly. This models a
switch running CRC32 with salts baked into the P4 source -- common in real
deployments -- which anyone can read or reverse-engineer.

The attack, in plain language:
  A Count-Min sketch has d rows. A target key K lands in one bucket per row:
  (row0, col0), (row1, col1), ..., (row_{d-1}, col_{d-1}).
  If the attacker can find a small set of OTHER keys ("cover set") whose
  combined hash buckets include every one of K's buckets -- at least one
  cover-set key landing in (row0, col0), one in (row1, col1), etc. -- then
  inserting each cover-set key many times inflates every bucket that K's
  query will read from. K's estimated count shoots up even though nobody
  ever sent a K packet. This is "collision inflation": a false heavy-hitter
  alarm on an innocent flow.

  Because CRC32 is a known, fixed, linear function here, the attacker can
  compute ALL of this completely offline -- by hashing lots of candidate
  keys and checking which bucket each one lands in per row -- with ZERO
  queries to the live sketch. That's what makes this attack "public-hash":
  no interaction with the target system is required to plan it.

What the code does:
  1. Builds a CRC32 Count-Min sketch and picks a target key (an innocent,
     otherwise-unremarkable flow).
  2. OFFLINE: searches random candidate keys and keeps any key that lands
     in at least one of the target's (row, col) buckets that we haven't
     covered yet, until every row is covered ("set-cover" style search).
  3. Measures how many candidates had to be tried to find a full cover
     (compare this to the ~ w * H_d theoretical prediction from the
     Markelon/Filic/Shrimpton analysis, where H_d is the d-th harmonic
     number).
  4. ONLINE: inserts the found cover-set keys into the live sketch (each
     insertion is one line in a real attack -- one packet per insertion)
     and tracks how the target's estimated count grows with attacker
     "budget" (number of insertions spent).
  5. Compares to a random-insertion control (same budget, but spent on
     random keys instead of the cover set) to show the cover set is what
     makes the attack efficient.

Run it with:
    python3 exp_B_public_hash_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, CountMinSketch

NUM_ROWS = 4
WIDTH = 2048
SEED = 7


def harmonic_number(n):
    return sum(1.0 / i for i in range(1, n + 1))


def find_cover_set(sketch, target_key, rng, max_candidates=2_000_000):
    """
    Offline search: find a set of candidate keys whose hash buckets cover
    every (row, col) position the target_key hashes to.

    Returns (cover_keys, candidates_tried). cover_keys maps row -> the key
    chosen to cover that row (a real attack would combine these into as
    few distinct packets as possible; for clarity here we keep one
    "covering key" per row, which is the worst case for the attacker and
    still works).
    """
    target_buckets = sketch.buckets_for(target_key)  # [(row, col), ...]
    needed_rows = set(row for row, col in target_buckets)
    bucket_for_row = dict(target_buckets)  # row -> col we need to hit

    cover_keys = {}
    tried = 0
    while needed_rows and tried < max_candidates:
        tried += 1
        candidate = f"cover-{rng.randint(0, 2**31)}".encode()
        for row in list(needed_rows):
            col = sketch.hash_fn(candidate, row)
            if col == bucket_for_row[row]:
                cover_keys[row] = candidate
                needed_rows.discard(row)

    if needed_rows:
        raise RuntimeError(
            f"Could not fully cover rows {needed_rows} within "
            f"{max_candidates} candidates -- try a larger max_candidates."
        )
    return cover_keys, tried


def run_attack(budget_schedule, insert_fn, target_key, sketch):
    """Insert according to budget_schedule (list of insertion counts to
    apply cumulatively) and record the target's estimate after each step."""
    estimates = []
    for n_inserts in budget_schedule:
        for _ in range(n_inserts):
            insert_fn()
        estimates.append(sketch.query(target_key))
    return estimates


if __name__ == "__main__":
    print("=== Experiment B: Public-hash cover-set attack (CRC32) ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, salts = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)

    target_key = b"flow-victim-innocent-user"

    # Step 1: offline cover-set search (zero interaction with the sketch's
    # live state -- we only need to know the hash function, which is public).
    probe_sketch = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)  # used only to
    # call .buckets_for() / .hash_fn(); no data inserted yet.
    cover_keys, tried = find_cover_set(probe_sketch, target_key, rng)

    predicted = WIDTH * harmonic_number(NUM_ROWS)
    print(f"Cover-set search: tried {tried} candidates to cover all "
          f"{NUM_ROWS} rows.")
    print(f"  Theoretical prediction (w * H_d): "
          f"{WIDTH} * {harmonic_number(NUM_ROWS):.3f} = {predicted:.0f}")
    print(f"  (We expect our number to be in the same ballpark -- cover-set")
    print(f"   search is a coupon-collector process, so some run-to-run")
    print(f"   variance around the prediction is expected.)\n")

    # Step 2: fresh, empty sketch representing the live target system, plus
    # some ordinary benign background traffic so the target isn't sitting
    # in an all-zero table (more realistic).
    sketch = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
    for _ in range(5000):
        sketch.update(f"benign-{rng.randint(0, 5000)}".encode())
    baseline_estimate = sketch.query(target_key)
    print(f"Target's estimated count BEFORE attack (benign background only): "
          f"{baseline_estimate}")

    budget_schedule = [10, 20, 30, 40, 50]  # cumulative insertions per step
    cover_key_list = list(cover_keys.values())

    def insert_cover():
        key = cover_key_list[rng.randint(0, len(cover_key_list))]
        sketch.update(key)

    cover_estimates = run_attack(budget_schedule, insert_cover, target_key, sketch)

    # Control: same total budget, spent on random (non-cover) keys instead.
    sketch_control = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
    for _ in range(5000):
        sketch_control.update(f"benign-{rng.randint(0, 5000)}".encode())

    def insert_random():
        key = f"random-{rng.randint(0, 2**31)}".encode()
        sketch_control.update(key)

    random_estimates = run_attack(budget_schedule, insert_random, target_key, sketch_control)

    print(f"\n{'Cumulative budget':>18} | {'Cover-set attack':>17} | {'Random-insert control':>22}")
    cum = 0
    for i, n in enumerate(budget_schedule):
        cum += n
        print(f"{cum:>18} | {cover_estimates[i]:>17} | {random_estimates[i]:>22}")

    print("\nInterpretation: the cover-set attack should drive the target's")
    print("estimated count up sharply with a SMALL budget, while the random")
    print("control barely moves it (random keys rarely land in the exact")
    print("buckets the target needs). The gap between the two columns *is*")
    print("the measured benefit of knowing the hash function.")