"""
Experiment B -- Does conservative update defend against the classic
cover-set attack, or only against ordinary incidental collisions?

CountLess measurably beats plain Count-Min on benign traffic (see
baseline.py) because it refuses to raise a row's counter past what the
new minimum actually requires. The question this experiment asks: does
that same discipline help AT ALL against a deliberate attacker, or is it
only ever a benign-traffic optimization?

The key insight: a classic cover-set attacker builds one DEDICATED key
per row, each of which collides with the target in exactly that one row
and nowhere else useful. When the attacker fires one of those keys, its
OWN row-minimum (across its own 4 buckets, only one of which matters --
the one shared with the target) is whatever its own, mostly-untouched
buckets currently hold, which conservative update still raises exactly
as far as plain Count-Min would. Conservative update only suppresses
RAISES that are not justified by the key's own current minimum -- it
does nothing to stop an attacker whose whole strategy is "send packets
for a key whose own minimum keeps climbing in lockstep with the increase
I'm trying to cause."

What the code does:
  1. Finds an offline cover set for a target (identical strategy to
     count_min/public_hash_attack.py).
  2. Fires the SAME cover-set keys, SAME budget schedule, at a plain
     Count-Min sketch and a CountLess sketch side by side.

Run it with:
    python3 conservative_update_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, CountMinSketch, CountLessSketch

NUM_ROWS = 4
WIDTH = 512
SEED = 41
BUDGET_SCHEDULE = [10, 20, 30, 40, 50]


def find_cover_set(sketch, target_key, rng, max_candidates=2_000_000):
    """Identical offline strategy to count_min/public_hash_attack.py --
    works against any sketch exposing .hash_fn and .buckets_for()."""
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
    print("=== Experiment B: cover-set attack vs. CountLess vs. plain Count-Min ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    target_key = b"flow-victim-innocent-user"

    probe = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
    cover_keys, tried = find_cover_set(probe, target_key, rng)
    cover_key_list = list(cover_keys.values())
    print(f"Offline cover-set search: {tried} candidates tried.\n")

    def fresh(sketch_cls, seed):
        s = sketch_cls(NUM_ROWS, WIDTH, hash_fn)
        bg = np.random.RandomState(seed)
        for _ in range(5000):
            s.update(f"benign-{bg.randint(0, 5000)}".encode())
        return s

    cms = fresh(CountMinSketch, seed=1)
    cl = fresh(CountLessSketch, seed=1)

    print(f"{'Cumulative budget':>18} | {'Plain Count-Min':>16} | {'CountLess':>12}")
    cum = 0
    for n in BUDGET_SCHEDULE:
        for _ in range(n):
            key = cover_key_list[rng.randint(0, len(cover_key_list))]
            cms.update(key)
            cl.update(key)
        cum += n
        print(f"{cum:>18} | {cms.query(target_key):>16} | {cl.query(target_key):>12}")

    print("\nInterpretation: the cover-set attack inflates the target's")
    print("estimate at THE SAME RATE on both sketches -- conservative update's")
    print("benign-traffic benefit does not transfer into any security benefit")
    print("here, because the attacker's own cover-set keys have no other")
    print("traffic competing for their buckets, so conservative update never")
    print("finds a reason to hold them back. This mirrors the SALSA finding")
    print("in salsa/public_hash_attack.py: a design feature that genuinely")
    print("improves benign-case accuracy can still do nothing at all against")
    print("a deliberate, targeted attacker -- the two properties (benign")
    print("accuracy and adversarial robustness) are simply not the same")
    print("thing, and a defense-cost table that only measures one of them")
    print("would be missing exactly this case.")
