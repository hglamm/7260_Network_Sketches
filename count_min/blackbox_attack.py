"""
Experiment C -- Black-box adaptive attack against a KEYED (private) hash.

Threat model: the hash functions use a secret key the attacker does NOT
know (Experiment D's defense). The attacker cannot compute buckets offline
like in Experiment B. All they can do is interact with the live system:
insert packets, and observe the sketch's output (e.g. the heavy-hitter
estimate it reports for a flow, via some monitoring API or side channel).
This is the "fully adaptive, black-box" level in the adversary vocabulary
your teammate's notes define.

The key idea (probe-and-diff): Count-Min's query returns the MINIMUM
counter across its d rows. That minimum is controlled by whichever row's
counter happens to be lowest right now -- call it the "binding row". The
attacker can test "does candidate C land in the target's bucket in the
*binding* row?" without knowing any hash function at all:
    1. Record the target's current estimate: baseline = query(target).
    2. Insert the candidate ONCE with a large, distinctive bump (e.g. +1000).
    3. Query the target again: new_estimate.
    4. If new_estimate - baseline == 1000 (the exact bump), the candidate's
       insert must have landed in the row that was setting the minimum --
       i.e., it collided with the target in that row's bucket.
       If the estimate didn't move, it didn't collide in the binding row
       (it may still collide in some other, currently non-binding row --
       that's fine, we'll find it later).
  Once the attacker finds a key that collides in the current binding row,
  they inflate that bucket hard, which typically makes a DIFFERENT row
  become the new binding row (since the old one is now much higher than
  the others). Repeating this process once per row eventually produces a
  full cover set -- found entirely through interaction, with no knowledge
  of the hash function at all.

This is strictly harder than Experiment B's offline search: every probe is
a real packet the attacker has to send (it can't be "tried and discarded"
for free), and it can take many tries per row (expected ~w tries per row,
since a random candidate has a 1/w chance of landing in any specific
bucket).

What the code does:
  1. Runs the probe-and-diff search against a KEYED sketch to find a cover
     set purely through insert+query interaction.
  2. Reports how many probe packets it took (the attacker's real cost,
     unlike experiment B where failed offline guesses were free).
  3. Runs the same budget-vs-estimate curve as Experiment B, so the two are
     directly comparable.

Run it with:
    python3 exp_C_blackbox_attack.py

Note: this experiment can take 10-60 seconds because every "guess" is a
real hash computation against a counter array of width WIDTH, and each row
needs on the order of WIDTH guesses to land in the exact right bucket by
chance.
"""

import time
import numpy as np
from harness import make_keyed_hashes, CountMinSketch

NUM_ROWS = 4
WIDTH = 512   # smaller than Experiment B's 2048 -- a black-box search is
              # much more expensive per bucket found, so we shrink the
              # table to keep runtime reasonable while keeping the same
              # qualitative behavior. (Try bumping this up once you've
              # confirmed it works, to see cost scale with width.)
SEED = 11
PROBE_BUMP = 1000
MAX_PROBES_PER_ROW = 50_000


def find_cover_set_blackbox(sketch, target_key, rng):
    """
    Find a cover set using ONLY sketch.update() and sketch.query() -- never
    sketch.hash_fn() directly. This is the point: the attacker in this
    experiment has no hash-function knowledge at all, only interaction.
    """
    cover_keys = []
    total_probes = 0

    for row_num in range(sketch.d):
        baseline = sketch.query(target_key)
        found_key = None
        probes_this_row = 0

        while found_key is None:
            probes_this_row += 1
            total_probes += 1
            if probes_this_row > MAX_PROBES_PER_ROW:
                raise RuntimeError(
                    f"Gave up after {MAX_PROBES_PER_ROW} probes searching "
                    f"for row {row_num}'s collision -- try a smaller WIDTH."
                )
            candidate = f"bbcover-{rng.randint(0, 2**31)}".encode()
            sketch.update(candidate, count=PROBE_BUMP)   # the real, costly step
            new_est = sketch.query(target_key)

            if new_est - baseline == PROBE_BUMP:
                found_key = candidate
            else:
                baseline = new_est  # the min may have shifted slightly from
                                     # unrelated collisions; track it.

        cover_keys.append(found_key)
        # Push this row's bucket much higher so a DIFFERENT row becomes the
        # new binding (minimum) row on the next iteration.
        sketch.update(found_key, count=PROBE_BUMP * 20)
        total_probes += 1
        print(f"  row {row_num}: found collision after {probes_this_row} probes")

    return cover_keys, total_probes


if __name__ == "__main__":
    print("=== Experiment C: Black-box adaptive attack (keyed hash) ===\n")
    t0 = time.time()

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_keyed_hashes(NUM_ROWS, WIDTH, seed=SEED)  # secret key
                                                                 # -- the
                                                                 # attack
                                                                 # code never
                                                                 # touches it
    sketch = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)

    # Light benign background traffic first.
    for _ in range(2000):
        sketch.update(f"benign-{rng.randint(0, 2000)}".encode())

    target_key = b"flow-victim-innocent-user"
    baseline_estimate = sketch.query(target_key)
    print(f"Target's estimate before attack: {baseline_estimate}\n")
    print("Searching for a cover set via insert+query interaction only...")

    cover_keys, total_probes = find_cover_set_blackbox(sketch, target_key, rng)
    elapsed = time.time() - t0

    print(f"\nTotal probe packets needed: {total_probes} "
          f"(took {elapsed:.1f}s)")
    print(f"For comparison: Experiment B's OFFLINE search on a table of "
          f"width {WIDTH} would take on the order of {WIDTH} tries per row "
          f"too, in principle -- but those are free, local hash "
          f"computations. Here, every single one of these {total_probes} "
          f"probes was a real packet sent to the live system.")

    # Now spend an attack budget using the discovered cover set, same style
    # as Experiment B, for direct comparison.
    budget_schedule = [10, 20, 30, 40, 50]
    cum = 0
    print(f"\n{'Cumulative extra budget':>24} | {'Target estimate':>16}")
    for n in budget_schedule:
        for _ in range(n):
            key = cover_keys[rng.randint(0, len(cover_keys))]
            sketch.update(key)
        cum += n
        print(f"{cum:>24} | {sketch.query(target_key):>16}")

    print("\nInterpretation: a black-box adaptive attacker CAN still find a")
    print("working cover set against a keyed hash -- the key being secret")
    print("doesn't make the sketch immune. What changes is COST: the attacker")
    print("needed thousands of real probe packets (and an observable query")
    print("channel) instead of a free offline search. That cost gap is")
    print("exactly what Experiment D's keyed-hash defense is claimed to buy,")
    print("and exactly what a real deployment would need to make large")
    print("enough to be impractical (e.g. by rate-limiting queries or hiding")
    print("exact estimates from outside observers).")