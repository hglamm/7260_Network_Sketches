"""
Experiment C -- B-level (black-box, numeric-oracle) erasure attack
against HashPipe.

This folder's W-level attack (eviction_erasure_attack.py) used the
public, known per-stage hash to compute EXACTLY which slot the target
occupies at every stage, and planted a trap there directly. A B-level
attacker -- no hash knowledge, only a numeric query() readback -- runs
into a wall the other sketches in this project don't have: HashPipe's
query() returns a VALUE, not a LOCATION, and a successful eviction that
only pushes the target one stage down (rather than off the end
entirely) does NOT change that value at all -- the target keeps the
same count, just stored somewhere else. So probe-and-diff, which relies
on "did the number change", has nothing to detect until the target has
ALREADY fallen off the end completely.

That leaves the black-box attacker only one real option: flood many
DISTINCT, large-count candidate keys blindly (no way to aim at the
target's specific slot without the hash), relying on sheer coverage to
eventually collide with wherever the target currently sits, at every
stage it passes through, purely by chance. The numeric oracle's only
real use here is knowing WHEN TO STOP -- check query(target_key)
periodically, and stop flooding once it reads 0.

What the code does:
  1. Gives the target steady, real traffic so it earns and holds a
     stage-0 slot.
  2. Floods batches of distinct, overwhelming-count random candidates,
     checking query(target_key) after each batch.
  3. Reports the total packets needed for a full erasure -- directly
     comparable to the W-level attack's targeted trap cost.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_stage_hashes, HashPipe

NUM_STAGES = 4
WIDTH = 512
SEED = 101
TARGET_VOLUME = 200
OVERWHELMING_COUNT = 10_000
BATCH_SIZE = 500
MAX_BATCHES = 200


if __name__ == "__main__":
    print("=== Experiment C: B-level (black-box) erasure attack vs. "
          "HashPipe ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_stage_hashes(NUM_STAGES, seed=SEED)
    hp = HashPipe(NUM_STAGES, WIDTH, hash_fn)

    target_key = b"flow-victim-innocent-user"
    hp.update(target_key, count=TARGET_VOLUME)
    print(f"Target's own traffic: {TARGET_VOLUME} packets' worth of volume")
    print(f"Target tracked? {hp.is_tracked(target_key)}  "
          f"Estimate: {hp.query(target_key)}\n")

    print("Flooding distinct, overwhelming-count random candidates in "
          f"batches of {BATCH_SIZE}, checking after each batch whether the "
          "target has been fully erased (the only signal a numeric query() "
          "readback can actually give here)...\n")

    total_packets = 0
    erased = False
    for batch in range(1, MAX_BATCHES + 1):
        for _ in range(BATCH_SIZE):
            candidate = f"bb-flood-{rng.randint(0, 2**31)}-{batch}-{_}".encode()
            hp.update(candidate, count=OVERWHELMING_COUNT)
            total_packets += 1
        if hp.query(target_key) == 0:
            erased = True
            print(f"  Erased after {batch} batches ({total_packets} total "
                  f"flood packets).")
            break
        if batch % 20 == 0:
            print(f"  ...after {batch} batches ({total_packets} packets), "
                  f"target's query value is still {hp.query(target_key)}")

    if not erased:
        print(f"  Not fully erased within {total_packets} flood packets -- "
              f"try a larger MAX_BATCHES.")

    print(f"\nTarget tracked anywhere in the pipeline now? "
          f"{hp.is_tracked(target_key)}")
    print(f"Target's query answer now: {hp.query(target_key)}\n")

    print("Interpretation: the black-box attacker eventually succeeds, but")
    print("only through brute-force coverage, not targeted search -- the")
    print("numeric oracle could not tell them WHICH candidate to send, only")
    print("WHEN to stop sending more, because a successful eviction that just")
    print("pushes the target one stage down (rather than off the end)")
    print("leaves query() completely unchanged. That is a qualitatively")
    print("different attack than the W-level trap in eviction_erasure_")
    print("attack.py: the W-level attacker pinpoints the EXACT slot at every")
    print("stage via the known hash, needing only ONE candidate per stage, a")
    print("cost that stays constant no matter how wide the table is. The")
    print("black-box attacker instead needs blind COVERAGE of the table --")
    print("by the coupon-collector bound, roughly width*ln(width) distinct")
    print("candidates to be confident of hitting every slot -- so its cost")
    print("grows with the sketch's size, while the W-level attack's does")
    print("not. HashPipe's explicit-key, location-opaque query() interface")
    print("is unusually resistant to a numeric-oracle adversary for exactly")
    print("this reason: it doesn't leak enough information for probe-and-")
    print("diff to work the way it does against every point-query sketch")
    print("elsewhere in this project.")
