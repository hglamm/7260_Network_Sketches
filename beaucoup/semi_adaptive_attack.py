"""
Experiment D -- S-level (semi-adaptive, one-bit-oracle) attack against
BeauCoup.

Here the one-bit oracle is BeauCoup's own natural output: alarm(flow) --
has this flow been flagged as a superspreader, yes or no. No numeric
estimate readback at all, only that single bit.

Unlike count_min's one-bit attack (which needs a careful per-candidate
probe-and-retry loop because a wrong guess can't be told apart from a
right one without SOME signal), BeauCoup's bit-setting process is
monotonic and lossless for the attacker's purposes: every candidate
destination either sets a brand-new bit (progress) or silently re-sets
one that's already set (a complete no-op, never a setback). So a
semi-adaptive attacker doesn't need per-candidate feedback at all --
they can simply send a large batch of distinct random candidates blind,
check the one alarm bit, and send another batch if it hasn't tripped
yet. There's no way to waste the target's bits or accidentally undo
progress, so coarse batch checking costs nothing extra over fine-
grained checking.

What the code does:
  1. Establishes a target flow with a small, ordinary real distinct-
     destination count, well under the alarm threshold.
  2. Sends batches of random candidate destinations "as" the target,
     checking the alarm bit after each batch.
  3. Stops as soon as the alarm trips, reporting total packets used.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_single_crc32_hash, BeaucoupDetector

NUM_ROWS, WIDTH = 4, 1024
NUM_BITS = 512
THRESHOLD = 150
SEED = 61
BATCH_SIZE = 40
MAX_BATCHES = 2000


if __name__ == "__main__":
    print("=== Experiment D: S-level (one-bit-oracle) attack vs. "
          "BeauCoup ===\n")

    rng = np.random.RandomState(SEED)
    flow_hash, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    coupon_hash, _ = make_single_crc32_hash(seed=SEED + 1000)
    bc = BeaucoupDetector(NUM_ROWS, WIDTH, flow_hash, coupon_hash,
                          NUM_BITS, THRESHOLD)

    bg = np.random.RandomState(1)
    for i in range(500):
        flow = f"benign-{i}".encode()
        for _ in range(30):
            dest = f"dest-{i}-{bg.randint(0, 10)}".encode()
            bc.observe(flow, dest)

    target_flow = b"flow-victim-innocent-user"
    for _ in range(30):
        dest = f"target-real-dest-{bg.randint(0, 10)}".encode()
        bc.observe(target_flow, dest)

    print(f"Target's true distinct destinations: 10, well under the "
          f"threshold of {THRESHOLD}")
    print(f"Alarm already tripped? {bc.alarm(target_flow)}\n")

    print(f"Blind-flooding batches of {BATCH_SIZE} distinct random "
          f"candidate destinations, checking only the one-bit alarm after "
          f"each batch...\n")

    total_sent = 0
    tripped = False
    for batch in range(1, MAX_BATCHES + 1):
        for _ in range(BATCH_SIZE):
            candidate = f"s-decoy-{rng.randint(0, 2**31)}".encode()
            bc.observe(target_flow, candidate)
            total_sent += 1
        if bc.alarm(target_flow):
            tripped = True
            print(f"Alarm tripped after {batch} batches "
                  f"({total_sent} total candidate destinations sent).")
            break

    if not tripped:
        print(f"Alarm not tripped within {total_sent} candidates -- try a "
              f"larger MAX_BATCHES.")

    print(f"\nTarget flagged as a superspreader now? {bc.alarm(target_flow)}\n")

    print("Interpretation: the one-bit oracle still fully breaks BeauCoup,")
    print("and -- unlike every per-row search in this project -- needs no")
    print("careful per-candidate bookkeeping at all, because a wasted guess")
    print("here can never set the target back, only fail to help. The")
    print("packet cost lands in the same ballpark as the numeric-oracle")
    print("attack in blackbox_attack.py: both are paying, in real sent")
    print("packets, for not knowing the public coupon-bit hash that would")
    print("let the W-level attacker in coupon_cover_attack.py skip every")
    print("wasted guess for free, offline.")
