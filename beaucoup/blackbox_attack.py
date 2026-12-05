"""
Experiment C -- B-level (black-box, numeric-oracle) attack against
BeauCoup.

coupon_cover_attack.py's W-level attacker knows the public coupon-bit
hash and computes OFFLINE, with zero live interaction, exactly which
decoy destination strings will set a brand-new bit for the target --
every decoy it actually sends is a guaranteed hit.

A B-level attacker has no such hash knowledge, only a numeric
estimate() readback after each attempt. They can still mount the same
attack -- spoof/relay traffic appearing to come from the target flow, to
a destination name of the attacker's choosing -- but they cannot tell in
advance whether a given candidate destination will land on a bit the
target has already set (a wasted event) or a genuinely new one (real
progress). The only way to find out is to actually send it and check
whether the target's reported estimate went up.

That is the same "probe, then diff the oracle" idea used everywhere
else in this project, just applied to a cardinality estimate rather
than a sum: send one candidate destination as the target, re-read
estimate(), keep the candidate if the number moved, discard it (no
real harm done -- the bit was already set) if it didn't.

What the code does:
  1. Establishes a target flow with a small, ordinary real distinct-
     destination count, well under the alarm threshold.
  2. Repeatedly sends single random candidate destinations "as" the
     target, checking whether estimate() increased after each one.
  3. Keeps sending until the target's estimate crosses the threshold,
     then reports total attempts vs. useful hits.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_single_crc32_hash, BeaucoupDetector

NUM_ROWS, WIDTH = 4, 1024
NUM_BITS = 512
THRESHOLD = 150
SEED = 59
MAX_ATTEMPTS = 2_000_000


if __name__ == "__main__":
    print("=== Experiment C: B-level (black-box) attack vs. BeauCoup ===\n")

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

    print(f"Target's real estimated distinct-destination count: "
          f"{bc.estimate(target_flow):.1f} (true destinations contacted: "
          f"10, well under the threshold of {THRESHOLD})")
    print(f"Target flagged as a superspreader? {bc.alarm(target_flow)}\n")

    print("No hash knowledge -- probing with single candidate destinations, "
          "keeping only the ones the numeric estimate confirms were new...\n")

    attempts = 0
    useful_hits = 0
    before = bc.estimate(target_flow)
    while not bc.alarm(target_flow) and attempts < MAX_ATTEMPTS:
        candidate = f"bb-decoy-{rng.randint(0, 2**31)}".encode()
        bc.observe(target_flow, candidate)
        attempts += 1
        after = bc.estimate(target_flow)
        if after > before:
            useful_hits += 1
            before = after

    print(f"Total candidate destinations sent: {attempts}")
    print(f"Of those, confirmed useful (estimate actually moved): "
          f"{useful_hits}  (the rest silently re-set an already-set bit "
          f"-- no way to tell in advance without the hash)")
    print(f"\nTarget's estimated distinct-destination count now: "
          f"{bc.estimate(target_flow):.1f}")
    print(f"Target flagged as a superspreader now? {bc.alarm(target_flow)}\n")

    print("Interpretation: the black-box attacker still fully succeeds --")
    print("same false superspreader alarm, same zero disruption to the")
    print("target's real traffic -- but pays for every wasted guess as a")
    print("REAL packet actually sent, where the W-level attacker in")
    print("coupon_cover_attack.py rejects those candidates for free, offline,")
    print("before ever sending anything. The gap between the two attackers'")
    print("costs here is exactly the value of knowing the public coupon-bit")
    print("hash: it turns a trial-and-error live search into a guaranteed-hit")
    print("offline one, which is the same structural advantage W-level")
    print("attackers get against every sketch in this project, just applied")
    print("here to bit selection instead of row/column selection.")
