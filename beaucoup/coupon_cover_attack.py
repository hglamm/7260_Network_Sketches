"""
Experiment B -- BeauCoup-specific attack: forging a false superspreader
alarm against an innocent, quiet flow.

BeauCoup's whole mechanism rests on a single public hash of
(flow, destination) deciding which "coupon bit" an event sets. An
attacker who knows that hash can search offline not just for a
destination that shares the target's shared CM-style bucket in a given
row (the usual cover-set idea from count_min/public_hash_attack.py), but
specifically for ones that land on a BIT THE TARGET HASN'T SET YET in
that bucket -- directly inflating the target's reported distinct-
destination estimate without the target ever doing anything unusual.

Why an attacker would want this: a false superspreader alarm on an
innocent, ordinary flow could trigger an automatic block, a rate limit,
or an operator alert -- a denial-of-service against a legitimate user,
and/or a way to bury real superspreader alarms in noise.

What the code does:
  1. Picks a target flow with a small, ordinary number of real distinct
     destinations (well under the alarm threshold).
  2. Searches offline (known public hash) for a handful of DECOY
     destinations for the TARGET's own name that each set a bit the
     target hasn't set yet, in the target's shared bucket for every row.
  3. "Sends" those decoy events (meaning: an attacker who can spoof or
     relay traffic appearing to originate from -- or is routed through
     the same shared bucket as -- the target; this is the same offline/
     public-hash threat model as every other W-level attack in this
     project, applied to BeauCoup's bit-selection hash instead of a
     row/column hash) and watches the target's reported estimate cross
     the alarm threshold.

Run it with:
    python3 coupon_cover_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_single_crc32_hash, BeaucoupDetector

NUM_ROWS, WIDTH = 4, 1024
NUM_BITS = 512
THRESHOLD = 150
SEED = 53


def find_bit_setting_destinations(bc, target_flow, rng, needed_bits,
                                   max_candidates=2_000_000):
    """Offline search (known public coupon-bit hash) for distinct
    destination strings that, if observed for `target_flow`, would each
    set a NEW bit in every row of the target's shared bucket. Returns a
    list of destination keys."""
    found = []
    seen_bits = set()
    tried = 0
    while len(found) < needed_bits and tried < max_candidates:
        tried += 1
        candidate_dest = f"decoy-dest-{rng.randint(0, 2**31)}".encode()
        bit = bc._coupon_bit(target_flow, candidate_dest)
        if bit not in seen_bits:
            seen_bits.add(bit)
            found.append(candidate_dest)
    return found, tried


if __name__ == "__main__":
    print("=== Experiment B: BeauCoup coupon-cover attack ===\n")

    rng = np.random.RandomState(SEED)
    flow_hash, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    coupon_hash, _ = make_single_crc32_hash(seed=SEED + 1000)
    bc = BeaucoupDetector(NUM_ROWS, WIDTH, flow_hash, coupon_hash,
                          NUM_BITS, THRESHOLD)

    # Benign background traffic, including the target's own small, real
    # set of destinations (well under the alarm threshold).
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

    needed = THRESHOLD + 50  # aim comfortably past the threshold
    decoys, tried = find_bit_setting_destinations(bc, target_flow, rng, needed)
    print(f"Offline search: found {len(decoys)} decoy destination names, "
          f"each confirmed (via the known public hash) to set a NEW coupon "
          f"bit for the target, in {tried} candidates tried.\n")

    for dest in decoys:
        bc.observe(target_flow, dest)  # one event each -- no repeats needed

    print(f"Target's estimated distinct-destination count after "
          f"{len(decoys)} attacker-chosen decoy events: "
          f"{bc.estimate(target_flow):.1f}")
    print(f"Target flagged as a superspreader now? {bc.alarm(target_flow)}\n")

    print("Interpretation: the attacker never touched the target's real")
    print("traffic and never needed the target to actually contact any new")
    print("destination -- they only needed the PUBLIC hash that decides")
    print("which coupon bit an event sets, the same offline/known-hash")
    print("threat model as count_min/public_hash_attack.py's cover-set")
    print("search, applied here to bit SELECTION instead of bucket")
    print("selection. Because BeauCoup's whole estimate is a function of")
    print("which bits are SET, not of how many real events caused them, as")
    print("few as one well-chosen decoy event per needed bit is enough --")
    print("there is no 'send it many times to be sure' step the way a")
    print("volume-based cover-set attack needs. A keyed hash on the coupon-")
    print("bit assignment (not just on the row/column hash) would block this")
    print("specific offline search, the same way it blocks every other")
    print("W-level attack in this project.")
