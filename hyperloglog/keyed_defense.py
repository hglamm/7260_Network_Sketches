"""
Experiment C -- Does the keyed-hash defense stop the HLL inflation attack?

Same logic as count_min/keyed_defense.py: take the EXACT crafted keys an
attacker computed offline against CRC32 (Experiment B), and fire them at
a sketch using a different, secret keyed hash instead. If the defense
works, those keys should land in essentially random registers with
ordinary ranks -- no better than the random control.

Run it with:
    python3 keyed_defense.py
"""

import numpy as np
from harness import make_crc32_hash, make_keyed_hash, HyperLogLog
from public_hash_attack import find_inflation_keys, ATTACK_B_BITS, SEED, TARGET_RANK

if __name__ == "__main__":
    print("=== Experiment C: Keyed-hash defense vs. HLL inflation attack ===\n")

    rng = np.random.RandomState(SEED)
    crc_hash_fn, _ = make_crc32_hash(seed=SEED)
    # A different secret key -- the attacker has no way to know or guess this.
    keyed_hash_fn, _ = make_keyed_hash(seed=SEED + 999)

    probe_hll = HyperLogLog(ATTACK_B_BITS, crc_hash_fn)
    print("Attacker computes a cover set OFFLINE against CRC32 (as in "
          "Experiment B)...")
    crafted_keys, tried = find_inflation_keys(probe_hll, rng)
    print(f"  Found {len(crafted_keys)} crafted keys after {tried} offline "
          f"candidate evaluations.\n")

    def build_and_insert(hash_fn, keys):
        hll = HyperLogLog(ATTACK_B_BITS, hash_fn)
        for k in keys:
            hll.add(k)
        return hll.estimate()

    crc_estimate = build_and_insert(crc_hash_fn, crafted_keys)
    keyed_estimate = build_and_insert(keyed_hash_fn, crafted_keys)

    control_keys = [f"random-{rng.randint(0, 2**31)}".encode()
                     for _ in range(len(crafted_keys))]
    control_estimate = build_and_insert(crc_hash_fn, control_keys)

    print(f"{'Sketch':40} | {'Cardinality estimate':>21}")
    print(f"{'CRC32 (attack designed for this)':40} | {crc_estimate:>21.1f}")
    print(f"{'Keyed hash (different secret key)':40} | {keyed_estimate:>21.1f}")
    print(f"{'Random-insert control (CRC32 sketch)':40} | {control_estimate:>21.1f}")

    print("\nInterpretation: the keyed-hash estimate should land close to the")
    print("random control (both near the TRUE count of "
          f"{len(crafted_keys)}), while CRC32 spikes to many times that --")
    print("the same pattern as count_min/keyed_defense.py. Keyed hashing")
    print("defeats the OFFLINE/public-hash version of this attack on HLL")
    print("too, which is a useful cross-sketch confirmation for your report:")
    print("the same defense generalizes across two structurally different")
    print("sketch families (sum-based Count-Min, max-based HyperLogLog).")
    print("\nCaveat (parallel to Count-Min's Experiment C): we have not here")
    print("tested a black-box, insert+query-only version of this attack")
    print("against the keyed HLL. That is a natural extension -- the")
    print("probe-and-diff idea from count_min's blackbox_attack.py would")
    print("need to be adapted, since HLL's query only returns one global")
    print("cardinality number, not a per-key estimate, so detecting 'did my")
    print("candidate raise a specific register' is less direct than for")
    print("Count-Min and would need its own oracle design.")