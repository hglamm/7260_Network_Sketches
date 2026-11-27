"""
Experiment D -- Does the keyed-hash defense actually work?

This experiment answers one specific question: if we take the EXACT SAME
cover set an attacker computed offline against the public CRC32 hash
(Experiment B), and fire it at a sketch that instead uses a secret keyed
hash, does the attack still work?

It shouldn't -- the cover set was computed by checking which buckets keys
land in under CRC32. Against a differently-keyed hash function, those same
keys land in essentially random, unrelated buckets. The attacker's careful
offline work becomes worthless.

What the code does:
  1. Rebuilds the Experiment-B-style offline cover-set search against CRC32.
  2. Fires the resulting cover set at THREE sketches with the same budget:
       (a) the CRC32 sketch it was designed for      -- should spike hard
       (b) a keyed sketch with a DIFFERENT secret key -- should barely move
       (c) a random-insert control (sanity check)     -- should barely move
  3. Reports the three final estimates side by side.
  4. Prints a short reminder of Experiment C's result, because D is only
     half the story: the keyed hash blocks the OFFLINE/public attack, but
     Experiment C already showed a patient BLACK-BOX attacker (one who can
     only insert and query, never compute the hash) can still find a
     working cover set against the same keyed sketch. The defense raises
     the attacker's cost and changes which capabilities they need; it does
     not make the sketch unconditionally safe.

Run it with:
    python3 exp_D_keyed_defense.py
"""

import numpy as np
from harness import make_crc32_hashes, make_keyed_hashes, CountMinSketch
from public_hash_attack import find_cover_set

NUM_ROWS = 4
WIDTH = 2048
SEED = 7
BUDGET = 150  # total cover-set insertions to fire, matches Experiment B


if __name__ == "__main__":
    print("=== Experiment D: Keyed-hash defense, tested against the ===")
    print("=== offline attack from Experiment B                      ===\n")

    rng = np.random.RandomState(SEED)
    crc_hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    # A DIFFERENT secret key than any attacker-visible scheme -- note the
    # different seed, representing a key the attacker has no way to guess.
    keyed_hash_fn, _ = make_keyed_hashes(NUM_ROWS, WIDTH, seed=SEED + 999)

    target_key = b"flow-victim-innocent-user"

    # Step 1: attacker computes a cover set OFFLINE, using only knowledge of
    # the CRC32 scheme (as in Experiment B). They have no idea the real
    # deployed system actually uses a keyed hash.
    probe_sketch = CountMinSketch(NUM_ROWS, WIDTH, crc_hash_fn)
    cover_keys, tried = find_cover_set(probe_sketch, target_key, rng)
    cover_key_list = list(cover_keys.values())
    print(f"Attacker found an offline cover set in {tried} candidates "
          f"(computed against CRC32).\n")

    # Step 2: build the three sketches, each with identical benign
    # background traffic, so they start from a comparable baseline.
    def fresh_sketch(hash_fn, seed):
        s = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
        bg_rng = np.random.RandomState(seed)
        for _ in range(5000):
            s.update(f"benign-{bg_rng.randint(0, 5000)}".encode())
        return s

    sketch_crc = fresh_sketch(crc_hash_fn, seed=1)
    sketch_keyed = fresh_sketch(keyed_hash_fn, seed=1)
    sketch_control = fresh_sketch(crc_hash_fn, seed=1)  # random-insert control

    base_crc = sketch_crc.query(target_key)
    base_keyed = sketch_keyed.query(target_key)
    base_control = sketch_control.query(target_key)

    # Step 3: fire the SAME cover-set keys (designed for CRC32) at all three.
    for _ in range(BUDGET):
        key = cover_key_list[rng.randint(0, len(cover_key_list))]
        sketch_crc.update(key)
        sketch_keyed.update(key)  # same bytes, but keyed sketch hashes them
                                  # completely differently
    for _ in range(BUDGET):
        sketch_control.update(f"random-{rng.randint(0, 2**31)}".encode())

    final_crc = sketch_crc.query(target_key)
    final_keyed = sketch_keyed.query(target_key)
    final_control = sketch_control.query(target_key)

    print(f"After firing {BUDGET} cover-set insertions designed for CRC32:\n")
    print(f"{'Sketch':<35} | {'Before':>8} | {'After':>8} | {'Growth':>8}")
    print(f"{'CRC32 (attack designed for this)':<35} | {base_crc:>8} | "
          f"{final_crc:>8} | {final_crc - base_crc:>8}")
    print(f"{'Keyed hash (different secret key)':<35} | {base_keyed:>8} | "
          f"{final_keyed:>8} | {final_keyed - base_keyed:>8}")
    print(f"{'Random-insert control (sanity check)':<35} | {base_control:>8} | "
          f"{final_control:>8} | {final_control - base_control:>8}")

    print("\nInterpretation: the keyed hash should show growth close to the")
    print("random control (near zero) while CRC32 spikes -- same attacker")
    print("effort, very different outcome. This is the measured benefit of")
    print("keyed hashing AGAINST AN OFFLINE/PUBLIC-HASH ATTACKER.")
    print()
    print("IMPORTANT CAVEAT (see Experiment C): this defense does NOT stop a")
    print("black-box adaptive attacker who can only insert and query the live")
    print("sketch. Experiment C showed that attacker can still build a")
    print("working cover set against this exact keyed sketch, just at a much")
    print("higher cost (thousands of real probe packets instead of a free")
    print("offline search). Report both results together -- keyed hashing is")
    print("a real improvement, not a complete fix.")