"""
Experiment C -- Elastic-specific attack: deliberately evict the target
from the heavy part.

This is the attack that's actually NEW to Elastic Sketch -- not "does the
classic Count-Min attack still work" (light_part_attack.py already
answers that: yes, completely, once you're in the light part), but "can
an attacker use the heavy part's OWN eviction rule to force a currently-
protected, exactly-counted flow out of safety and into the collision-
prone light part on purpose."

The idea, in plain language:
  The heavy part gives a resident flow an EXACT count -- no hash
  collisions touch it at all, because it's stored by its real key, not
  by a hash bucket. That's a genuine security property: there is no
  cover-set attack against a heavy-part-resident flow, full stop.
  But residency is decided by a vote: whoever has cast the most
  "votes against" the current occupant, relative to the occupant's own
  traffic, wins the slot. An attacker who knows (or can compute offline)
  which heavy slot the target maps to can simply flood that slot with
  challenger traffic -- they don't need to match the target's key, a
  hash, or anything about the target's OWN traffic at all. They just
  need to out-vote it.

What the code does:
  1. Builds an Elastic Sketch and gives the target enough steady traffic
     to comfortably win and hold a heavy-part slot.
  2. Finds (offline, via the known heavy-part hash) a single attacker key
     that lands in the SAME heavy slot as the target.
  3. Floods that one key until the target is evicted, and reports exactly
     how many packets that took relative to the target's own volume.
  4. Confirms the target has fallen through to the (collision-prone)
     light part, and that the light-part cover-set attack
     (light_part_attack.py) now applies to it.

Run it with:
    python3 heavy_part_eviction_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, make_single_crc32_hash, ElasticSketch

LIGHT_ROWS = 4
LIGHT_WIDTH = 2048
HEAVY_SLOTS = 512
EVICTION_RATIO = 3
SEED = 17
TARGET_VOLUME = 500  # the target's own, legitimate traffic level


def find_slotmate(heavy_hash_fn, target_key, heavy_slots, rng, max_candidates=2_000_000):
    """Offline search (the attacker knows the public heavy-part hash) for
    ANY key that maps to the same heavy slot as target_key. Unlike a
    Count-Min cover set, this needs only ONE colliding key, in ONE hash
    function -- the heavy part has no rows to cover."""
    target_slot = heavy_hash_fn(target_key, heavy_slots)
    for _ in range(max_candidates):
        candidate = f"evictor-{rng.randint(0, 2**31)}".encode()
        if heavy_hash_fn(candidate, heavy_slots) == target_slot:
            return candidate
    raise RuntimeError("Could not find a slotmate key.")


if __name__ == "__main__":
    print("=== Experiment C: Elastic Sketch heavy-part eviction attack ===\n")

    rng = np.random.RandomState(SEED)
    heavy_hash, _ = make_single_crc32_hash(seed=SEED)
    light_hash, _ = make_crc32_hashes(LIGHT_ROWS, LIGHT_WIDTH, seed=SEED + 100)
    elastic = ElasticSketch(HEAVY_SLOTS, LIGHT_ROWS, LIGHT_WIDTH,
                             heavy_hash, light_hash, eviction_ratio=EVICTION_RATIO)

    target_key = b"flow-victim-innocent-user"
    elastic.update(target_key, count=TARGET_VOLUME)
    print(f"Target's own traffic: {TARGET_VOLUME} packets' worth of volume")
    print(f"Target resident in heavy part? {elastic.is_resident(target_key)}")
    print(f"Target's estimate: {elastic.query(target_key)} (should be exact, "
          f"= {TARGET_VOLUME})\n")

    evictor_key = find_slotmate(heavy_hash, target_key, HEAVY_SLOTS, rng)
    print(f"Found a key sharing the target's heavy slot via an offline "
          f"search of the public hash (this is a W-level / known-hash "
          f"attacker, same as the count_min folder's offline cover-set "
          f"attack).\n")

    # Flood the evictor key one packet at a time and watch for the exact
    # moment the target gets kicked out.
    needed = None
    for i in range(1, TARGET_VOLUME * (EVICTION_RATIO + 2)):
        elastic.update(evictor_key, count=1)
        if not elastic.is_resident(target_key):
            needed = i
            break

    if needed is None:
        print("Target was never evicted within the search budget -- try a "
              "larger budget or a smaller eviction_ratio.")
    else:
        print(f"Target evicted after {needed} attacker packets "
              f"({needed / TARGET_VOLUME:.2f}x the target's own traffic "
              f"volume -- consistent with eviction_ratio={EVICTION_RATIO}, "
              f"which requires neg_vote > pos_vote * {EVICTION_RATIO}).\n")
        print(f"Target resident in heavy part now? "
              f"{elastic.is_resident(target_key)}")
        print(f"Target's estimate right after eviction: "
              f"{elastic.query(target_key)} (its exact pre-eviction count, "
              f"now frozen in the light part alongside everyone else's "
              f"traffic -- and from this point on it is read with the SAME "
              f"collision-based estimator as plain Count-Min: see "
              f"light_part_attack.py for how little further effort it takes "
              f"to inflate it from here.)\n")

    print("Interpretation: the heavy part's exact-count guarantee only holds")
    print("while a flow keeps winning its slot's internal vote -- and winning")
    print("that vote has NOTHING to do with hash collisions or cover sets.")
    print("An attacker who can identify the target's slot (trivial under a")
    print("public hash, and the ONLY thing the attacker needs to know) can")
    print("buy an eviction directly, at a cost that scales with the target's")
    print("own traffic volume times the eviction_ratio -- cheaper for")
    print("quieter targets, and entirely independent of sketch width. This is")
    print("a failure mode that comes FROM the heavy/light split itself, not")
    print("from Elastic Sketch inheriting Count-Min's weaknesses: a feature")
    print("built to protect big flows is also a lever an attacker can pull")
    print("on purpose, exactly the kind of 'feature -> failure mode' entry")
    print("your robustness matrix is organized around.")
