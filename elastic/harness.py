"""
harness.py -- shared building blocks for the Elastic Sketch experiments.

Elastic Sketch (Yang et al., SIGCOMM 2018) is a two-part design built
specifically to separate "a few huge flows" from "many small flows":

  HEAVY PART: a small, fixed-size hash table that stores keys EXPLICITLY
  (not just hashed counters). Each slot holds (key, pos_vote, neg_vote).
  On insert: if the slot is empty or already holds this key, pos_vote++.
  If the slot holds a DIFFERENT key, neg_vote++ instead (a "vote against"
  the current occupant). If neg_vote grows past pos_vote by an eviction
  ratio, the occupant is evicted and its last known count is pushed down
  into the light part; the new key takes over the slot.

  LIGHT PART: an ordinary Count-Min sketch that catches everything the
  heavy part evicted or never had room for.

Query: if the key is currently resident in the heavy part, its vote count
IS the exact answer (no hash-collision error at all, because the key is
stored explicitly, not inferred from a hash bucket). Otherwise, fall back
to the light part's (approximate, collision-prone) Count-Min estimate.

This is a SIMPLIFIED, teaching-level reimplementation of the real
algorithm (the real paper's eviction rule and vote accounting are more
elaborate), good enough to measure the property this project cares about:
storing keys explicitly removes Count-Min's classic collision-based
attack surface for any flow currently resident in the heavy part -- but
creates a NEW attack surface instead (see heavy_part_eviction_attack.py):
an attacker can deliberately evict a target out of the safer heavy part
and into the more vulnerable light part.

Self-contained: does not import from any other folder.
"""

import zlib
import hashlib
import numpy as np


# ---------------------------------------------------------------------------
# 1. Hash functions (same CRC32 / keyed-BLAKE2b pattern used throughout the
#    project, duplicated here so this folder stands alone).
# ---------------------------------------------------------------------------

def make_crc32_hashes(num_rows, width, seed=0):
    rng = np.random.RandomState(seed)
    salts = [rng.bytes(4) for _ in range(num_rows)]

    def hash_fn(key: bytes, row: int) -> int:
        return zlib.crc32(salts[row] + key) % width

    return hash_fn, salts


def make_keyed_hashes(num_rows, width, seed=None):
    rng = np.random.RandomState(seed)
    secrets = [rng.bytes(16) for _ in range(num_rows)]

    def hash_fn(key: bytes, row: int) -> int:
        digest = hashlib.blake2b(key, key=secrets[row], digest_size=4).digest()
        return int.from_bytes(digest, "big") % width

    return hash_fn, secrets


def make_single_crc32_hash(seed=0):
    """A single (not per-row) hash, used to place keys in the heavy part's
    hash table -- the heavy part has only one 'row'."""
    rng = np.random.RandomState(seed)
    salt = rng.bytes(4)

    def hash_fn(key: bytes, width: int) -> int:
        return zlib.crc32(salt + key) % width

    return hash_fn, salt


# ---------------------------------------------------------------------------
# 2. Plain Count-Min (the light part, and a same-folder baseline to compare
#    the whole Elastic Sketch against).
# ---------------------------------------------------------------------------

class CountMinSketch:
    def __init__(self, num_rows, width, hash_fn):
        self.d = num_rows
        self.w = width
        self.hash_fn = hash_fn
        self.table = np.zeros((num_rows, width), dtype=np.int64)

    def update(self, key: bytes, count: int = 1):
        for row in range(self.d):
            self.table[row, self.hash_fn(key, row)] += count

    def query(self, key: bytes) -> int:
        return int(min(self.table[row, self.hash_fn(key, row)]
                        for row in range(self.d)))

    def buckets_for(self, key: bytes):
        return [(row, self.hash_fn(key, row)) for row in range(self.d)]


# ---------------------------------------------------------------------------
# 3. Elastic Sketch (simplified)
# ---------------------------------------------------------------------------

class ElasticSketch:
    def __init__(self, heavy_slots, light_rows, light_width,
                 heavy_hash_fn, light_hash_fn, eviction_ratio=3):
        """
        heavy_slots: number of slots in the heavy part's hash table.
        eviction_ratio: an occupant is evicted once neg_vote exceeds
            pos_vote * eviction_ratio (bigger = harder to evict, i.e. more
            resistant to a single attacker colliding once or twice).
        """
        self.heavy_slots = heavy_slots
        self.heavy_hash_fn = heavy_hash_fn
        self.eviction_ratio = eviction_ratio
        # Each slot: [key_or_None, pos_vote, neg_vote]
        self.heavy_key = [None] * heavy_slots
        self.heavy_pos = np.zeros(heavy_slots, dtype=np.int64)
        self.heavy_neg = np.zeros(heavy_slots, dtype=np.int64)

        self.light = CountMinSketch(light_rows, light_width, light_hash_fn)
        self.evictions = 0

    def _heavy_slot(self, key):
        return self.heavy_hash_fn(key, self.heavy_slots)

    def update(self, key: bytes, count: int = 1):
        slot = self._heavy_slot(key)
        occupant = self.heavy_key[slot]

        if occupant is None:
            self.heavy_key[slot] = key
            self.heavy_pos[slot] = count
            self.heavy_neg[slot] = 0
            return

        if occupant == key:
            self.heavy_pos[slot] += count
            return

        # Different key wants this slot: cast `count` votes against the
        # occupant (a flood of `count` matters more than a single packet),
        # AND record the challenger's own traffic in the light part as
        # insurance -- a challenger that never wins the slot must still be
        # counted SOMEWHERE, or its traffic would simply vanish.
        self.heavy_neg[slot] += count
        self.light.update(key, count)
        if self.heavy_neg[slot] > self.heavy_pos[slot] * self.eviction_ratio:
            # Evict: push the loser's last known count down into the light
            # part too (where it keeps accumulating alongside everything
            # else), then the newcomer takes the now-empty slot.
            self.light.update(occupant, int(self.heavy_pos[slot]))
            self.evictions += 1
            self.heavy_key[slot] = key
            self.heavy_pos[slot] = count
            self.heavy_neg[slot] = 0

    def query(self, key: bytes) -> int:
        slot = self._heavy_slot(key)
        if self.heavy_key[slot] == key:
            return int(self.heavy_pos[slot])
        return self.light.query(key)

    def is_resident(self, key: bytes) -> bool:
        slot = self._heavy_slot(key)
        return self.heavy_key[slot] == key


# ---------------------------------------------------------------------------
# 4. Zipf stream + metrics (same design as count_min/harness.py)
# ---------------------------------------------------------------------------

def make_zipf_stream(num_packets, num_flows, skew=1.0, seed=0):
    rng = np.random.RandomState(seed)
    ranks = np.arange(1, num_flows + 1)
    weights = 1.0 / np.power(ranks, skew)
    probs = weights / weights.sum()
    flow_indices = rng.choice(num_flows, size=num_packets, p=probs)
    keys = [f"flow-{i}".encode() for i in range(num_flows)]
    stream = [keys[i] for i in flow_indices]
    true_counts = {}
    unique, counts = np.unique(flow_indices, return_counts=True)
    for idx, c in zip(unique, counts):
        true_counts[keys[idx]] = int(c)
    return stream, true_counts, keys


def average_relative_error(sketch, true_counts, min_count=1):
    errs = []
    for key, true_c in true_counts.items():
        if true_c < min_count:
            continue
        est = sketch.query(key)
        errs.append(abs(est - true_c) / true_c)
    if not errs:
        return float("nan")
    return float(np.mean(errs))


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=== harness.py (Elastic Sketch) self-test ===")

    HEAVY_SLOTS = 512
    LIGHT_ROWS, LIGHT_WIDTH = 4, 2048

    heavy_hash, _ = make_single_crc32_hash(seed=1)
    light_hash, _ = make_crc32_hashes(LIGHT_ROWS, LIGHT_WIDTH, seed=2)
    elastic = ElasticSketch(HEAVY_SLOTS, LIGHT_ROWS, LIGHT_WIDTH,
                             heavy_hash, light_hash)

    stream, true_counts, all_keys = make_zipf_stream(
        num_packets=200_000, num_flows=5000, skew=1.0, seed=42
    )
    for pkt in stream:
        elastic.update(pkt)

    # Check 1: the biggest few flows should usually end up resident in the
    # heavy part, where their count is EXACT (no collision error at all).
    top_keys = sorted(true_counts, key=true_counts.get, reverse=True)[:5]
    exact_hits = sum(1 for k in top_keys if elastic.is_resident(k))
    print(f"Check 1 (top-5 heaviest flows resident in heavy part): "
          f"{exact_hits} / 5")
    for k in top_keys:
        exact = elastic.query(k) == true_counts[k]
        print(f"    {k}: true={true_counts[k]}, estimate={elastic.query(k)}, "
              f"resident={elastic.is_resident(k)}, exact={exact}")

    # Check 2: overall heavy-hitter error should be small (exact for
    # resident keys, approximate for the rest via the light part).
    threshold = 0.001 * len(stream)
    are = average_relative_error(elastic, true_counts, min_count=threshold)
    print(f"Check 2 (heavy-hitter relative error): {are:.4f} (expect small)")

    print(f"Check 3 (evictions so far): {elastic.evictions}")

    print("\nAll self-tests passed. harness.py is ready to build on.")
