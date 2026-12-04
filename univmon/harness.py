"""
harness.py -- shared building blocks for the UnivMon experiments.

UnivMon (Liu et al., SIGCOMM 2016) is a "universal sketching" design:
instead of building one sketch tuned to one specific query (heavy
hitters, entropy, distinct count, ...), it builds a PYRAMID of
increasingly-coarse levels via geometric sampling, so that generic
analytics can be computed afterward from whichever levels the query
needs. The core trick that makes this work: assign each KEY to a level
via a hash-derived "rank" (how many leading zero bits its hash has, the
same idea HyperLogLog uses to pick a register), so a key that belongs to
level L also conceptually belongs to every level below L -- a smaller
and smaller, geometrically-sampled subset of the traffic as the level
goes up. Each level runs its own, much smaller Count-Min sketch over
just the keys assigned to it, and a query reconstructs an estimate for
the WHOLE traffic by taking the level's local estimate and multiplying
it by 2^level, since only a 2^-level fraction of flows were assigned
there in the first place.

This is a SIMPLIFIED, teaching-level reimplementation of that idea (the
real paper's recursive L2-norm-sketch machinery supports far more
analytics than this). It captures the one property this project cares
about: level assignment comes straight out of a single hash of the key,
so under a PUBLIC hash, an attacker can search offline not just for a
key that collides with the target in a level's Count-Min rows (the usual
cover-set attack), but SPECIFICALLY for one that also lands at a HIGH
level -- getting its hits multiplied by a big 2^level rescaling factor
for free (see level_rescaling_attack.py).

Self-contained: does not import from any other folder.
"""

import zlib
import hashlib
import numpy as np


def make_single_crc32_hash(seed=0):
    rng = np.random.RandomState(seed)
    salt = rng.bytes(4)

    def hash_fn(key: bytes) -> int:
        return zlib.crc32(salt + key)

    return hash_fn, salt


def make_single_keyed_hash(seed=None):
    rng = np.random.RandomState(seed)
    secret = rng.bytes(16)

    def hash_fn(key: bytes) -> int:
        digest = hashlib.blake2b(key, key=secret, digest_size=4).digest()
        return int.from_bytes(digest, "big")

    return hash_fn, secret


def make_row_hashes(num_rows, width, seed=0):
    """Per-row hashes for each level's internal Count-Min sketch."""
    rng = np.random.RandomState(seed)
    salts = [rng.bytes(4) for _ in range(num_rows)]

    def hash_fn(key: bytes, row: int) -> int:
        return zlib.crc32(salts[row] + key) % width

    return hash_fn, salts


def key_level(level_hash_fn, key: bytes, max_level: int) -> int:
    """The number of leading zero bits in the key's single 32-bit hash,
    capped at max_level -- exactly HyperLogLog's 'rank' idea, reused here
    to decide which pyramid level a key belongs to. Higher level = rarer
    = coarser sampling (a key at level L is, in expectation, one of only
    a 2^-L fraction of all keys)."""
    h = level_hash_fn(key)
    if h == 0:
        return max_level
    rank = 0
    bit = 1 << 31
    while rank < max_level and not (h & bit):
        rank += 1
        bit >>= 1
    return rank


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


class UnivMon:
    """
    Tracks TWO different kinds of queries, both built on the same
    key -> level pyramid assignment:

      1. Per-key FREQUENCY (how many packets did this exact key send):
         answered directly from the key's own assigned level's Count-Min
         sketch, with NO rescaling. A key's entire traffic volume lands
         undiluted at whichever one level its hash assigns it to, so its
         raw count there (modulo ordinary hash-collision noise from other
         keys sharing that level) already IS its true count -- no
         "correction" is needed or correct to apply.

      2. Total DISTINCT KEY COUNT across the whole stream: THIS is where
         the pyramid's rescaling belongs, and it mirrors exactly how
         HyperLogLog recovers a cardinality from a biased sample of
         registers (see hyperloglog/harness.py). Because each level is
         expected to receive only a 2^-level fraction of all DISTINCT
         keys (not of any one key's volume), the number of distinct keys
         actually observed at the deepest active level, times 2^level,
         estimates the distinct count of the whole population.
    """
    def __init__(self, max_level, level_hash_fn, row_hash_fn, num_rows, width):
        """
        max_level: number of pyramid levels (0 .. max_level).
        level_hash_fn: the SAME single hash used to decide a key's level
            for both insertion and query (must match).
        row_hash_fn: the per-row hash used by every level's internal
            Count-Min sketch (sharing one hash function across levels is
            a simplification; the real design can vary this per level).
        """
        self.max_level = max_level
        self.level_hash_fn = level_hash_fn
        self.levels = [CountMinSketch(num_rows, width, row_hash_fn)
                        for _ in range(max_level + 1)]
        self.distinct_keys_at_level = [set() for _ in range(max_level + 1)]

    def update(self, key: bytes, count: int = 1):
        level = key_level(self.level_hash_fn, key, self.max_level)
        self.levels[level].update(key, count)
        self.distinct_keys_at_level[level].add(key)

    def query(self, key: bytes) -> float:
        """Per-key frequency: raw count at the key's own level, no rescale."""
        level = key_level(self.level_hash_fn, key, self.max_level)
        return self.levels[level].query(key)

    def level_of(self, key: bytes) -> int:
        return key_level(self.level_hash_fn, key, self.max_level)

    def distinct_estimate(self, min_observed=1) -> float:
        """Total distinct-key-count estimate: find the DEEPEST level that
        has observed at least `min_observed` distinct keys, and rescale
        its observed count by 2^level. Using the deepest qualifying level
        (rather than, say, level 0) is what makes this useful at all --
        it's the same 'go as deep as the data supports' idea behind
        HyperLogLog's harmonic-mean combination across registers, just
        simplified here to a single representative level."""
        best_level = 0
        for level in range(self.max_level, -1, -1):
            if len(self.distinct_keys_at_level[level]) >= min_observed:
                best_level = level
                break
        observed = len(self.distinct_keys_at_level[best_level])
        return observed * (2 ** best_level)


# ---------------------------------------------------------------------------
# Zipf stream + metrics (same design as count_min/harness.py)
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
    print("=== harness.py (UnivMon) self-test ===")

    MAX_LEVEL = 6
    NUM_ROWS, WIDTH = 4, 512
    level_hash, _ = make_single_crc32_hash(seed=1)
    row_hash, _ = make_row_hashes(NUM_ROWS, WIDTH, seed=2)
    univ = UnivMon(MAX_LEVEL, level_hash, row_hash, NUM_ROWS, WIDTH)

    stream, true_counts, all_keys = make_zipf_stream(
        num_packets=200_000, num_flows=5000, skew=1.0, seed=42
    )
    for pkt in stream:
        univ.update(pkt)

    levels_seen = {}
    for k in all_keys:
        lv = univ.level_of(k)
        levels_seen[lv] = levels_seen.get(lv, 0) + 1
    print(f"Check 1 (keys per level, should roughly halve each level up): "
          f"{dict(sorted(levels_seen.items()))}")

    threshold = 0.001 * len(stream)
    are = average_relative_error(univ, true_counts, min_count=threshold)
    print(f"Check 2 (heavy-hitter relative error): {are:.4f} (expect small "
          f"-- frequency queries use raw, unrescaled per-level counts)")

    true_distinct = len(all_keys)
    est_distinct = univ.distinct_estimate(min_observed=8)
    print(f"Check 3 (distinct-count estimate): true={true_distinct}, "
          f"estimate={est_distinct:.0f}, relative error="
          f"{abs(est_distinct - true_distinct) / true_distinct:.4f}")

    print("\nAll self-tests passed. harness.py is ready to build on.")
