"""
harness.py -- shared building blocks for the SALSA-CMS experiments.

SALSA (Ben Basat et al., ICDE 2021) is not a standalone sketch -- it's a
counter-resizing FRAMEWORK you wrap around an existing sketch to save
memory. The idea: start with small counters (here, 8-bit, max value 255,
vs. Count-Min's usual 32/64-bit counters) to use less memory per cell.
When a counter is about to overflow, instead of saturating or crashing,
MERGE it with a neighboring counter: from then on, the two original
buckets share one combined (bigger) counter. This gives you most of a
big counter's range, most of the time, while using a fraction of the
memory -- as long as merges stay reasonably rare.

This file implements a SIMPLIFIED SALSA-CMS: pairs of adjacent columns
(2i, 2i+1) in each row share a merge decision. Before a merge, the two
columns are independent small counters, exactly like Count-Min. After a
merge (triggered the first time either counter would overflow), BOTH
columns in the pair report the SAME shared value -- any key hashing to
either column of a merged pair is now indistinguishable from any key
hashing to its partner, in that row.

This is a teaching simplification of the real SALSA algorithm (which
supports chains of merges and more nuanced "borrowing" logic), but it
captures the property this project cares about: merging is TRIGGERED BY
TRAFFIC VOLUME, and it collapses two previously-independent buckets into
one shared bucket. That is a brand-new attack surface Count-Min alone
doesn't have (see merge_exploit_attack.py).

Self-contained: does not import from the count_min folder.
"""

import zlib
import hashlib
import numpy as np


# ---------------------------------------------------------------------------
# 1. Hash functions (identical in spirit to count_min/harness.py, duplicated
#    here so this folder stands alone)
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


# ---------------------------------------------------------------------------
# 2. Plain Count-Min (kept here too, so SALSA has a same-folder baseline to
#    compare against without cross-importing).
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
# 3. SALSA-CMS (simplified, as described above)
# ---------------------------------------------------------------------------

class SalsaCMS:
    def __init__(self, num_rows, width, hash_fn, overflow_threshold=50):
        """
        width must be even (columns are merged in pairs: (0,1), (2,3), ...).
        overflow_threshold: the small-counter "ceiling" that triggers a
        merge the first time a column would exceed it. Lower = merges
        happen sooner (more space saved, but more resolution lost sooner);
        higher = behaves more like plain Count-Min for longer.
        """
        assert width % 2 == 0, "width must be even for column pairing"
        self.d = num_rows
        self.w = width
        self.hash_fn = hash_fn
        self.thresh = overflow_threshold
        self.table = np.zeros((num_rows, width), dtype=np.int64)
        self.merged = np.zeros((num_rows, width // 2), dtype=bool)

    def _pair_of(self, col):
        return col // 2

    def update(self, key: bytes, count: int = 1):
        for row in range(self.d):
            col = self.hash_fn(key, row)
            pair = self._pair_of(col)
            if self.merged[row, pair]:
                # Shared counter: stored at the pair's even-indexed slot,
                # mirrored into the odd slot so query() can read either.
                shared_idx = pair * 2
                self.table[row, shared_idx] += count
                self.table[row, shared_idx + 1] = self.table[row, shared_idx]
            else:
                self.table[row, col] += count
                if self.table[row, col] > self.thresh:
                    partner = col ^ 1  # the other column in this pair
                    combined = self.table[row, col] + self.table[row, partner]
                    self.merged[row, pair] = True
                    self.table[row, pair * 2] = combined
                    self.table[row, pair * 2 + 1] = combined

    def query(self, key: bytes) -> int:
        vals = []
        for row in range(self.d):
            col = self.hash_fn(key, row)
            pair = self._pair_of(col)
            if self.merged[row, pair]:
                vals.append(self.table[row, pair * 2])
            else:
                vals.append(self.table[row, col])
        return int(min(vals))

    def buckets_for(self, key: bytes):
        return [(row, self.hash_fn(key, row)) for row in range(self.d)]

    def merge_fraction(self) -> float:
        """What fraction of column-pairs have merged so far, across all
        rows -- a direct measurement of how much resolution has been
        given up in exchange for not overflowing."""
        return float(self.merged.mean())

    def bytes_used(self) -> int:
        """
        A rough memory accounting: unmerged cells cost 1 byte (fits in
        the overflow_threshold, e.g. <= 255), merged PAIRS cost one
        shared, wider counter (here we charge 4 bytes per merged pair,
        a generous upper bound for a counter that must now hold sums
        beyond 255). This is a simplification for illustration, not a
        bit-exact accounting -- say so if you use this number in the
        report.
        """
        num_pairs = self.d * (self.w // 2)
        merged_pairs = int(self.merged.sum())
        unmerged_pairs = num_pairs - merged_pairs
        return unmerged_pairs * 2 * 1 + merged_pairs * 4  # 2 cols x 1 byte, or 1 shared x 4 bytes


# ---------------------------------------------------------------------------
# 4. Zipf stream generator (same design as count_min/harness.py)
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
    print("=== harness.py (SALSA-CMS) self-test ===")

    D, W = 4, 2048
    hash_fn, _ = make_crc32_hashes(D, W, seed=1)
    salsa = SalsaCMS(D, W, hash_fn, overflow_threshold=50)

    stream, true_counts, all_keys = make_zipf_stream(
        num_packets=200_000, num_flows=5000, skew=1.0, seed=42
    )
    for pkt in stream:
        salsa.update(pkt)

    # Check 1: no underestimates (merging should never make the sketch
    # report LESS than the true count -- it only combines counts, never
    # discards them).
    underestimates = 0
    for key, true_c in true_counts.items():
        if salsa.query(key) < true_c:
            underestimates += 1
    print(f"Check 1 (no underestimates): {underestimates} violations (expect 0)")
    assert underestimates == 0

    # Check 2: some merges actually happened (otherwise overflow_threshold
    # is too high to be testing anything, given this traffic volume).
    frac = salsa.merge_fraction()
    print(f"Check 2 (merge fraction): {frac:.4f} of column-pairs have merged "
          f"(expect > 0 -- if 0, lower overflow_threshold or raise traffic volume)")
    assert frac > 0, "No merges occurred -- increase traffic or lower overflow_threshold"

    # Check 3: accuracy on heavy hitters still reasonable despite merging.
    threshold = 0.001 * len(stream)
    are = average_relative_error(salsa, true_counts, min_count=threshold)
    print(f"Check 3 (heavy-hitter relative error): {are:.4f} "
          f"(expect small, e.g. < 0.3 -- some accuracy loss from merging is normal)")

    print("\nAll self-tests passed. harness.py is ready to build on.")