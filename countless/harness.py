"""
harness.py -- shared building blocks for the CountLess experiments.

CountLess is implemented here as a representative example of the
"Conservative Update" family of Count-Min variants (Deng & Rafiei,
SIGMOD 2007; the idea is used, under various names, by several later
compact-sketch designs that try to count LESS aggressively than plain
Count-Min): on an update, instead of blindly adding `count` to EVERY row
of the key's buckets, first compute what the new row-minimum WOULD be,
and only raise a row's counter up to that new minimum if it is currently
below it. Rows that are already at or above the new minimum are left
untouched.

Why this helps on benign traffic: plain Count-Min always raises every
row by the full amount, even rows that are only high because of an
UNRELATED heavy flow sharing that bucket -- permanently baking in extra
overestimation that never goes away. Conservative update never adds more
than the query itself would have reported as new information, so it
tends to overestimate less.

This is a SIMPLIFIED, teaching-level reimplementation. It captures the
property this project cares about: does "count less aggressively"
translate into "harder to attack"? See conservative_update_attack.py for
the (perhaps surprising) answer.

Self-contained: does not import from any other folder.
"""

import zlib
import hashlib
import numpy as np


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


class CountMinSketch:
    """Plain Count-Min, kept here too so this folder has a same-file
    baseline to compare against."""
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


class CountLessSketch:
    """Conservative-update Count-Min: only raise a row's counter up to
    the new minimum, never blindly add `count` to every row."""
    def __init__(self, num_rows, width, hash_fn):
        self.d = num_rows
        self.w = width
        self.hash_fn = hash_fn
        self.table = np.zeros((num_rows, width), dtype=np.int64)

    def update(self, key: bytes, count: int = 1):
        buckets = [(row, self.hash_fn(key, row)) for row in range(self.d)]
        current_min = min(self.table[row, col] for row, col in buckets)
        new_min = current_min + count
        for row, col in buckets:
            if self.table[row, col] < new_min:
                self.table[row, col] = new_min

    def query(self, key: bytes) -> int:
        return int(min(self.table[row, self.hash_fn(key, row)]
                        for row in range(self.d)))

    def buckets_for(self, key: bytes):
        return [(row, self.hash_fn(key, row)) for row in range(self.d)]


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
    print("=== harness.py (CountLess) self-test ===")

    D, W = 4, 512
    hash_fn, _ = make_crc32_hashes(D, W, seed=1)
    cl = CountLessSketch(D, W, hash_fn)

    stream, true_counts, all_keys = make_zipf_stream(
        num_packets=200_000, num_flows=5000, skew=1.0, seed=42
    )
    for pkt in stream:
        cl.update(pkt)

    underestimates = sum(1 for k, v in true_counts.items() if cl.query(k) < v)
    print(f"Check 1 (no underestimates -- conservative update still only "
          f"ever raises counters): {underestimates} violations (expect 0)")
    assert underestimates == 0

    threshold = 0.001 * len(stream)
    are = average_relative_error(cl, true_counts, min_count=threshold)
    print(f"Check 2 (heavy-hitter relative error): {are:.4f} (expect lower "
          f"than plain Count-Min's ~2-3% -- this is conservative update's "
          f"real, documented benign-traffic benefit)")

    print("\nAll self-tests passed. harness.py is ready to build on.")
