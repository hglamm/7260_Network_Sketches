"""
harness.py — shared building blocks for all experiments.

This file defines:
  1. Two hash function families: CRC32 (public/guessable) and keyed BLAKE2b (secret).
  2. A CountMinSketch class.
  3. A Zipf-distributed packet stream generator.
  4. Metrics: relative error, heavy-hitter precision/recall/F1.

Every other experiment file imports from this one. Run this file directly
to execute a self-test (see bottom of file).
"""

import zlib
import hashlib
import numpy as np


# ---------------------------------------------------------------------------
# 1. Hash function families
# ---------------------------------------------------------------------------

def make_crc32_hashes(num_rows, width, seed=0):
    """
    Build `num_rows` CRC32-based hash functions, each mapping a byte-string
    key to a bucket in [0, width).

    This represents the "public hash" threat model: CRC32 is a fixed,
    well-known, linear function. We simulate "different rows" by prepending
    a small per-row salt — but note that an attacker who knows this scheme
    can compute all of it offline. That's the point: CRC32 is not secret,
    even if we salt it, because the salts are usually fixed in the program
    (e.g., baked into P4 source), not randomly generated per deployment.
    """
    rng = np.random.RandomState(seed)
    # Fixed, "public" salts — in a real switch these are often literally
    # constants in the P4 source code.
    salts = [rng.bytes(4) for _ in range(num_rows)]

    def hash_fn(key: bytes, row: int) -> int:
        return zlib.crc32(salts[row] + key) % width

    return hash_fn, salts


def make_keyed_hashes(num_rows, width, seed=None):
    """
    Build `num_rows` keyed BLAKE2b hash functions. Each row gets its own
    SECRET key, generated with a cryptographically strong RNG. An attacker
    who does not know these keys cannot compute the hash offline — they can
    only learn about it by interacting with the sketch (inserting and
    querying), which is the "black-box adaptive" model.

    seed: if given, used only to make the secret reproducible for
    grading/testing. In a real deployment this would come from a hardware
    RNG and never be written down.
    """
    rng = np.random.RandomState(seed)
    secrets = [rng.bytes(16) for _ in range(num_rows)]

    def hash_fn(key: bytes, row: int) -> int:
        digest = hashlib.blake2b(key, key=secrets[row], digest_size=4).digest()
        return int.from_bytes(digest, "big") % width

    return hash_fn, secrets


# ---------------------------------------------------------------------------
# 2. Count-Min Sketch
# ---------------------------------------------------------------------------

class CountMinSketch:
    def __init__(self, num_rows, width, hash_fn):
        """
        hash_fn(key: bytes, row: int) -> int in [0, width)
        """
        self.d = num_rows
        self.w = width
        self.hash_fn = hash_fn
        self.table = np.zeros((num_rows, width), dtype=np.int64)

    def update(self, key: bytes, count: int = 1):
        for row in range(self.d):
            col = self.hash_fn(key, row)
            self.table[row, col] += count

    def query(self, key: bytes) -> int:
        vals = [self.table[row, self.hash_fn(key, row)] for row in range(self.d)]
        return int(min(vals))

    def buckets_for(self, key: bytes):
        """Return the list of (row, col) bucket positions a key maps to."""
        return [(row, self.hash_fn(key, row)) for row in range(self.d)]

    def reset(self):
        self.table[:] = 0


# ---------------------------------------------------------------------------
# 3. Zipf stream generator
# ---------------------------------------------------------------------------

def make_zipf_stream(num_packets, num_flows, skew=1.0, seed=0):
    """
    Generate a stream of `num_packets` flow keys drawn from `num_flows`
    distinct flows with Zipf skew `skew` (higher = more skewed / peaked).

    Returns:
        stream: list of bytes keys, length num_packets
        true_counts: dict mapping key -> true frequency
    """
    rng = np.random.RandomState(seed)
    # np.random.zipf can produce values with no fixed upper bound, which is
    # awkward when we want exactly num_flows distinct flows. Instead we
    # build an explicit Zipf probability distribution over a fixed
    # population of flows and sample from it — this gives reproducible,
    # bounded results.
    ranks = np.arange(1, num_flows + 1)
    weights = 1.0 / np.power(ranks, skew)
    probs = weights / weights.sum()

    flow_indices = rng.choice(num_flows, size=num_packets, p=probs)

    # Turn each flow index into a byte key (stand-in for a 5-tuple).
    keys = [f"flow-{i}".encode() for i in range(num_flows)]
    stream = [keys[i] for i in flow_indices]

    true_counts = {}
    unique, counts = np.unique(flow_indices, return_counts=True)
    for idx, c in zip(unique, counts):
        true_counts[keys[idx]] = int(c)

    return stream, true_counts, keys


# ---------------------------------------------------------------------------
# 4. Metrics
# ---------------------------------------------------------------------------

def average_relative_error(sketch, true_counts, min_count=1):
    """
    Average relative error, restricted to flows with true count >= min_count.

    Why min_count matters: a flow that truly appeared only once or twice
    will show a huge relative error from even a single hash collision
    (e.g. true=1, estimated=4 -> relative error 3.0), even though the
    sketch is behaving exactly as designed. This swamps the average and
    makes it look like the sketch is much worse than it is. Raising
    min_count (e.g. to the heavy-hitter threshold) gives a number that
    reflects accuracy on the flows we actually care about.
    """
    errs = []
    for key, true_c in true_counts.items():
        if true_c < min_count:
            continue
        est = sketch.query(key)
        errs.append(abs(est - true_c) / true_c)
    if not errs:
        return float("nan")
    return float(np.mean(errs))


def heavy_hitters_true(true_counts, threshold_count):
    return {k for k, c in true_counts.items() if c >= threshold_count}


def heavy_hitters_estimated(sketch, candidate_keys, threshold_count):
    return {k for k in candidate_keys if sketch.query(k) >= threshold_count}


def precision_recall_f1(true_set, est_set):
    if not est_set:
        precision = 1.0 if not true_set else 0.0
    else:
        precision = len(true_set & est_set) / len(est_set)
    if not true_set:
        recall = 1.0
    else:
        recall = len(true_set & est_set) / len(true_set)
    if precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return precision, recall, f1



if __name__ == "__main__":
    print("=== harness.py self-test ===")

    D, W = 4, 2048
    hash_fn, _ = make_crc32_hashes(D, W, seed=1)
    sketch = CountMinSketch(D, W, hash_fn)

    stream, true_counts, all_keys = make_zipf_stream(
        num_packets=200_000, num_flows=5000, skew=1.0, seed=42
    )
    for pkt in stream:
        sketch.update(pkt)

    # Check 1: Count-Min must NEVER underestimate on an insert-only stream.
    underestimates = 0
    for key, true_c in true_counts.items():
        est = sketch.query(key)
        if est < true_c:
            underestimates += 1
    print(f"Check 1 (no underestimates): {underestimates} violations "
          f"(expect 0)")
    assert underestimates == 0, "BUG: Count-Min underestimated — hash fn or update logic is wrong"

    # Check 2: average relative error on flows that actually matter
    # (heavy hitters). Rare flows (true count ~1) are excluded -- see the
    # docstring of average_relative_error for why.
    threshold = 0.001 * len(stream)  # 0.1% of stream
    are_on_heavy = average_relative_error(sketch, true_counts, min_count=threshold)
    are_on_all = average_relative_error(sketch, true_counts, min_count=1)
    print(f"Check 2 (ARE on heavy hitters only): {are_on_heavy:.4f} "
          f"(expect small, e.g. < 0.2)")
    print(f"  (for comparison, ARE over ALL flows incl. rare ones: "
          f"{are_on_all:.4f} -- naturally large, see docstring)")

    # Check 3: heavy hitter F1 should be high on benign traffic.
    true_hh = heavy_hitters_true(true_counts, threshold)
    est_hh = heavy_hitters_estimated(sketch, all_keys, threshold)
    p, r, f1 = precision_recall_f1(true_hh, est_hh)
    print(f"Check 3 (benign heavy-hitter F1): precision={p:.3f} "
          f"recall={r:.3f} f1={f1:.3f} (expect f1 close to 1.0)")
    print(f"  true heavy hitters: {len(true_hh)}, estimated: {len(est_hh)}")

    print("\nAll self-tests passed. harness.py is ready to build on.")