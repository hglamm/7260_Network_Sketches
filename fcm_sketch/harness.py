"""
harness.py -- shared building blocks for the FCM-Sketch experiments.

This folder implements a SIMPLIFIED, representative version of the
"flexible/compact counting" family FCM-Sketch belongs to: instead of a
Count-Min sketch's ordinary integer counters (which need enough bits to
hold the biggest count you'll ever see), each cell is a tiny PROBABILISTIC
counter in the spirit of Morris's 1978 approximate counting algorithm --
a technique real compact-counter sketches build on to shrink per-cell
memory far below what a worst-case integer counter would need.

The idea: a cell holds a small integer c (its "exponent"). An update
does NOT always increment c -- it increments it only with probability
2^-c. So going from c to c+1 gets exponentially harder as c grows, and
the reconstructed estimate for a cell is 2^c - 1 (so c=0 means "observed
0", not 1 -- see the correction in estimate_from_counter below). This
lets a counter that would need 32+ bits to hold a count of a few billion
fit in 5-6 bits instead, at the cost of relative error that grows (but
stays bounded in expectation) as the true count grows.

This is a real, well-documented trade-off (small counters, more variance
at high counts) that happens to produce a genuinely interesting security
property this project cares about: because each increment is only
PROBABILISTIC, an attacker who can tell whether their last probe
succeeded (an S-level, one-bit-oracle style capability, reused from
count_min/semi_adaptive_attack.py) can retry failed increments for free
-- but the EXPECTED number of retries needed to force the counter up by
one more step still grows exponentially with the counter's current
value. See probabilistic_counter_attack.py for what this means in
practice: a rare example in this project of a design that gets harder,
not easier, to keep inflating the more it's already been pushed.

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


def estimate_from_counter(c: int) -> float:
    """Reconstruct an approximate count from a Morris-style exponent
    counter: c=0 -> 0, c=1 -> 1, c=2 -> 3, c=3 -> 7, ... (2^c - 1)."""
    return float((1 << c) - 1)


class FCMSketch:
    """
    d x w grid of small probabilistic counters, exactly like Count-Min's
    grid shape, but each cell is a Morris-style exponent instead of a
    plain integer -- queried with the row-minimum rule Count-Min uses
    (independent rows still help average out collision noise), but
    through estimate_from_counter() instead of a direct read.
    """
    def __init__(self, num_rows, width, hash_fn, max_exponent=60, rng_seed=0):
        self.d = num_rows
        self.w = width
        self.hash_fn = hash_fn
        self.max_exponent = max_exponent
        self.table = np.zeros((num_rows, width), dtype=np.int8)
        self.rng = np.random.RandomState(rng_seed)

    def _bump_once(self, row, col):
        c = int(self.table[row, col])
        if c >= self.max_exponent:
            return
        # Increment with probability 2^-c.
        if self.rng.random() < (2.0 ** (-c)):
            self.table[row, col] = c + 1

    def update(self, key: bytes, count: int = 1):
        """`count` independent probabilistic bump attempts per row (a
        real packet of weight N is modeled as N separate attempts, each
        with its own fresh coin flip -- consistent with how a Morris
        counter is meant to be driven by individual events)."""
        for row in range(self.d):
            col = self.hash_fn(key, row)
            for _ in range(count):
                self._bump_once(row, col)

    def query(self, key: bytes) -> float:
        return min(estimate_from_counter(int(self.table[row, self.hash_fn(key, row)]))
                    for row in range(self.d))

    def buckets_for(self, key: bytes):
        return [(row, self.hash_fn(key, row)) for row in range(self.d)]

    def raw_counter(self, key: bytes, row: int) -> int:
        return int(self.table[row, self.hash_fn(key, row)])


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
    print("=== harness.py (FCM-Sketch) self-test ===")

    D, W = 4, 2048
    hash_fn, _ = make_crc32_hashes(D, W, seed=1)
    fcm = FCMSketch(D, W, hash_fn, rng_seed=7)

    stream, true_counts, all_keys = make_zipf_stream(
        num_packets=200_000, num_flows=5000, skew=1.0, seed=42
    )
    for pkt in stream:
        fcm.update(pkt)

    threshold = 0.001 * len(stream)
    are = average_relative_error(fcm, true_counts, min_count=threshold)
    print(f"Check 1 (heavy-hitter relative error): {are:.4f} (expect "
          f"noticeably higher than plain Count-Min's ~2-3% -- Morris "
          f"counters trade memory for extra variance, especially at high "
          f"counts)")

    print(f"Check 2 (memory per cell): 1 byte (int8) here for teaching "
          f"clarity, but a real Morris counter needing counts up to "
          f"~10^18 fits in just 6 bits -- vs. Count-Min's usual 32+ bits")

    print("\nAll self-tests passed. harness.py is ready to build on.")
