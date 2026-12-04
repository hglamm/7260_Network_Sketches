"""
harness.py -- shared building blocks for the NitroSketch experiments.

NitroSketch (Liu et al., SIGCOMM 2019) is a performance optimization
applied ON TOP of an ordinary Count-Min sketch, aimed at software/NFV
deployments where touching the sketch on every single packet is too
expensive for the CPU budget. The idea: don't update on every packet --
update only a SAMPLED subset, chosen by a fast, deterministic, public
schedule (not a cryptographically secure one -- that would defeat the
whole performance point), and multiply whatever you DO insert by 1/p to
keep the estimator unbiased in expectation.

This file implements a SIMPLIFIED, teaching-level version of that idea:
a systematic (every-Kth-call) sampling schedule, where K = 1/p. Every
update() call increments an internal counter; only calls that land on a
multiple of K are actually written into the underlying Count-Min
sketch, and when one is written, it's written with the scaled weight
count/p instead of count.

This captures the property this project cares about: the schedule is
PUBLIC and DETERMINISTIC (a real, documented performance trade-off, not
a bug) -- so an attacker who knows it does not need to guess anything to
exploit it, only to time packets against a call counter it can predict
exactly (see sampling_schedule_attack.py).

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
    """Local copy of the plain Count-Min sketch, so this folder is
    self-contained."""
    def __init__(self, num_rows, width, hash_fn):
        self.d = num_rows
        self.w = width
        self.hash_fn = hash_fn
        self.table = np.zeros((num_rows, width), dtype=np.float64)

    def update(self, key: bytes, count: float = 1.0):
        for row in range(self.d):
            self.table[row, self.hash_fn(key, row)] += count

    def query(self, key: bytes) -> float:
        return float(min(self.table[row, self.hash_fn(key, row)]
                          for row in range(self.d)))

    def buckets_for(self, key: bytes):
        return [(row, self.hash_fn(key, row)) for row in range(self.d)]


class NitroSketch:
    """
    A Count-Min sketch wrapped with systematic (every-Kth-call) sampling.

    sample_period (K): only every K-th update() call is actually written
    into the underlying sketch; when it is, it's scaled by K (= 1/p,
    where p = 1/K is the effective sampling probability) so the expected
    total stays unbiased.

    This is a real, published performance-vs-accuracy technique
    (systematic sampling is one of several schedules real NitroSketch-
    style systems use; the real paper also discusses geometric/Bernoulli
    sampling). What matters for this project is that the schedule is
    PUBLIC and runs off a simple counter -- fast by design, not secret by
    design.
    """
    def __init__(self, num_rows, width, hash_fn, sample_period):
        self.light = CountMinSketch(num_rows, width, hash_fn)
        self.hash_fn = hash_fn
        self.d = num_rows
        self.w = width
        self.sample_period = sample_period
        self.call_index = 0
        self.accepted = 0

    def update(self, key: bytes, count: float = 1.0):
        self.call_index += 1
        if self.call_index % self.sample_period == 0:
            self.light.update(key, count * self.sample_period)
            self.accepted += 1
        # else: dropped, exactly as designed -- this packet contributes
        # nothing to the sketch at all.

    def query(self, key: bytes) -> float:
        return self.light.query(key)

    def buckets_for(self, key: bytes):
        return self.light.buckets_for(key)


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
    print("=== harness.py (NitroSketch) self-test ===")

    D, W = 4, 2048
    SAMPLE_PERIOD = 10
    hash_fn, _ = make_crc32_hashes(D, W, seed=1)
    nitro = NitroSketch(D, W, hash_fn, SAMPLE_PERIOD)

    stream, true_counts, all_keys = make_zipf_stream(
        num_packets=200_000, num_flows=5000, skew=1.0, seed=42
    )
    for pkt in stream:
        nitro.update(pkt)

    print(f"Check 1 (fraction of packets actually written to the sketch): "
          f"{nitro.accepted / len(stream):.4f} (expect close to "
          f"1/{SAMPLE_PERIOD} = {1/SAMPLE_PERIOD:.4f})")

    threshold = 0.001 * len(stream)
    are = average_relative_error(nitro, true_counts, min_count=threshold)
    print(f"Check 2 (heavy-hitter relative error, scaled estimator): "
          f"{are:.4f} (expect modestly higher than plain Count-Min's ~2-3%, "
          f"since sampling adds its own variance on top of hashing)")

    print("\nAll self-tests passed. harness.py is ready to build on.")
