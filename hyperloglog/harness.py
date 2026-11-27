"""
harness.py -- shared building blocks for the HyperLogLog (HLL) experiments.

HLL estimates the number of DISTINCT items in a stream (cardinality), not
per-item frequency like Count-Min. Structurally it's the opposite kind of
sketch: instead of summing counters, it keeps, per register, the longest
run of leading zero bits ever seen in a hashed item's value. A long run is
rare, so "the longest run we've seen" is a signal of how many distinct
items we must have hashed to see something that rare.

This file is self-contained (does not import anything from the count_min
folder) so this directory can be handed to someone on its own.
"""

import zlib
import hashlib
import numpy as np


# ---------------------------------------------------------------------------
# 1. Hash functions -- a SINGLE 32-bit hash per item (unlike Count-Min's d
#    separate row-hashes), since HLL only ever uses one hash per item.
# ---------------------------------------------------------------------------

def make_crc32_hash(seed=0):
    """Public/guessable hash: fixed CRC32 with a fixed, known salt."""
    rng = np.random.RandomState(seed)
    salt = rng.bytes(4)

    def hash_fn(key: bytes) -> int:
        return zlib.crc32(salt + key) & 0xFFFFFFFF

    return hash_fn, salt


def make_keyed_hash(seed=None):
    """Secret/keyed hash: BLAKE2b with a random 16-byte key the attacker
    never sees."""
    rng = np.random.RandomState(seed)
    secret = rng.bytes(16)

    def hash_fn(key: bytes) -> int:
        digest = hashlib.blake2b(key, key=secret, digest_size=4).digest()
        return int.from_bytes(digest, "big")

    return hash_fn, secret


# ---------------------------------------------------------------------------
# 2. HyperLogLog
# ---------------------------------------------------------------------------

class HyperLogLog:
    HASH_BITS = 32  # our hash functions above always produce 32-bit output

    def __init__(self, b_bits, hash_fn):
        """
        b_bits: log2(number of registers). E.g. b_bits=10 -> 1024 registers.
        hash_fn: bytes -> 32-bit int
        """
        self.b = b_bits
        self.m = 1 << b_bits
        self.hash_fn = hash_fn
        self.registers = np.zeros(self.m, dtype=np.int8)
        self.remaining_bits = self.HASH_BITS - b_bits

    def _register_and_rank(self, key: bytes):
        """
        Split a key's hash into (register index, rank), where rank is the
        position of the first 1-bit (from the top) in the remaining bits,
        plus 1. A "rank" of k happens with probability ~2^-k -- rare ranks
        are exactly what make a high register value meaningful.
        """
        h = self.hash_fn(key)
        idx = h >> self.remaining_bits
        w = h & ((1 << self.remaining_bits) - 1)
        if w == 0:
            rank = self.remaining_bits + 1
        else:
            rank = 1
            mask = 1 << (self.remaining_bits - 1)
            while not (w & mask):
                rank += 1
                mask >>= 1
        return idx, rank

    def add(self, key: bytes):
        idx, rank = self._register_and_rank(key)
        if rank > self.registers[idx]:
            self.registers[idx] = rank

    def estimate(self) -> float:
        """Standard HLL cardinality estimator with small/large-range
        correction (Flajolet et al. 2007)."""
        m = self.m
        if m >= 128:
            alpha = 0.7213 / (1 + 1.079 / m)
        elif m == 64:
            alpha = 0.709
        elif m == 32:
            alpha = 0.697
        else:
            alpha = 0.673

        inv_sum = np.sum(2.0 ** (-self.registers.astype(np.float64)))
        raw = alpha * m * m / inv_sum

        if raw <= 2.5 * m:
            zeros = int(np.sum(self.registers == 0))
            if zeros > 0:
                return m * np.log(m / zeros)  # linear-counting correction
            return raw
        two_32 = 2.0 ** 32
        if raw <= two_32 / 30:
            return raw
        return -two_32 * np.log(1 - raw / two_32)  # large-range correction

    def reset(self):
        self.registers[:] = 0


# ---------------------------------------------------------------------------
# 3. Benign distinct-item stream generator
# ---------------------------------------------------------------------------

def make_distinct_stream(num_distinct, seed=0):
    """
    num_distinct genuinely distinct keys, built from RANDOM tokens rather
    than sequential integers ("flow-0", "flow-1", ...).

    This matters more than it sounds: during development we found that
    CRC32 has measurably poor bit diffusion on sequential/structured
    inputs -- hashing "flow-0", "flow-1", "flow-2", ... through CRC32
    produced register-rank correlations that biased HLL's cardinality
    estimate upward by ~19% on BENIGN traffic (verified: a keyed hash on
    the identical sequential keys showed no such bias, ~0% mean error,
    confirming CRC32 itself was the cause, not the HLL estimator -- see
    exp notes). Real network flow keys (5-tuples) are not sequential
    integers, so we use random tokens here for a fair, representative
    benign baseline. Worth a sentence in the report: CRC32's weak
    diffusion on structured input is itself a small, separate finding,
    distinct from (but related to) the adversarial attacks this project
    focuses on.
    """
    rng = np.random.RandomState(seed)
    keys = [rng.bytes(8) for _ in range(num_distinct)]
    return keys


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=== harness.py (HyperLogLog) self-test ===")

    B_BITS = 10  # 1024 registers
    hash_fn, _ = make_crc32_hash(seed=1)
    hll = HyperLogLog(B_BITS, hash_fn)

    true_n = 50_000
    keys = make_distinct_stream(true_n, seed=42)
    for k in keys:
        hll.add(k)

    est = hll.estimate()
    rel_err = abs(est - true_n) / true_n
    expected_std_err = 1.04 / np.sqrt(hll.m)

    print(f"True distinct count: {true_n}")
    print(f"HLL estimate:        {est:.1f}")
    print(f"Relative error:      {rel_err:.4f} "
          f"(theoretical std err ~ {expected_std_err:.4f}, so a few multiples "
          f"of that is a normal single-run result)")

    assert rel_err < 0.15, "Estimate is way off -- check the rank/estimator math"
    print("\nSelf-test passed. harness.py is ready to build on.")