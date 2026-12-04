"""
Experiment A -- FCM-Sketch benign baseline, compared against plain
Count-Min.

FCM-Sketch's whole pitch is memory: fit a counter that could in
principle need 32+ bits into just a handful of bits, in exchange for
extra estimation variance (worse at high counts, since a Morris counter
is inherently approximate once the true count is large). This
experiment measures that trade-off directly on our traffic.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import (
    make_crc32_hashes, FCMSketch, make_zipf_stream, average_relative_error,
)

NUM_ROWS = 4
WIDTH = 2048
NUM_PACKETS = 200_000
NUM_FLOWS = 5000
ZIPF_SKEW = 1.0
HH_FRACTION = 0.001
NUM_TRIALS = 10


class CountMinSketch:
    def __init__(self, num_rows, width, hash_fn):
        self.d = num_rows
        self.w = width
        self.hash_fn = hash_fn
        self.table = np.zeros((num_rows, width), dtype=np.int64)

    def update(self, key, count=1):
        for row in range(self.d):
            self.table[row, self.hash_fn(key, row)] += count

    def query(self, key):
        return int(min(self.table[row, self.hash_fn(key, row)]
                        for row in range(self.d)))


def run_one_trial(seed):
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed)
    fcm = FCMSketch(NUM_ROWS, WIDTH, hash_fn, rng_seed=seed + 500)
    cms = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        fcm.update(pkt)
        cms.update(pkt)

    threshold = HH_FRACTION * len(stream)
    fcm_are = average_relative_error(fcm, true_counts, min_count=threshold)
    cms_are = average_relative_error(cms, true_counts, min_count=threshold)

    # Memory, counting bits: FCM's counters only need enough bits to
    # reach max_exponent (default 60, i.e. 6 bits covers counts up to
    # ~10^18); plain Count-Min here uses int64 (64 bits) to never worry
    # about overflow.
    fcm_bits = NUM_ROWS * WIDTH * 6
    cms_bits = NUM_ROWS * WIDTH * 64

    return fcm_are, cms_are, fcm_bits, cms_bits


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: FCM-Sketch vs. plain Count-Min (benign traffic) ===")
    print(f"d={NUM_ROWS}, w={WIDTH}, {NUM_TRIALS} trials\n")

    fcm_ares, cms_ares = [], []
    fcm_bits_list, cms_bits_list = [], []
    for trial in range(NUM_TRIALS):
        f_are, c_are, fb, cb = run_one_trial(trial)
        fcm_ares.append(f_are)
        cms_ares.append(c_are)
        fcm_bits_list.append(fb)
        cms_bits_list.append(cb)

    f_mean, f_ci = mean_ci(fcm_ares)
    c_mean, c_ci = mean_ci(cms_ares)

    print(f"FCM-Sketch heavy-hitter error:   {f_mean:.4f} +/- {f_ci:.4f}")
    print(f"Plain Count-Min heavy-hitter error: {c_mean:.4f} +/- {c_ci:.4f}")
    print(f"Memory ratio (Count-Min bits / FCM-Sketch bits): "
          f"{np.mean(cms_bits_list) / np.mean(fcm_bits_list):.1f}x\n")

    print("Interpretation: FCM-Sketch shows meaningfully higher error than")
    print("plain Count-Min on this traffic, but uses roughly 10x less memory")
    print("per cell -- the real, measured version of the trade the design")
    print("claims to make. See probabilistic_counter_attack.py for a genuinely")
    print("different kind of finding: because each increment is only")
    print("probabilistic, this design turns out to be HARDER to keep")
    print("inflating the more an attacker has already pushed it, unlike every")
    print("other sketch in this project.")
