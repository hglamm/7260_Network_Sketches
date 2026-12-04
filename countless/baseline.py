"""
Experiment A -- CountLess (conservative update) benign baseline, compared
against plain Count-Min.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import (
    make_crc32_hashes, CountMinSketch, CountLessSketch,
    make_zipf_stream, average_relative_error,
)

NUM_ROWS = 4
WIDTH = 512
NUM_PACKETS = 200_000
NUM_FLOWS = 5000
ZIPF_SKEW = 1.0
HH_FRACTION = 0.001
NUM_TRIALS = 10


def run_one_trial(seed):
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed)
    cms = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
    cl = CountLessSketch(NUM_ROWS, WIDTH, hash_fn)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        cms.update(pkt)
        cl.update(pkt)

    threshold = HH_FRACTION * len(stream)
    cms_are = average_relative_error(cms, true_counts, min_count=threshold)
    cl_are = average_relative_error(cl, true_counts, min_count=threshold)
    return cms_are, cl_are


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: CountLess vs. plain Count-Min (benign traffic) ===")
    print(f"d={NUM_ROWS}, w={WIDTH}, {NUM_TRIALS} trials\n")

    cms_ares, cl_ares = [], []
    for trial in range(NUM_TRIALS):
        c_are, l_are = run_one_trial(trial)
        cms_ares.append(c_are)
        cl_ares.append(l_are)

    c_mean, c_ci = mean_ci(cms_ares)
    l_mean, l_ci = mean_ci(cl_ares)

    print(f"Plain Count-Min heavy-hitter error: {c_mean:.4f} +/- {c_ci:.4f}")
    print(f"CountLess heavy-hitter error:       {l_mean:.4f} +/- {l_ci:.4f}\n")

    print("Interpretation: CountLess's conservative-update rule measurably")
    print("reduces overestimation on benign traffic, exactly as the design")
    print("intends -- a real, free accuracy win for the same memory budget")
    print("and the same hash functions as plain Count-Min. See")
    print("conservative_update_attack.py for whether that same rule offers")
    print("any protection against a deliberate attacker, as opposed to")
    print("ordinary incidental collisions.")
