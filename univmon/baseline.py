"""
Experiment A -- UnivMon benign baseline: heavy-hitter frequency accuracy
AND distinct-count accuracy, on the same benign traffic.

UnivMon's pitch is "one structure, many kinds of analytics." This
experiment checks both of the query types this folder implements before
anything adversarial happens:
  1. Per-key frequency (how much did flow X send) via the key's own
     pyramid level's Count-Min sketch.
  2. Total distinct-key count across the whole stream, via the deepest
     pyramid level with enough observed keys, rescaled by 2^level.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import (
    make_single_crc32_hash, make_row_hashes, UnivMon,
    make_zipf_stream, average_relative_error,
)

MAX_LEVEL = 6
NUM_ROWS, WIDTH = 4, 512
NUM_PACKETS = 200_000
NUM_FLOWS = 5000
ZIPF_SKEW = 1.0
HH_FRACTION = 0.001
MIN_OBSERVED = 8
NUM_TRIALS = 10


def run_one_trial(seed):
    level_hash, _ = make_single_crc32_hash(seed=seed)
    row_hash, _ = make_row_hashes(NUM_ROWS, WIDTH, seed=seed + 100)
    univ = UnivMon(MAX_LEVEL, level_hash, row_hash, NUM_ROWS, WIDTH)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        univ.update(pkt)

    threshold = HH_FRACTION * len(stream)
    freq_are = average_relative_error(univ, true_counts, min_count=threshold)

    true_distinct = len(all_keys)
    est_distinct = univ.distinct_estimate(min_observed=MIN_OBSERVED)
    distinct_err = abs(est_distinct - true_distinct) / true_distinct

    return freq_are, distinct_err


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: UnivMon benign baseline ===")
    print(f"max_level={MAX_LEVEL}, per-level d={NUM_ROWS}, w={WIDTH}, "
          f"{NUM_TRIALS} trials\n")

    freq_ares, distinct_errs = [], []
    for trial in range(NUM_TRIALS):
        f_are, d_err = run_one_trial(trial)
        freq_ares.append(f_are)
        distinct_errs.append(d_err)

    f_mean, f_ci = mean_ci(freq_ares)
    d_mean, d_ci = mean_ci(distinct_errs)

    print(f"Heavy-hitter frequency relative error: {f_mean:.4f} +/- {f_ci:.4f}")
    print(f"Distinct-key-count relative error:     {d_mean:.4f} +/- {d_ci:.4f}\n")

    print("Interpretation: both query types work reasonably well on benign")
    print("traffic. The frequency query needs no rescaling at all -- a key's")
    print("whole volume lands at one level undiluted. The distinct-count")
    print("query DOES rely on the 2^level rescale, and is accurate here")
    print("precisely because the attacker hasn't yet tried to make that")
    print("rescale work against the defender -- see")
    print("level_rescaling_attack.py for what happens when it does.")
