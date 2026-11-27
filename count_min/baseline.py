"""
Experiment A -- Benign baseline.

Goal: establish "how good is Count-Min when nobody is attacking it?" This
number is the reference point every later experiment (B, C, D, E) compares
against. If you can't state "under benign Zipf traffic, CMS has X% error
and F1 = Y", you have nothing to say an attack made worse.

What it does:
  1. Builds a Count-Min sketch (CRC32-hashed, "public hash" version).
  2. Feeds it a realistic, skewed (Zipf) benign traffic stream.
  3. Reports: average relative error on heavy hitters, and heavy-hitter
     detection precision/recall/F1.
  4. Repeats over several random seeds and reports mean +/- 95% CI, because
     a single run can get lucky or unlucky.

Run it with:
    python3 exp_A_baseline.py
"""

import numpy as np
from harness import (
    make_crc32_hashes, make_keyed_hashes, CountMinSketch,
    make_zipf_stream, average_relative_error,
    heavy_hitters_true, heavy_hitters_estimated, precision_recall_f1,
)

# ---- Experiment parameters ----------------------
NUM_ROWS = 4            # d: number of hash rows
WIDTH = 2048             # w: counters per row
NUM_PACKETS = 200_000    # length of the traffic stream
NUM_FLOWS = 5000         # number of distinct flows
ZIPF_SKEW = 1.0          # higher = more skewed (a few flows dominate)
HH_FRACTION = 0.001      # a flow counting as a "heavy hitter" if it's
                         # >= 0.1% of total traffic
NUM_TRIALS = 10          # repeat with different seeds for a confidence interval


def run_one_trial(seed, hash_builder):
    hash_fn, _ = hash_builder(NUM_ROWS, WIDTH, seed=seed)
    sketch = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        sketch.update(pkt)

    threshold = HH_FRACTION * len(stream)
    are = average_relative_error(sketch, true_counts, min_count=threshold)

    true_hh = heavy_hitters_true(true_counts, threshold)
    est_hh = heavy_hitters_estimated(sketch, all_keys, threshold)
    _, _, f1 = precision_recall_f1(true_hh, est_hh)

    return are, f1


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    # 95% CI using the normal approximation: 1.96 * stderr
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print(f"=== Experiment A: Benign baseline ===")
    print(f"d={NUM_ROWS} rows, w={WIDTH} counters/row, "
          f"{NUM_PACKETS} packets, {NUM_FLOWS} flows, zipf skew={ZIPF_SKEW}")
    print(f"Running {NUM_TRIALS} trials for each hash family...\n")

    for name, builder in [("CRC32 (public hash)", make_crc32_hashes),
                           ("Keyed BLAKE2b (secret hash)", make_keyed_hashes)]:
        ares, f1s = [], []
        for trial in range(NUM_TRIALS):
            are, f1 = run_one_trial(seed=trial, hash_builder=builder)
            ares.append(are)
            f1s.append(f1)

        are_mean, are_ci = mean_ci(ares)
        f1_mean, f1_ci = mean_ci(f1s)
        print(f"[{name}]")
        print(f"  Heavy-hitter relative error: {are_mean:.4f} +/- {are_ci:.4f} (95% CI)")
        print(f"  Heavy-hitter F1:             {f1_mean:.4f} +/- {f1_ci:.4f} (95% CI)")
        print()

    print("Interpretation: on BENIGN traffic, CRC32 and a keyed hash should")
    print("perform about the same -- the hash family only matters once an")
    print("attacker starts choosing inputs to exploit it (Experiments B-D).")