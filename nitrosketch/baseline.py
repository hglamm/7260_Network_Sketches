"""
Experiment A -- NitroSketch benign baseline, compared against plain
Count-Min.

NitroSketch's whole pitch is: skip 9 out of every 10 packets (say), scale
up the 1 you keep, and save real CPU cycles at the cost of some extra
variance. This experiment checks the size of that cost on benign
traffic before anything adversarial happens.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import (
    make_crc32_hashes, CountMinSketch, NitroSketch,
    make_zipf_stream, average_relative_error,
)

NUM_ROWS = 4
WIDTH = 2048
NUM_PACKETS = 200_000
NUM_FLOWS = 5000
ZIPF_SKEW = 1.0
HH_FRACTION = 0.001
SAMPLE_PERIOD = 10
NUM_TRIALS = 10


def run_one_trial(seed):
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed)
    cms = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
    nitro = NitroSketch(NUM_ROWS, WIDTH, hash_fn, SAMPLE_PERIOD)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        cms.update(pkt)
        nitro.update(pkt)

    threshold = HH_FRACTION * len(stream)
    cms_are = average_relative_error(cms, true_counts, min_count=threshold)
    nitro_are = average_relative_error(nitro, true_counts, min_count=threshold)
    return cms_are, nitro_are


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: NitroSketch vs. plain Count-Min (benign traffic) ===")
    print(f"d={NUM_ROWS}, w={WIDTH}, sample_period={SAMPLE_PERIOD} "
          f"(samples ~{100/SAMPLE_PERIOD:.0f}% of packets), {NUM_TRIALS} trials\n")

    cms_ares, nitro_ares = [], []
    for trial in range(NUM_TRIALS):
        c_are, n_are = run_one_trial(trial)
        cms_ares.append(c_are)
        nitro_ares.append(n_are)

    c_mean, c_ci = mean_ci(cms_ares)
    n_mean, n_ci = mean_ci(nitro_ares)

    print(f"Plain Count-Min heavy-hitter error:  {c_mean:.4f} +/- {c_ci:.4f}")
    print(f"NitroSketch heavy-hitter error:      {n_mean:.4f} +/- {n_ci:.4f}")
    print(f"NitroSketch touches the underlying sketch on only "
          f"1/{SAMPLE_PERIOD} = {100/SAMPLE_PERIOD:.0f}% of packets -- a real, "
          f"direct CPU-cost saving.\n")

    print("Interpretation: NitroSketch trades some extra estimation error")
    print("(from only seeing a sampled subset of traffic) for a large")
    print(f"reduction in per-packet work ({SAMPLE_PERIOD}x fewer sketch")
    print("touches). On benign traffic, that trade looks reasonable -- the")
    print("error increase is noticeable but not dramatic. The real risk isn't")
    print("the sampling itself, it's that the SCHEDULE deciding which packets")
    print("get sampled is public and deterministic -- see")
    print("sampling_schedule_attack.py for what an attacker who knows that")
    print("schedule can do with it.")
