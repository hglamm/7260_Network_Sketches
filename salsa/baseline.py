"""
Experiment A -- SALSA-CMS benign baseline, compared against plain Count-Min.

The whole point of SALSA is a memory-vs-accuracy tradeoff: smaller
counters (less memory) that merge under pressure (some accuracy lost).
This experiment checks whether that tradeoff is actually worth it on our
traffic, before we touch anything adversarial.

What it does:
  1. Runs plain Count-Min (standard, generously-sized int64 counters) and
     SALSA-CMS (8-bit counters, merging on overflow) on the SAME benign
     Zipf traffic.
  2. Reports heavy-hitter relative error for both, plus SALSA's merge
     fraction and a rough memory-usage comparison.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import (
    make_crc32_hashes, CountMinSketch, SalsaCMS,
    make_zipf_stream, average_relative_error,
)

NUM_ROWS = 4
WIDTH = 2048
NUM_PACKETS = 200_000
NUM_FLOWS = 5000
ZIPF_SKEW = 1.0
HH_FRACTION = 0.001
OVERFLOW_THRESHOLD = 50
NUM_TRIALS = 10


def run_one_trial(seed):
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed)
    cms = CountMinSketch(NUM_ROWS, WIDTH, hash_fn)
    salsa = SalsaCMS(NUM_ROWS, WIDTH, hash_fn, overflow_threshold=OVERFLOW_THRESHOLD)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        cms.update(pkt)
        salsa.update(pkt)

    threshold = HH_FRACTION * len(stream)
    cms_are = average_relative_error(cms, true_counts, min_count=threshold)
    salsa_are = average_relative_error(salsa, true_counts, min_count=threshold)
    merge_frac = salsa.merge_fraction()

    # Rough memory comparison: plain CMS here uses int64 (8 bytes) per
    # cell -- generous, but a realistic "don't worry about overflow"
    # baseline. SALSA uses 1 byte per unmerged cell, ~4 bytes per merged
    # pair (see bytes_used() docstring for caveats on this estimate).
    cms_bytes = NUM_ROWS * WIDTH * 8
    salsa_bytes = salsa.bytes_used()

    return cms_are, salsa_are, merge_frac, cms_bytes, salsa_bytes


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: SALSA-CMS vs. plain Count-Min (benign traffic) ===")
    print(f"d={NUM_ROWS}, w={WIDTH}, overflow_threshold={OVERFLOW_THRESHOLD}, "
          f"{NUM_TRIALS} trials\n")

    cms_ares, salsa_ares, merge_fracs = [], [], []
    cms_bytes_list, salsa_bytes_list = [], []
    for trial in range(NUM_TRIALS):
        c_are, s_are, mf, cb, sb = run_one_trial(trial)
        cms_ares.append(c_are)
        salsa_ares.append(s_are)
        merge_fracs.append(mf)
        cms_bytes_list.append(cb)
        salsa_bytes_list.append(sb)

    cms_mean, cms_ci = mean_ci(cms_ares)
    salsa_mean, salsa_ci = mean_ci(salsa_ares)
    mf_mean, mf_ci = mean_ci(merge_fracs)

    print(f"Plain Count-Min heavy-hitter error:  {cms_mean:.4f} +/- {cms_ci:.4f}")
    print(f"SALSA-CMS heavy-hitter error:        {salsa_mean:.4f} +/- {salsa_ci:.4f}")
    print(f"SALSA merge fraction:                {mf_mean:.4f} +/- {mf_ci:.4f} "
          f"of column-pairs merged\n")

    print(f"Plain Count-Min memory (generous int64 counters): "
          f"{np.mean(cms_bytes_list):.0f} bytes")
    print(f"SALSA-CMS memory (approx, see bytes_used() docstring): "
          f"{np.mean(salsa_bytes_list):.0f} bytes")
    print(f"Memory ratio (CMS / SALSA): "
          f"{np.mean(cms_bytes_list) / np.mean(salsa_bytes_list):.2f}x\n")

    print("Interpretation: SALSA-CMS should show somewhat higher error than")
    print("plain Count-Min (merging throws away resolution) but use")
    print("noticeably less memory. Whether that tradeoff is 'worth it' is")
    print("exactly the kind of cost-vs-accuracy judgment call your report's")
    print("defense-cost table is meant to make explicit -- this experiment")
    print("gives you real numbers for that specific row instead of only the")
    print("paper's claims.")