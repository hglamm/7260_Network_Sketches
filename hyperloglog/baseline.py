"""
Experiment A -- HyperLogLog benign baseline.

Same role as count_min/baseline.py: establish "how accurate is HLL's
cardinality estimate when nobody is attacking it?" for both hash families,
so later attack experiments have something to compare against.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import make_crc32_hash, make_keyed_hash, HyperLogLog, make_distinct_stream

B_BITS = 10          # 1024 registers
TRUE_N = 50_000      # true number of distinct flows
NUM_TRIALS = 10


def run_one_trial(seed, hash_builder):
    hash_fn, _ = hash_builder(seed=seed)
    hll = HyperLogLog(B_BITS, hash_fn)
    keys = make_distinct_stream(TRUE_N, seed=seed + 1000)
    for k in keys:
        hll.add(k)
    est = hll.estimate()
    return (est - TRUE_N) / TRUE_N  # signed relative error


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: HyperLogLog benign baseline ===")
    print(f"m=2^{B_BITS}={1<<B_BITS} registers, true distinct count={TRUE_N}, "
          f"{NUM_TRIALS} trials\n")

    theoretical_std_err = 1.04 / np.sqrt(1 << B_BITS)
    print(f"Theoretical standard error (1.04/sqrt(m)): {theoretical_std_err:.4f}\n")

    for name, builder in [("CRC32 (public hash)", make_crc32_hash),
                           ("Keyed BLAKE2b (secret hash)", make_keyed_hash)]:
        errs = [run_one_trial(trial, builder) for trial in range(NUM_TRIALS)]
        mean_err, ci = mean_ci(errs)
        print(f"[{name}]")
        print(f"  Signed relative error: {mean_err:+.4f} +/- {ci:.4f} (95% CI)")
        print(f"  (should be close to 0, with spread near the theoretical "
              f"std err of {theoretical_std_err:.4f})\n")

    print("Interpretation: on BENIGN, non-sequential traffic, CRC32 and a")
    print("keyed hash should both be close to unbiased. (We deliberately")
    print("avoid sequential flow keys here -- see the comment in")
    print("make_distinct_stream() in harness.py for why that matters.)")