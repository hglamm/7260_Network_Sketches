"""
Experiment A -- HashPipe benign baseline, compared against plain
Count-Min.

HashPipe is a fundamentally different trade than Count-Min: instead of
"small error on everyone, always an overestimate," it gives "exact
answers for the flows that survive the pipeline, and an exact ZERO for
anything that doesn't" -- a one-sided error in the OPPOSITE direction. A
single experiment can show both halves of that trade.

What it does:
  1. Runs plain Count-Min and HashPipe on the SAME benign Zipf traffic.
  2. Reports, for HashPipe, how many of the true top-K flows are tracked
     exactly, and separately, what fraction of genuinely-active small
     flows get reported as a flat, incorrect zero.
  3. Reports Count-Min's usual heavy-hitter relative error as the
     familiar point of comparison.

Run it with:
    python3 baseline.py
"""

import zlib
import numpy as np
from harness import (
    make_stage_hashes, HashPipe, make_zipf_stream, average_relative_error,
)

NUM_STAGES = 4
WIDTH = 512
NUM_ROWS_CMS = 4
WIDTH_CMS = 2048
NUM_PACKETS = 200_000
NUM_FLOWS = 5000
ZIPF_SKEW = 1.0
HH_FRACTION = 0.001
SMALL_FLOW_MAX_TRUE = 3
NUM_TRIALS = 10


class CountMinSketch:
    """Local copy so this folder is self-contained."""
    def __init__(self, num_rows, width, seed):
        rng = np.random.RandomState(seed)
        self.salts = [rng.bytes(4) for _ in range(num_rows)]
        self.d = num_rows
        self.w = width
        self.table = np.zeros((num_rows, width), dtype=np.int64)

    def _col(self, key, row):
        return zlib.crc32(self.salts[row] + key) % self.w

    def update(self, key, count=1):
        for row in range(self.d):
            self.table[row, self._col(key, row)] += count

    def query(self, key):
        return int(min(self.table[row, self._col(key, row)]
                        for row in range(self.d)))


def run_one_trial(seed):
    hash_fn, _ = make_stage_hashes(NUM_STAGES, seed=seed)
    hp = HashPipe(NUM_STAGES, WIDTH, hash_fn)
    cms = CountMinSketch(NUM_ROWS_CMS, WIDTH_CMS, seed=seed + 100)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        hp.update(pkt)
        cms.update(pkt)

    top10 = sorted(true_counts, key=true_counts.get, reverse=True)[:10]
    hp_top10_exact = sum(1 for k in top10 if hp.query(k) == true_counts[k])

    small_flows = [k for k, v in true_counts.items() if v <= SMALL_FLOW_MAX_TRUE]
    hp_false_zeros = sum(1 for k in small_flows if hp.query(k) == 0)

    threshold = HH_FRACTION * len(stream)
    cms_are = average_relative_error(cms, true_counts, min_count=threshold)

    return hp_top10_exact, hp_false_zeros, len(small_flows), cms_are, hp.dropped_events


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: HashPipe vs. plain Count-Min (benign traffic) ===")
    print(f"stages={NUM_STAGES}, width={WIDTH}, {NUM_TRIALS} trials\n")

    top10_exacts, false_zero_counts, small_flow_counts = [], [], []
    cms_ares, drops = [], []
    for trial in range(NUM_TRIALS):
        t10, fz, nsmall, c_are, dropped = run_one_trial(trial)
        top10_exacts.append(t10)
        false_zero_counts.append(fz)
        small_flow_counts.append(nsmall)
        cms_ares.append(c_are)
        drops.append(dropped)

    c_mean, c_ci = mean_ci(cms_ares)
    false_zero_rate = np.sum(false_zero_counts) / np.sum(small_flow_counts)

    print(f"HashPipe: true top-10 flows tracked EXACTLY: "
          f"{np.mean(top10_exacts):.1f} / 10 on average")
    print(f"HashPipe: small flows (true count <= {SMALL_FLOW_MAX_TRUE}) "
          f"reported as a flat, wrong ZERO: {false_zero_rate*100:.1f}% "
          f"of them (this is HashPipe's one-sided UNDERcount failure mode)")
    print(f"HashPipe: drop-off-the-pipeline events per trial: "
          f"{np.mean(drops):.0f}")
    print(f"Plain Count-Min heavy-hitter relative error (same traffic): "
          f"{c_mean:.4f} +/- {c_ci:.4f} (Count-Min NEVER underestimates, by "
          f"design -- it just gets noisy on small flows, it never reports a "
          f"confident, flat zero for a flow that actually sent traffic)\n")

    print("Interpretation: the two sketches fail in opposite directions.")
    print("Count-Min always overestimates a little (safe for 'is this at")
    print("least X' alarms, since it can never hide real traffic) but never")
    print("gives an exact answer for anyone. HashPipe gives the true heavy")
    print("hitters an EXACT answer -- better than Count-Min can ever do for")
    print("them -- but is willing to silently and confidently report ZERO for")
    print("a flow that did send real traffic, simply because it lost every")
    print("stage of the pipeline. Which failure mode is worse depends")
    print("entirely on the deployment: a 'did this flow exist at all' audit")
    print("tool should fear HashPipe's false zeros; a 'how much did my known")
    print("heavy flow send' tool should prefer HashPipe's exactness. See")
    print("eviction_erasure_attack.py for how an attacker can force this")
    print("false-zero outcome onto a SPECIFIC, chosen target on purpose.")
