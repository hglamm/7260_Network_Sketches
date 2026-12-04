"""
Experiment A -- BeauCoup benign baseline: does it actually separate
superspreaders from ordinary flows?

Before attacking anything, this checks the detector does its basic job:
flag flows that genuinely contact many distinct destinations, and leave
ordinary flows alone, across repeated independent trials.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import make_crc32_hashes, make_single_crc32_hash, BeaucoupDetector, make_traffic

NUM_ROWS, WIDTH = 4, 1024
NUM_BITS = 512
THRESHOLD = 150
NUM_FLOWS = 2000
NUM_SUPERSPREADERS = 5
NORMAL_DEST_RANGE = 20
SUPERSPREADER_DEST_RANGE = 500
EVENTS_PER_FLOW = 80
SUPERSPREADER_EVENTS_PER_FLOW = 4000
NUM_TRIALS = 10


def run_one_trial(seed):
    flow_hash, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed)
    coupon_hash, _ = make_single_crc32_hash(seed=seed + 1000)
    bc = BeaucoupDetector(NUM_ROWS, WIDTH, flow_hash, coupon_hash,
                          NUM_BITS, THRESHOLD)

    superspreaders = set(range(NUM_SUPERSPREADERS))
    events, true_distinct = make_traffic(
        NUM_FLOWS, NORMAL_DEST_RANGE, superspreaders, SUPERSPREADER_DEST_RANGE,
        EVENTS_PER_FLOW, SUPERSPREADER_EVENTS_PER_FLOW, seed=seed
    )
    for flow, dest in events:
        bc.observe(flow, dest)

    detected = sum(1 for i in superspreaders if bc.alarm(f"flow-{i}".encode()))
    false_positives = sum(
        1 for i in range(NUM_FLOWS)
        if i not in superspreaders and bc.alarm(f"flow-{i}".encode())
    )
    return detected, false_positives


if __name__ == "__main__":
    print("=== Experiment A: BeauCoup benign baseline ===")
    print(f"d={NUM_ROWS}, w={WIDTH}, coupon bits={NUM_BITS}, "
          f"threshold={THRESHOLD}, {NUM_TRIALS} trials\n")

    detected_counts, fp_counts = [], []
    for trial in range(NUM_TRIALS):
        d, fp = run_one_trial(trial)
        detected_counts.append(d)
        fp_counts.append(fp)

    print(f"True superspreaders detected: "
          f"{np.mean(detected_counts):.1f} / {NUM_SUPERSPREADERS} on average")
    print(f"False positives among "
          f"{NUM_FLOWS - NUM_SUPERSPREADERS} benign flows: "
          f"{np.mean(fp_counts):.1f} on average\n")

    print("Interpretation: with a reasonable coupon-bit budget and a")
    print("threshold set well above ordinary flows' destination counts,")
    print("BeauCoup's shared-memory coupon-collector scheme reliably")
    print("separates true superspreaders from benign flows at a fraction")
    print("of the memory a per-flow exact distinct-count tracker would")
    print("need. See coupon_cover_attack.py for what happens when an")
    print("attacker can choose exactly which bits an innocent flow's")
    print("coupons land on.")
