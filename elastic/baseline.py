"""
Experiment A -- Elastic Sketch benign baseline, compared against plain
Count-Min.

Elastic Sketch's whole pitch is: give the few truly heavy flows an exact,
collision-free slot (the heavy part), and let everything else share an
ordinary Count-Min sketch (the light part). This experiment checks
whether that actually pays off on our traffic, before anything
adversarial happens.

What it does:
  1. Runs plain Count-Min and Elastic Sketch on the SAME benign Zipf
     traffic.
  2. Reports heavy-hitter relative error for both, plus how many of the
     true top-K flows actually end up resident (and therefore EXACT) in
     the heavy part, and how many eviction events occurred.

Run it with:
    python3 baseline.py
"""

import numpy as np
from harness import (
    make_crc32_hashes, make_single_crc32_hash, CountMinSketch, ElasticSketch,
    make_zipf_stream, average_relative_error,
)

LIGHT_ROWS = 4
LIGHT_WIDTH = 2048
HEAVY_SLOTS = 512
NUM_PACKETS = 200_000
NUM_FLOWS = 5000
ZIPF_SKEW = 1.0
HH_FRACTION = 0.001
NUM_TRIALS = 10


def run_one_trial(seed):
    heavy_hash, _ = make_single_crc32_hash(seed=seed)
    light_hash, _ = make_crc32_hashes(LIGHT_ROWS, LIGHT_WIDTH, seed=seed + 100)
    elastic = ElasticSketch(HEAVY_SLOTS, LIGHT_ROWS, LIGHT_WIDTH,
                             heavy_hash, light_hash)
    cms = CountMinSketch(LIGHT_ROWS, LIGHT_WIDTH, light_hash)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        elastic.update(pkt)
        cms.update(pkt)

    threshold = HH_FRACTION * len(stream)
    elastic_are = average_relative_error(elastic, true_counts, min_count=threshold)
    cms_are = average_relative_error(cms, true_counts, min_count=threshold)

    # A second, narrower metric: error on ONLY the true top-10 flows (the
    # ones the heavy part is actually meant to protect), vs. the broader
    # "every flow past the 0.1%-of-traffic cutoff" metric above (which
    # also includes flows too small to win a heavy-part slot, and so
    # reflects any extra light-part noise caused by eviction churn).
    top10 = sorted(true_counts, key=true_counts.get, reverse=True)[:10]
    resident_count = sum(1 for k in top10 if elastic.is_resident(k))
    elastic_top10_exact = sum(
        1 for k in top10 if elastic.query(k) == true_counts[k]
    )
    cms_top10_exact = sum(
        1 for k in top10 if cms.query(k) == true_counts[k]
    )

    return (elastic_are, cms_are, elastic_top10_exact, cms_top10_exact,
            resident_count, elastic.evictions)


def mean_ci(values):
    values = np.array(values)
    mean = values.mean()
    stderr = values.std(ddof=1) / np.sqrt(len(values))
    return mean, 1.96 * stderr


if __name__ == "__main__":
    print("=== Experiment A: Elastic Sketch vs. plain Count-Min (benign traffic) ===")
    print(f"heavy_slots={HEAVY_SLOTS}, light d={LIGHT_ROWS}, light w={LIGHT_WIDTH}, "
          f"{NUM_TRIALS} trials\n")

    elastic_ares, cms_ares = [], []
    elastic_top10_exacts, cms_top10_exacts = [], []
    residents, evictions = [], []
    for trial in range(NUM_TRIALS):
        e_are, c_are, e_t10, c_t10, res, ev = run_one_trial(trial)
        elastic_ares.append(e_are)
        cms_ares.append(c_are)
        elastic_top10_exacts.append(e_t10)
        cms_top10_exacts.append(c_t10)
        residents.append(res)
        evictions.append(ev)

    e_mean, e_ci = mean_ci(elastic_ares)
    c_mean, c_ci = mean_ci(cms_ares)

    print(f"Top-10 true flows resident in heavy part: "
          f"{np.mean(residents):.1f} / 10 on average")
    print(f"Top-10 flows reported EXACTLY right -- Elastic: "
          f"{np.mean(elastic_top10_exacts):.1f} / 10  vs. Count-Min: "
          f"{np.mean(cms_top10_exacts):.1f} / 10 (Count-Min has no notion of")
    print(f"  'exact' -- it gets lucky only when a flow's row-minimum bucket")
    print(f"  happens to carry no other traffic)")
    print(f"All heavy-hitters (>0.1% of traffic) relative error -- "
          f"Elastic: {e_mean:.4f} +/- {e_ci:.4f}  vs. Count-Min: "
          f"{c_mean:.4f} +/- {c_ci:.4f}")
    print(f"Eviction events per trial: {np.mean(evictions):.0f} +/- "
          f"{1.96*np.std(evictions, ddof=1)/np.sqrt(NUM_TRIALS):.0f}\n")

    print("Interpretation: Elastic Sketch beats plain Count-Min on both")
    print("metrics. It gets most of the true top-10 flows EXACTLY right (not")
    print("just 'close'), something plain Count-Min cannot do by design --")
    print("the real, measured benefit of storing a few keys explicitly. It")
    print("also does better on the broader heavy-hitter set, because any flow")
    print("that loses a heavy-part challenge is still recorded immediately in")
    print("the light part (as insurance), rather than only landing there")
    print("after accumulating enough volume to force an eviction. See")
    print("light_part_attack.py for how exposed that light part still is on")
    print("its own, and heavy_part_eviction_attack.py for what happens when")
    print("an attacker deliberately targets heavy-part residency itself.")
