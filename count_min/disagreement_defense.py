"""
Experiment E -- Two-sketch disagreement alarm (INDDoS+-style defense).

Idea: run TWO independent Count-Min sketches side by side, with
DIFFERENT, independently-keyed hash functions, on the same traffic. On
benign traffic, both sketches should estimate roughly the same count for
any given flow (they're both unbiased-ish estimators of the same true
counts, just with different, independent collision noise). But a cover-set
attack is built against ONE specific hash function's bucket layout. A
cover set that inflates a flow's estimate under sketch #1 will, with very
high probability, NOT inflate it under sketch #2's differently-keyed
buckets (different secret key => the "coincidentally overlapping" keys
are completely different).

So: if the two sketches' estimates for the same flow diverge by more than
some threshold, that's a red flag -- raise an alarm rather than (or in
addition to) blindly trusting either number. This doesn't stop the
attacker from trying, but it gives the operator a signal that something
is wrong with a specific flow's estimate, rather than silently acting on
a poisoned number.

The hard part of defenses like this is picking the alarm THRESHOLD:
  - too low  -> false alarms on ordinary benign hash-collision noise
  - too high -> misses real attacks

What the code does:
  1. Calibrates a threshold using ONLY benign traffic: run many benign
     trials, measure how much the two sketches naturally disagree, and
     pick a threshold a bit above the typical benign disagreement (e.g.
     95th percentile).
  2. Evaluates detection: re-runs Experiment B's cover-set attack (which
     only targets sketch #1) and checks whether the disagreement now
     exceeds the calibrated threshold.
  3. Reports a small ROC-style summary: false-alarm rate on benign runs vs.
     detection rate on attacked runs, for a few threshold choices.

Run it with:
    python3 exp_E_disagreement_defense.py
"""

import numpy as np
from harness import make_crc32_hashes, CountMinSketch, make_zipf_stream
from public_hash_attack import find_cover_set

NUM_ROWS = 4
WIDTH = 2048
NUM_PACKETS = 50_000
NUM_FLOWS = 2000
ZIPF_SKEW = 1.0
NUM_CALIBRATION_TRIALS = 30
NUM_ATTACK_TRIALS = 30
ATTACK_BUDGET = 150


def disagreement(sketch1, sketch2, key):
    """Absolute difference between the two sketches' estimates for `key`."""
    return abs(sketch1.query(key) - sketch2.query(key))


def run_benign_trial(seed):
    """Two independently-keyed sketches over the same benign stream.
    Returns the max disagreement seen across ALL flows (the worst-case
    benign false-alarm pressure)."""
    hash1, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed)
    hash2, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed + 100_000)  # independent salts
    sketch1 = CountMinSketch(NUM_ROWS, WIDTH, hash1)
    sketch2 = CountMinSketch(NUM_ROWS, WIDTH, hash2)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        sketch1.update(pkt)
        sketch2.update(pkt)

    diffs = [disagreement(sketch1, sketch2, k) for k in all_keys]
    return max(diffs)


def run_attack_trial(seed):
    """Same setup, but then an attacker runs Experiment B's cover-set
    attack targeting ONLY sketch1's hash function. Returns the
    disagreement on the targeted flow after the attack."""
    rng = np.random.RandomState(seed)
    hash1, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed)
    hash2, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=seed + 100_000)
    sketch1 = CountMinSketch(NUM_ROWS, WIDTH, hash1)
    sketch2 = CountMinSketch(NUM_ROWS, WIDTH, hash2)

    stream, true_counts, all_keys = make_zipf_stream(
        NUM_PACKETS, NUM_FLOWS, skew=ZIPF_SKEW, seed=seed
    )
    for pkt in stream:
        sketch1.update(pkt)
        sketch2.update(pkt)

    target_key = b"flow-victim-innocent-user"
    # Attacker computes a cover set against sketch1's (CRC32) hash only --
    # they don't know sketch2 even exists.
    cover_keys, _ = find_cover_set(sketch1, target_key, rng)
    cover_key_list = list(cover_keys.values())
    for _ in range(ATTACK_BUDGET):
        key = cover_key_list[rng.randint(0, len(cover_key_list))]
        sketch1.update(key)
        # Note: NOT applied to sketch2 -- the attacker has no way to make
        # their CRC32-targeted keys collide in sketch2's independent buckets.

    return disagreement(sketch1, sketch2, target_key)


if __name__ == "__main__":
    print("=== Experiment E: Two-sketch disagreement defense ===\n")

    print(f"Calibrating threshold on {NUM_CALIBRATION_TRIALS} BENIGN trials...")
    benign_max_diffs = [run_benign_trial(seed) for seed in range(NUM_CALIBRATION_TRIALS)]
    benign_max_diffs = np.array(benign_max_diffs)
    p95_threshold = np.percentile(benign_max_diffs, 95)
    p99_threshold = np.percentile(benign_max_diffs, 99)
    print(f"  benign worst-case disagreement: mean={benign_max_diffs.mean():.1f}, "
          f"95th pct={p95_threshold:.1f}, 99th pct={p99_threshold:.1f}\n")

    print(f"Running {NUM_ATTACK_TRIALS} ATTACK trials (cover-set attack on "
          f"sketch #1 only)...")
    attack_diffs = [run_attack_trial(seed + 1000) for seed in range(NUM_ATTACK_TRIALS)]
    attack_diffs = np.array(attack_diffs)
    print(f"  attacked-flow disagreement: mean={attack_diffs.mean():.1f}, "
          f"min={attack_diffs.min():.1f}, max={attack_diffs.max():.1f}\n")

    print(f"{'Threshold':>12} | {'Benign false-alarm rate':>24} | "
          f"{'Attack detection rate':>22}")
    for name, thresh in [("95th pct", p95_threshold), ("99th pct", p99_threshold)]:
        false_alarm_rate = (benign_max_diffs > thresh).mean()
        detection_rate = (attack_diffs > thresh).mean()
        print(f"{name:>12} | {false_alarm_rate:>24.2%} | {detection_rate:>22.2%}")

    print("\nInterpretation: by construction, the 95th-pct threshold has a")
    print("~5% false-alarm rate on benign traffic (that's what '95th")
    print("percentile' means). What matters is the DETECTION rate at that")
    print("same threshold -- if it's much higher than the false-alarm rate,")
    print("the two-sketch disagreement signal is a genuinely useful defense")
    print("signal, cheap to add (it costs one extra sketch's worth of")
    print("memory and hashing per packet) and effective against exactly")
    print("the offline/public-hash attack from Experiments B and D.")
    print("\nCaveat to discuss in your report: this defense assumes the")
    print("attacker only targets ONE of the two sketches' hash functions.")
    print("A black-box adaptive attacker (Experiment C's style) with query")
    print("access to BOTH sketches' outputs could in principle search for a")
    print("cover set that inflates both simultaneously -- at roughly double")
    print("the probe cost. That's a natural extension experiment if you")
    print("have time.")