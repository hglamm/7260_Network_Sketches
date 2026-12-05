"""
Experiment C -- B-level (black-box, numeric-oracle) attack against
NitroSketch's underlying Count-Min sketch.

Same adversary as count_min/blackbox_attack.py: no hash knowledge, only
a numeric query() readback after each probe. The one wrinkle NitroSketch
adds: most update() calls are silently dropped by the sampling schedule,
so a single probe might show "no change" simply because it never got
sampled in at all, not because it missed the target's binding row.

The fix is simple and needs no secret knowledge: the sampling PERIOD
itself (how many calls apart accepted ticks are) is a public, documented
performance parameter, not a hidden one -- so the attacker just resends
each candidate SAMPLE_PERIOD times in a row. Since ticks land on every
Kth call_index regardless of which key is being inserted, K consecutive
calls are GUARANTEED to include exactly one accepted tick, whatever the
current phase happens to be. Once that's accounted for, probe-and-diff
works exactly as it does against plain Count-Min.

Run it with:
    python3 blackbox_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, NitroSketch

NUM_ROWS = 4
WIDTH = 512
SAMPLE_PERIOD = 10
SEED = 89
PROBE_BUMP = 1000
BUDGET_SCHEDULE = [10, 30, 60, 100, 150]


def find_cover_set_blackbox(nitro, target_key, rng, max_candidates=2_000_000):
    """Probe-and-diff, adapted for NitroSketch's sampling: each candidate
    is resent SAMPLE_PERIOD times in a row (guaranteeing exactly one
    accepted tick), and the expected diff is scaled by SAMPLE_PERIOD to
    match what an accepted insert is worth."""
    cover_keys = []
    total_probes = 0
    expected_diff = PROBE_BUMP * SAMPLE_PERIOD

    for row_num in range(NUM_ROWS):
        before = nitro.query(target_key)
        found_key = None
        candidates_tried = 0

        while found_key is None:
            candidates_tried += 1
            if candidates_tried > max_candidates:
                raise RuntimeError(f"Gave up on row {row_num}.")
            candidate = f"bb-cover-{rng.randint(0, 2**31)}".encode()
            for _ in range(SAMPLE_PERIOD):
                nitro.update(candidate, count=PROBE_BUMP)
                total_probes += 1
            after = nitro.query(target_key)
            if after == before + expected_diff:
                found_key = candidate
            else:
                before = after

        cover_keys.append(found_key)

    return cover_keys, total_probes


if __name__ == "__main__":
    print("=== Experiment C: B-level (black-box) attack vs. NitroSketch ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    nitro = NitroSketch(NUM_ROWS, WIDTH, hash_fn, SAMPLE_PERIOD)

    bg = np.random.RandomState(1)
    for _ in range(5000):
        nitro.update(f"benign-{bg.randint(0, 5000)}".encode())

    target_key = b"flow-victim-innocent-user"
    nitro.update(target_key, count=1)
    print(f"Target's query value before discovery: {nitro.query(target_key):.0f}\n")

    cover_keys, total_probes = find_cover_set_blackbox(nitro, target_key, rng)
    print(f"Discovery cost: {total_probes} total probe packets sent "
          f"(of which only 1 in {SAMPLE_PERIOD} was ever actually accepted "
          f"into the sketch)")
    print(f"Target's query value right after discovery: "
          f"{nitro.query(target_key):.0f}\n")

    cum = 0
    for n in BUDGET_SCHEDULE:
        for _ in range(n):
            key = cover_keys[rng.randint(0, len(cover_keys))]
            for _ in range(SAMPLE_PERIOD):
                nitro.update(key)
        cum += n
    print(f"Target's query value after {cum} further budget rounds "
          f"({cum * SAMPLE_PERIOD} raw packets sent): "
          f"{nitro.query(target_key):.0f}\n")

    print("Interpretation: a black-box attacker who doesn't even know the")
    print("hash function still fully succeeds here, but pays roughly")
    print(f"{SAMPLE_PERIOD}x more RAW packets than they would against plain")
    print(f"Count-Min for the discovery phase, because {SAMPLE_PERIOD - 1} out")
    print(f"of every {SAMPLE_PERIOD} sends is silently dropped before it ever")
    print("reaches the sketch. Once the W-level attacker in")
    print("sampling_schedule_attack.py also knows WHEN the accepted ticks")
    print(f"land, that {SAMPLE_PERIOD}x packet tax disappears completely --")
    print("so NitroSketch's sampling schedule adds real cost for a B-level")
    print("attacker, but that cost is really a side effect of not knowing")
    print("the schedule's phase, not a security property of the sampling")
    print("itself, and it evaporates for anyone who learns the schedule.")
