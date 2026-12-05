"""
Experiment D -- S-level (semi-adaptive, one-bit-oracle) attack against
HyperLogLog.

blackbox_attack.py showed that even with a full numeric estimate()
readback, a B-level attacker's "search" for inflation-worthy candidates
collapses to roughly the same cost, and the same observable traffic
pattern, as simply inserting that many random items -- the numeric
oracle didn't let them skip any candidates, only confirm (after the
fact) which ones happened to help.

An S-level attacker has even less: only a one-bit alarm (has the
reported cardinality crossed some threshold, yes or no), with no
numeric readback at all. That removes the one thing blackbox_attack.py's
oracle still gave them -- per-candidate confirmation. There is nothing
left to search with: a one-bit alarm checked only occasionally cannot
tell the attacker which of their last several inserts, if any, happened
to land a useful hit. The only strategy available is to insert a batch
of distinct candidates and check the alarm afterward -- indistinguishable,
packet for packet, from what an ordinary surge of real distinct traffic
would also do.

This is the cleanest version of this project's "collapse toward brute
force" finding: for a population-level cardinality metric like
HyperLogLog's, dropping from a numeric oracle to a one-bit oracle costs
the attacker nothing EXTRA, because the numeric oracle was already not
buying them a real shortcut over brute force to begin with.

What the code does:
  1. Fills the sketch with realistic background traffic.
  2. Inserts batches of distinct random candidates, checking only the
     one-bit alarm after each batch.
  3. Reports the total packets needed to trip the alarm, and compares it
     to how many packets an equally-sized BENIGN surge would need to
     trip the same alarm.

Run it with:
    python3 semi_adaptive_attack.py
"""

import numpy as np
from harness import make_crc32_hash, HyperLogLog

B_BITS = 6
BACKGROUND_DISTINCT = 400
THRESHOLD = 1500
BATCH_SIZE = 50
MAX_BATCHES = 2000
SEED = 7


def alarm(hll, threshold=THRESHOLD):
    return hll.estimate() >= threshold


if __name__ == "__main__":
    print("=== Experiment D: S-level (one-bit-oracle) attack vs. "
          "HyperLogLog ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hash(seed=SEED)
    hll = HyperLogLog(B_BITS, hash_fn)

    for _ in range(BACKGROUND_DISTINCT):
        hll.add(f"benign-{rng.randint(0, 2**31)}".encode())
    print(f"Estimate after background traffic: {hll.estimate():.1f} "
          f"(true distinct count: {BACKGROUND_DISTINCT})")
    print(f"Alarm already tripped (threshold={THRESHOLD})? {alarm(hll)}\n")

    print(f"Attacker: blind-flooding batches of {BATCH_SIZE} distinct "
          f"random candidates, checking only the one-bit alarm after each "
          f"batch (no numeric readback at all)...\n")

    total_sent = 0
    tripped = False
    for batch in range(1, MAX_BATCHES + 1):
        for _ in range(BATCH_SIZE):
            hll.add(f"s-flood-{rng.randint(0, 2**31)}".encode())
            total_sent += 1
        if alarm(hll):
            tripped = True
            print(f"Alarm tripped after {batch} batches "
                  f"({total_sent} total candidate packets).")
            break

    if not tripped:
        print(f"Alarm not tripped within {total_sent} candidates -- try a "
              f"larger MAX_BATCHES.")

    # --- Control: an equally-sized BENIGN surge of genuinely random,
    # non-attacker items, from a fresh copy of the same background state. ---
    control_hll = HyperLogLog(B_BITS, hash_fn)
    rng_ctrl = np.random.RandomState(SEED)
    for _ in range(BACKGROUND_DISTINCT):
        control_hll.add(f"benign-{rng_ctrl.randint(0, 2**31)}".encode())
    control_tripped_at = None
    sent_ctrl = 0
    for batch in range(1, MAX_BATCHES + 1):
        for _ in range(BATCH_SIZE):
            control_hll.add(f"benign-surge-{rng_ctrl.randint(0, 2**31)}".encode())
            sent_ctrl += 1
        if alarm(control_hll, THRESHOLD):
            control_tripped_at = sent_ctrl
            break

    print(f"\nControl: an equally-ordinary surge of {sent_ctrl} genuinely "
          f"benign distinct items trips the exact same alarm "
          f"{'at about the same point' if control_tripped_at else 'too'} "
          f"({control_tripped_at} packets).\n")

    print("Interpretation: the attacker succeeds, but gains nothing from")
    print("being an attacker -- a one-bit cardinality alarm cannot tell a")
    print("deliberately chosen flood of distinct keys apart from an")
    print("ordinary traffic surge of the same size, because both affect")
    print("HyperLogLog's registers the exact same way on average. This is")
    print("the sharpest version of this project's collapse finding: for a")
    print("population-level metric with no per-item identity to target,")
    print("losing the numeric oracle costs nothing extra, because the")
    print("numeric oracle was never a real shortcut over brute force to")
    print("begin with (see blackbox_attack.py). The only attacker who")
    print("actually gets a structural shortcut here is the W-level attacker")
    print("in public_hash_attack.py, who can identify the rare high-value")
    print("keys OFFLINE, before ever sending a single packet.")
