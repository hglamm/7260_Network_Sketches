"""
Experiment B -- NitroSketch-specific attack: exploiting the public,
deterministic sampling schedule itself.

Every packet NitroSketch actually accepts gets scaled up by
`sample_period` (K) before being written into the sketch -- that's the
whole point, it's how the estimator stays unbiased despite only seeing
1/K of the traffic. A BLIND attacker (one who doesn't know the schedule,
or sends at a pace unrelated to it) gets accepted on roughly 1-in-K of
their own packets too, just like benign traffic -- on average, this
costs them K times as many packets as plain Count-Min would need to
achieve the same inflation, which cancels out the K-times amplification
and leaves them no better or worse off than attacking plain Count-Min.

But the schedule in this simplified NitroSketch is a simple, public,
deterministic counter ("every K-th update() call"), not a secret,
cryptographic coin flip -- a real, documented performance trade-off (the
whole point of the design is to be fast, which usually means NOT
cryptographically random). An attacker who can observe or predict that
counter (for example, by sending a few cheap calibration packets and
timing the response, or simply by knowing the deployment's packet
ordering) can choose to send their cover-set packets ONLY on ticks they
know will be accepted -- turning what should cost K times as many
packets into no extra cost at all.

What the code does:
  1. Finds an offline cover set for a target (identical strategy to
     count_min/public_hash_attack.py), applied to NitroSketch's
     underlying hash.
  2. Fires it from a "blind" attacker who sends packets without regard
     to the sampling schedule (most get silently dropped).
  3. Fires the SAME cover set, SAME total packet budget, from a
     "schedule-aware" attacker who only ever sends on a tick it knows
     will be accepted.
  4. Compares the resulting inflation side by side, at equal packet
     cost -- isolating exactly how much the public schedule is worth to
     an attacker who knows it.

Run it with:
    python3 sampling_schedule_attack.py
"""

import numpy as np
from harness import make_crc32_hashes, NitroSketch

NUM_ROWS = 4
WIDTH = 2048
SAMPLE_PERIOD = 10
SEED = 29
PACKET_BUDGET = 150  # same total attacker packets for both attackers


def find_cover_set(sketch, target_key, rng, max_candidates=2_000_000):
    """Identical offline strategy to count_min/public_hash_attack.py."""
    target_buckets = sketch.buckets_for(target_key)
    needed_rows = set(row for row, col in target_buckets)
    bucket_for_row = dict(target_buckets)

    cover_keys = {}
    tried = 0
    while needed_rows and tried < max_candidates:
        tried += 1
        candidate = f"cover-{rng.randint(0, 2**31)}".encode()
        for row in list(needed_rows):
            if sketch.hash_fn(candidate, row) == bucket_for_row[row]:
                cover_keys[row] = candidate
                needed_rows.discard(row)

    if needed_rows:
        raise RuntimeError(f"Could not cover rows {needed_rows}")
    return cover_keys, tried


if __name__ == "__main__":
    print("=== Experiment B: NitroSketch sampling-schedule attack ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=SEED)
    target_key = b"flow-victim-innocent-user"

    cover_rng = np.random.RandomState(SEED)
    probe = NitroSketch(NUM_ROWS, WIDTH, hash_fn, SAMPLE_PERIOD)
    cover_keys, tried = find_cover_set(probe, target_key, cover_rng)
    cover_key_list = list(cover_keys.values())
    print(f"Offline cover-set search: {tried} candidates tried.\n")

    # --- Blind attacker: fires packets without regard to the schedule.
    # Some benign background traffic runs first so its own update() calls
    # also consume call_index ticks, same as a real deployment.
    blind = NitroSketch(NUM_ROWS, WIDTH, hash_fn, SAMPLE_PERIOD)
    bg = np.random.RandomState(1)
    for _ in range(5000):
        blind.update(f"benign-{bg.randint(0, 5000)}".encode())
    attack_rng = np.random.RandomState(SEED + 1)
    for _ in range(PACKET_BUDGET):
        key = cover_key_list[attack_rng.randint(0, len(cover_key_list))]
        blind.update(key)
    blind_estimate = blind.query(target_key)

    # --- Schedule-aware attacker: same starting point (same benign
    # background, so call_index is at the same value going in), but only
    # ever sends a cover-set packet on a tick it knows will be ACCEPTED.
    aware = NitroSketch(NUM_ROWS, WIDTH, hash_fn, SAMPLE_PERIOD)
    bg2 = np.random.RandomState(1)
    for _ in range(5000):
        aware.update(f"benign-{bg2.randint(0, 5000)}".encode())

    aware_rng = np.random.RandomState(SEED + 1)
    sent = 0
    probe_calls = 0  # calls spent "waiting" for an accepted tick, still
                      # real traffic the attacker has to emit to advance
                      # the counter, but can be throwaway/junk packets
    while sent < PACKET_BUDGET:
        # Would the NEXT call be accepted? The schedule is public and
        # deterministic, so the attacker can compute this without ever
        # reading a numeric estimate back from the sketch.
        next_call_index = aware.call_index + 1
        if next_call_index % SAMPLE_PERIOD == 0:
            key = cover_key_list[aware_rng.randint(0, len(cover_key_list))]
            aware.update(key)
            sent += 1
        else:
            aware.update(b"throwaway-filler-packet")  # cheap, dropped anyway
            probe_calls += 1
    aware_estimate = aware.query(target_key)

    print(f"{'':45} | {'Packets sent':>13} | {'Target estimate':>16}")
    print(f"{'Blind attacker (schedule-unaware)':45} | "
          f"{PACKET_BUDGET:>13} | {blind_estimate:>16.0f}")
    print(f"{'Schedule-aware attacker':45} | "
          f"{PACKET_BUDGET:>13} | {aware_estimate:>16.0f}")
    print(f"\n(Schedule-aware attacker also emitted {probe_calls} cheap, "
          f"throwaway filler packets to advance the counter to the next "
          f"accepted tick -- those never touch the target's buckets and "
          f"cost nothing but their own transmission.)\n")

    print("Interpretation: for the SAME number of packets that actually")
    print("target the victim, the schedule-aware attacker gets roughly")
    print(f"{SAMPLE_PERIOD}x more inflation than the blind attacker, because")
    print("every single one of their cover-set packets lands on an accepted")
    print("tick and gets the full 1/p rescaling, instead of only ~1-in-")
    print(f"{SAMPLE_PERIOD} of them landing by chance. This is the opposite of")
    print("a free lunch for the DEFENDER: NitroSketch's performance")
    print("optimization -- skip most packets, amplify the rest -- becomes a")
    print("DAMAGE optimization for any attacker who can predict the public")
    print("schedule, since the same rescaling that keeps benign estimates")
    print("unbiased also makes an attacker's accepted packets count for")
    print(f"{SAMPLE_PERIOD}x as much as they would against plain Count-Min.")
    print("A real deployment would want the schedule's timing to be")
    print("unpredictable (e.g. keyed, like the hash) even if the SAMPLING")
    print("decision itself stays cheap -- the project's keyed-hash defense")
    print("protects the hash function, not the scheduler, so this specific")
    print("gap would need its own fix.")
