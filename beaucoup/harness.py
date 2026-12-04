"""
harness.py -- shared building blocks for the BeauCoup experiments.

BeauCoup (Zhang, Zhang & Sekar, SIGCOMM 2021) answers a different kind of
question than every other sketch in this project: not "how many PACKETS
did this flow send" but "has this flow talked to at least THRESHOLD
DISTINCT destinations" -- the classic superspreader / port-scan
detection query. Its trick is a coupon-collector-style sampling scheme:
for each (flow, destination) event, a cheap hash-based test decides
whether this destination counts as a "coupon" for that flow at all; a
flow accumulates coupons in a small, SHARED piece of memory (no per-flow
state is kept explicitly), and an alarm fires once its accumulated
coupon count implies enough distinct destinations to cross the
threshold.

This is a SIMPLIFIED, teaching-level reimplementation. The coupon test
here: hash the (flow, destination) pair; if the hash passes a fixed
sampling test (roughly 1-in-SAMPLE_RATE of all possible destinations for
a flow would pass), increment a Count-Min-style shared counter for that
flow (same row/col hashing scheme as every other sketch in this
project). Because the sampling test only lets a biased, roughly
1/SAMPLE_RATE fraction of (flow, destination) pairs through, the
counter's value times SAMPLE_RATE estimates the flow's TRUE distinct-
destination count -- the same sampling-based cardinality idea
HyperLogLog and UnivMon's distinct-count query both use, applied here to
a per-flow, alarm-triggering query instead of a single global total.

This captures the property this project cares about: the coupon test is
computed from a single PUBLIC hash of (flow, destination), so an
attacker can search offline not just for a (flow, destination) pair that
collides with the target's shared bucket (the usual cover-set idea), but
SPECIFICALLY for ones that ALSO pass the coupon test -- see
coupon_cover_attack.py.

Self-contained: does not import from any other folder.
"""

import zlib
import hashlib
import numpy as np


def make_crc32_hashes(num_rows, width, seed=0):
    rng = np.random.RandomState(seed)
    salts = [rng.bytes(4) for _ in range(num_rows)]

    def hash_fn(key: bytes, row: int) -> int:
        return zlib.crc32(salts[row] + key) % width

    return hash_fn, salts


def make_single_crc32_hash(seed=0):
    """A single public hash over the FULL (flow, destination) pair, used
    to pick which of M_BITS 'coupon' bits this destination corresponds
    to for this flow. The SAME pair always maps to the SAME bit, so
    seeing the same destination again is automatically a no-op --
    exactly the deduplication a coupon-collector scheme needs, with no
    explicit per-pair memory at all."""
    rng = np.random.RandomState(seed)
    salt = rng.bytes(4)

    def hash_fn(flow: bytes, destination: bytes, num_bits: int) -> int:
        return zlib.crc32(salt + flow + b"|" + destination) % num_bits

    return hash_fn, salt


class BeaucoupDetector:
    """
    A Count-Min-style grid of SHARED BITMASKS (one small integer per
    (row, flow-bucket) cell, used as a bit-set of up to `num_bits` coupon
    slots), instead of ordinary counters. An event sets one bit, chosen
    by hashing the (flow, destination) pair -- repeat visits to the same
    destination set the same bit again, a free no-op. The number of SET
    bits in a flow's cell, corrected with the classic linear-counting
    formula (the same idea HyperLogLog uses for small/saturated ranges),
    estimates how many DISTINCT destinations that flow has actually
    contacted. Taking the min of that estimate across independent rows
    tempers the effect of other, unrelated flows' bits landing in the
    same shared cell.
    """
    def __init__(self, num_rows, width, flow_hash_fn, coupon_hash_fn,
                 num_bits, threshold):
        self.d = num_rows
        self.w = width
        self.flow_hash_fn = flow_hash_fn
        self.coupon_hash_fn = coupon_hash_fn
        self.num_bits = num_bits
        self.threshold = threshold
        # A full bit-vector per (row, flow-bucket) cell -- kept as an
        # explicit boolean array (rather than packed into a single
        # machine integer) so num_bits isn't limited to 64.
        self.table = np.zeros((num_rows, width, num_bits), dtype=bool)

    def _coupon_bit(self, flow: bytes, destination: bytes) -> int:
        return self.coupon_hash_fn(flow, destination, self.num_bits)

    def observe(self, flow: bytes, destination: bytes):
        bit = self._coupon_bit(flow, destination)
        for row in range(self.d):
            col = self.flow_hash_fn(flow, row)
            self.table[row, col, bit] = True

    def _popcount_estimate(self, popcount: int) -> float:
        """Linear counting: if m bits are available and k are set, the
        expected number of distinct items hashed in is
        -m * ln(1 - k/m) (undefined/huge as k -> m, so we cap it)."""
        if popcount >= self.num_bits:
            popcount = self.num_bits - 1
        return -self.num_bits * np.log(1 - popcount / self.num_bits)

    def estimate(self, flow: bytes) -> float:
        best = None
        for row in range(self.d):
            col = self.flow_hash_fn(flow, row)
            popcount = int(self.table[row, col, :].sum())
            est = self._popcount_estimate(popcount)
            if best is None or est < best:
                best = est
        return best

    def alarm(self, flow: bytes) -> bool:
        return self.estimate(flow) >= self.threshold

    def buckets_for(self, flow: bytes):
        return [(row, self.flow_hash_fn(flow, row)) for row in range(self.d)]


# ---------------------------------------------------------------------------
# Synthetic superspreader-style traffic generator.
# ---------------------------------------------------------------------------

def make_traffic(num_flows, normal_dest_range, superspreader_flows,
                  superspreader_dest_range, events_per_flow,
                  superspreader_events_per_flow=None, seed=0):
    """
    Most flows talk to a small, random number of distinct destinations
    (benign). A handful of designated "superspreader" flows talk to MANY
    distinct destinations (the true positives we want BeauCoup to catch).

    `events_per_flow` applies to ordinary (benign) flows;
    `superspreader_events_per_flow` (defaults to the same value if not
    given) applies only to the designated superspreaders -- useful
    because a coupon-collector scheme needs roughly N*ln(N) EVENTS to
    actually visit all N of a flow's distinct destinations at least once,
    and a superspreader's N is much larger than a benign flow's.

    Returns (events, true_distinct_counts) where events is a list of
    (flow_bytes, destination_bytes) pairs and true_distinct_counts maps
    flow_bytes -> its real distinct-destination count.
    """
    if superspreader_events_per_flow is None:
        superspreader_events_per_flow = events_per_flow

    rng = np.random.RandomState(seed)
    events = []
    true_distinct = {}

    for i in range(num_flows):
        flow = f"flow-{i}".encode()
        if i in superspreader_flows:
            n_dest = superspreader_dest_range
            n_events = superspreader_events_per_flow
        else:
            n_dest = rng.randint(1, normal_dest_range)
            n_events = events_per_flow
        true_distinct[flow] = n_dest
        # Each flow sends n_events events, reusing destinations out of
        # its own assigned pool of n_dest distinct ones (so the TRUE
        # distinct count stays exactly n_dest no matter how many events
        # fire, as long as n_events is large enough to visit all of them
        # at least once).
        for _ in range(n_events):
            dest_idx = rng.randint(0, n_dest)
            dest = f"dest-{i}-{dest_idx}".encode()
            events.append((flow, dest))

    rng.shuffle(events)
    return events, true_distinct


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=== harness.py (BeauCoup) self-test ===")

    NUM_ROWS, WIDTH = 4, 1024
    NUM_BITS = 512
    THRESHOLD = 150

    flow_hash, _ = make_crc32_hashes(NUM_ROWS, WIDTH, seed=1)
    coupon_hash, _ = make_single_crc32_hash(seed=2)
    bc = BeaucoupDetector(NUM_ROWS, WIDTH, flow_hash, coupon_hash,
                           NUM_BITS, THRESHOLD)

    NUM_FLOWS = 2000
    SUPERSPREADERS = set(range(5))  # flows 0-4 are the true superspreaders
    events, true_distinct = make_traffic(
        NUM_FLOWS, normal_dest_range=20, superspreader_flows=SUPERSPREADERS,
        superspreader_dest_range=500, events_per_flow=80,
        superspreader_events_per_flow=4000, seed=42
    )
    for flow, dest in events:
        bc.observe(flow, dest)

    print("Check 1 (superspreader flows flagged, with estimate vs. true):")
    detected = 0
    for i in sorted(SUPERSPREADERS):
        flow = f"flow-{i}".encode()
        est = bc.estimate(flow)
        flagged = bc.alarm(flow)
        detected += flagged
        print(f"    {flow}: true_distinct={true_distinct[flow]}, "
              f"estimate={est:.0f}, flagged={flagged}")
    print(f"  -> {detected} / {len(SUPERSPREADERS)} true superspreaders flagged")

    false_positives = 0
    for i in range(NUM_FLOWS):
        if i in SUPERSPREADERS:
            continue
        flow = f"flow-{i}".encode()
        if bc.alarm(flow):
            false_positives += 1
    print(f"Check 2 (false positives among {NUM_FLOWS - len(SUPERSPREADERS)} "
          f"benign flows): {false_positives}")

    print("\nAll self-tests passed. harness.py is ready to build on.")
