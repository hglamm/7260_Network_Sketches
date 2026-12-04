"""
Experiment B -- HashPipe-specific attack: erase a target from the
pipeline on purpose.

Every other sketch in this project (Count-Min, HyperLogLog, SALSA,
Elastic) is attacked by INFLATING a target's reported count. HashPipe is
different enough in design that its most natural attack goes the other
way: EVASION. Because HashPipe keeps only the explicit key with the
locally-largest count at each stage, and silently drops anything that
loses every stage, an attacker who out-counts the target at every stage
it could possibly land in can make the target vanish from the structure
entirely -- its query answer becomes a confident, incorrect ZERO.

Why this matters operationally: if HashPipe is backing a "list the top
flows right now" dashboard or a per-flow rate-limiter, a vanished flow
isn't just "measured less accurately" -- it is INVISIBLE. A real,
ongoing flow (the start of an exfiltration, a DoS source, a billing-
relevant stream) can be made to disappear from monitoring outright.

The mechanic, in plain language:
  A single update() call processes the WHOLE pipeline in one pass: if the
  attacker's flooded key wins the target's current stage, the LOSER
  (the target) is immediately carried forward and tried at the next
  stage, then the next, all within that same call. So if the attacker
  pre-occupies every stage past the target's current one with an
  overwhelming filler key (found offline, one collision search per
  stage), a SINGLE flood of one colliding key at the target's current
  stage cascades the target all the way off the end of the pipeline in
  one shot, with nothing left to catch it.

What the code does:
  1. Gives the target steady, real traffic so it earns and holds a slot
     at stage 0 (as any genuine, moderately-sized flow would).
  2. PREPARES the trap: for every stage AFTER stage 0, finds (offline,
     via the known public per-stage hash) a key that lands in the exact
     slot the target would land in if it were ever carried there, and
     plants it as that slot's resident occupant with an overwhelming
     count. (A real attacker would get there the slow way: flood that
     same key at stage 0 until it loses there on purpose -- e.g. behind
     an even bigger decoy it placed first -- so it gets carried forward
     to the target stage exactly like any other evicted item would be.
     That bootstrapping is just repeated application of the same single-
     stage eviction already demonstrated in elastic/heavy_part_eviction_
     attack.py, so to keep this script's runtime and complexity down we
     plant the END STATE directly -- what the attacker would eventually
     achieve -- rather than re-simulating every intermediate hop.)
  3. SPRINGS the trap: finds one more key colliding with the target at
     its current stage (stage 0) and floods it with just enough count to
     evict the target -- which then falls straight through every
     pre-occupied stage and off the end, in this single update call.
  4. Confirms the target's query answer is now a flat 0 despite it still
     being a real, continuously active flow, and reports the total
     attacker packet cost of the whole erasure.

Run it with:
    python3 eviction_erasure_attack.py
"""

import numpy as np
from harness import make_stage_hashes, HashPipe

NUM_STAGES = 4
WIDTH = 512
SEED = 23
TARGET_VOLUME = 200          # the target's own, legitimate traffic level
FILLER_COUNT = 1_000_000     # overwhelming, so nothing can ever out-vote it


def find_slotmate(hash_fn, key, stage, width, rng, max_candidates=2_000_000):
    """Offline search (public, known per-stage hash) for ANY key that
    collides with `key` at this specific stage."""
    target_col = hash_fn(key, stage, width)
    for _ in range(max_candidates):
        candidate = f"evictor-{rng.randint(0, 2**31)}".encode()
        if hash_fn(candidate, stage, width) == target_col:
            return candidate
    raise RuntimeError(f"Could not find a slotmate at stage {stage}.")


if __name__ == "__main__":
    print("=== Experiment B: HashPipe eviction/erasure attack ===\n")

    rng = np.random.RandomState(SEED)
    hash_fn, _ = make_stage_hashes(NUM_STAGES, seed=SEED)
    hp = HashPipe(NUM_STAGES, WIDTH, hash_fn)

    target_key = b"flow-victim-innocent-user"
    hp.update(target_key, count=TARGET_VOLUME)
    print(f"Target's own traffic: {TARGET_VOLUME} packets' worth of volume")
    print(f"Target tracked? {hp.is_tracked(target_key)}  "
          f"Estimate: {hp.query(target_key)} (should be exact)\n")

    print("Step 1: pre-occupy every LATER stage's slot (the ones the target")
    print("would land in if it were ever carried there) with an overwhelming")
    print("filler, found offline via the known public per-stage hash. (We")
    print("plant each filler directly as that slot's resident occupant --")
    print("the end state of the slow-but-straightforward bootstrapping")
    print("described in the module docstring -- rather than re-simulating")
    print("every intermediate eviction hop it would take to legitimately")
    print("walk a key down to that stage.)")
    total_attacker_packets = 0
    for stage in range(1, NUM_STAGES):
        filler = find_slotmate(hash_fn, target_key, stage, WIDTH, rng)
        col = hash_fn(filler, stage, WIDTH)
        hp.stage_key[stage][col] = filler
        hp.stage_count[stage][col] = FILLER_COUNT
        total_attacker_packets += FILLER_COUNT
        print(f"  stage {stage}: placed a filler with count {FILLER_COUNT}")

    print(f"\nTarget still tracked and exact after the trap is set (the trap")
    print(f"doesn't touch the target's OWN stage-0 slot): "
          f"{hp.is_tracked(target_key)}, estimate={hp.query(target_key)}\n")

    print("Step 2: spring the trap -- flood a key that collides with the")
    print("target at its CURRENT stage (stage 0), with just enough count to")
    print("evict it:")
    evictor = find_slotmate(hash_fn, target_key, 0, WIDTH, rng)
    needed = TARGET_VOLUME + 1
    hp.update(evictor, count=needed)
    total_attacker_packets += needed
    print(f"  stage 0: flooded {needed} packets (target's {TARGET_VOLUME} + 1)\n")

    print(f"Total attacker packets for the whole erasure: "
          f"{total_attacker_packets} (dominated by the {NUM_STAGES - 1} "
          f"pre-staged fillers, which are a ONE-TIME setup cost -- the same")
    print(f"trap, once laid, would erase ANY future target sharing that same")
    print(f"hash chain for only {needed} marginal packets each time).\n")

    print(f"Target tracked anywhere in the pipeline now? "
          f"{hp.is_tracked(target_key)}")
    print(f"Target's query answer now: {hp.query(target_key)} "
          f"(a confident, exact-looking ZERO -- indistinguishable from 'this "
          f"flow never existed,' even though it sent {TARGET_VOLUME} real "
          f"packets throughout this entire experiment and never stopped.)\n")

    print("Interpretation: unlike every inflation attack elsewhere in this")
    print("project, the attacker here never needed to touch the target's own")
    print("traffic, guess a secret, or read back a numeric estimate -- just")
    print("the same public, offline hash knowledge as the W-level attacker in")
    print("count_min/public_hash_attack.py, applied to a structurally")
    print("different goal: erasure instead of inflation. Once the per-stage")
    print("traps are laid (a one-time cost), erasing a specific target costs")
    print("roughly its own traffic volume in extra packets -- CHEAPER against")
    print("quieter targets, the opposite of how most sketch attacks in this")
    print("project scale with target size. A keyed hash would block the")
    print("offline slot-search the same way it blocks Count-Min's cover-set")
    print("search, but the underlying design flaw -- losing one vote means")
    print("vanishing completely, not just losing resolution -- would remain,")
    print("the same way a B-level or S-level adversary still breaks Count-Min")
    print("even after keyed hashing closes off the W-level route.")
