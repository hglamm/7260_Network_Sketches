# Network sketch adversarial-robustness experiments -- full package

This package extends the Count-Min / HyperLogLog / SALSA experiments
already in your repo to all 10 sketches surveyed in the project, each
in its own folder, matching the existing layout:

```
7260_Network_Sketches/
  count_min/        (already in your repo -- unchanged)
  hyperloglog/       (already in your repo -- unchanged)
  salsa/              (already in your repo -- unchanged)
  elastic/            (new)
  hashpipe/           (new)
  nitrosketch/        (new)
  univmon/            (new)
  fcm_sketch/         (new)
  countless/          (new)
  beaucoup/           (new)
  run_all_experiments.sh   (new -- runs everything, all 10 folders)
  README.md                (this file)
```

Extract this zip into the root of your project directory
(`7260_Network_Sketches/`) -- it only adds the 7 new folders plus the
two root files above. Nothing in `count_min/`, `hyperloglog/`, or
`salsa/` is touched or overwritten.

## Running everything

```
bash run_all_experiments.sh
```

This runs, in order: every experiment file in `count_min/`,
`hyperloglog/`, and `salsa/` (your existing folders), then every
experiment file in the 7 new folders below. Output is written to
`experiment_output/<folder>/<script>.txt` as well as printed to the
terminal, so you can hand me either the terminal output or the saved
`.txt` files to fold into the report.

Each folder can also be run on its own, exactly like your existing
folders: `cd <folder> && python3 harness.py` (self-test), then
`python3 baseline.py`, then the attack script(s).

## Scope and how deep each sketch goes

Count-Min got the deepest treatment in this project: a full S / B / W
adversary-level progression (semi-adaptive one-bit oracle, black-box
numeric oracle, and offline/known-hash), plus two defenses (keyed
hashing, two-sketch disagreement). HyperLogLog and SALSA each got one
offline/W-level attack plus one attack specific to their own structure
(the HyperLogLog register-inflation attack; SALSA's merge-exploit
attack), matching the time budget available for those two.

The 7 sketches in this package follow that SAME second tier: each gets
a benign baseline plus one or two attacks built around whatever that
sketch's own distinctive mechanism actually is, generally pitched at
the W-level (offline / known-hash) adversary your notes call the
realistic default for most deployments. None of the 7 get the full
S/B/W treatment Count-Min received -- doing that for all ten would be
a much larger undertaking than fits in one pass. If you want the S- or
B-level versions of any of these (a one-bit-oracle or numeric-oracle
attacker instead of the offline one shown here), say which sketch(es)
and I can build those next.

## What's genuinely new per sketch (not in your notes/papers verbatim)

All 7 of these are SIMPLIFIED, teaching-level reimplementations, the
same way this project's SALSA folder already explicitly caveats itself
as a simplification of the real SALSA paper. I did not have the exact
mechanism write-ups for BeauCoup, FCM-Sketch, CountLess, HashPipe,
UnivMon, and NitroSketch in front of me the way I did for Count-Min,
HyperLogLog, and SALSA earlier in this project, so each implementation
below is my best-effort, clearly-documented, representative version of
that sketch's real published idea -- good enough to produce genuine,
testable, correctly-reasoned experiments and results, but NOT a
byte-for-byte reproduction of any one paper's exact algorithm. Each
folder's harness.py docstring says exactly what was simplified and why.
Worth flagging to your teammate / the professor the same way the SALSA
simplification was already flagged.

- **elastic/** -- Elastic Sketch: a small hash table of EXPLICIT keys
  (the "heavy part") backed by an ordinary Count-Min sketch (the "light
  part"). `baseline.py` measures the real exact-count benefit heavy-part
  residency gives the top flows; `light_part_attack.py` shows the
  classic cover-set attack still works completely once a flow falls
  through to the light part; `heavy_part_eviction_attack.py` is the
  sketch-specific attack -- forcing a protected flow OUT of the heavy
  part on purpose by out-voting it.

- **hashpipe/** -- HashPipe: a multi-stage pipeline of explicit-key hash
  tables that evicts the smaller count at each stage and drops whatever
  falls off the end. `baseline.py` shows its one-sided UNDERcount
  failure mode (a real flow can be reported as an exact, confident
  zero) -- the opposite of Count-Min's one-sided overcount guarantee.
  `eviction_erasure_attack.py` is an EVASION attack: erasing a real,
  ongoing flow from the structure entirely, rather than inflating one.

- **nitrosketch/** -- NitroSketch: an ordinary Count-Min wrapped with a
  fast, public, deterministic sampling schedule (only every Kth packet
  is actually written, scaled by K). `sampling_schedule_attack.py`
  shows a schedule-aware attacker gets ~Kx more damage per packet than
  a schedule-blind one, for equal attacker packet cost -- the same
  rescale that keeps the estimator unbiased for benign traffic also
  amplifies a predictable attacker's hits.

- **univmon/** -- UnivMon: a pyramid of geometrically-sampled levels
  (assigned per-key via a hash, the same "leading zero bits" idea
  HyperLogLog uses), each with its own small Count-Min sketch.
  `level_rescaling_attack.py` targets the DISTINCT-COUNT query (not
  per-key frequency): an attacker who finds keys that hash to a deep
  level gets each one rescaled by 2^level when the defender reads back
  the population estimate.

- **fcm_sketch/** -- FCM-Sketch, represented here as compact
  Morris-style probabilistic counters (increment with probability
  2^-c instead of always). `probabilistic_counter_attack.py` is the
  one sketch in this whole project where attacker cost grows
  EXPONENTIALLY, not linearly, with how far the counter's already been
  pushed -- a genuinely different, more favorable ferocity profile,
  confirmed both analytically and by repeating the attack many times.

- **countless/** -- CountLess, represented here as Conservative-Update
  Count-Min (only raise a row's counter as far as the new minimum
  requires). `baseline.py` shows this is a real, free accuracy win on
  benign traffic; `conservative_update_attack.py` shows it provides
  ZERO extra protection against the classic cover-set attack, which
  transfers essentially unchanged -- benign accuracy and adversarial
  robustness are not the same property.

- **beaucoup/** -- BeauCoup, a per-flow distinct-DESTINATION (not
  packet-count) superspreader detector, using a coupon-collector /
  linear-counting bitmap keyed off a hash of (flow, destination).
  `baseline.py` confirms it separates real superspreaders from benign
  flows; `coupon_cover_attack.py` forges a false superspreader alarm
  against an innocent, quiet flow using only a couple hundred cheap,
  offline-found decoy destination names.

## Numbers you'll want for the report

Every attack script prints its own "Interpretation" paragraph with the
specific measured numbers (packet counts, inflation factors, error
rates) -- the same style as your existing count_min/hyperloglog/salsa
scripts. Run `run_all_experiments.sh`, and paste me whichever outputs
you want turned into report paragraphs, the same way we did for the
earlier three sketches.
