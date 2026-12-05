# Network sketch adversarial-robustness experiments -- full package

This package extends the Count-Min / HyperLogLog / SALSA experiments
already in your repo to all 10 sketches surveyed in the project, each
in its own folder, matching the existing layout:

```
7260_Network_Sketches/
  count_min/        (already in your repo -- unchanged)
  hyperloglog/       (already in your repo -- 2 new files added)
  salsa/              (already in your repo -- 2 new files added)
  elastic/            (already have this -- 2 new files added)
  hashpipe/           (already have this -- 2 new files added)
  nitrosketch/        (already have this -- 2 new files added)
  univmon/            (already have this -- 2 new files added)
  fcm_sketch/         (already have this -- 2 new files added)
  countless/          (already have this -- 2 new files added)
  beaucoup/           (already have this -- 2 new files added)
  run_all_experiments.sh   (updated -- runs everything, all 10 folders,
                             including the new B/S-level attacks)
  README.md                (this file, updated)
```

Extract this zip into the root of your project directory
(`7260_Network_Sketches/`). Every folder already in your project keeps
its existing files untouched -- this only ADDS two new files,
`blackbox_attack.py` and `semi_adaptive_attack.py`, to every one of the
9 sketch folders that didn't already have them (count_min already had
both), plus the updated `run_all_experiments.sh` and this README.
Nothing existing gets overwritten or removed.

## Running everything

```
bash run_all_experiments.sh
```

This runs every experiment file in all 10 folders, including the new
`blackbox_attack.py` and `semi_adaptive_attack.py` in each one. Output
is written to `experiment_output/<folder>/<script>.txt` as well as
printed to the terminal, so you can hand me either the terminal output
or the saved `.txt` files to fold into the report.

If your usual Python command isn't plain `python3` (or `python3` resolves
to an interpreter that's missing `numpy` -- this is what caused every
script in your last run to fail with `ModuleNotFoundError: No module
named 'numpy'`), tell the script which interpreter to use instead of
editing it:

```
PYTHON=python run_all_experiments.sh          # if `python` is your command
PYTHON="py -3" run_all_experiments.sh         # Windows py launcher
```

The script now also checks up front whether `numpy` imports under
whichever interpreter it's using, and prints a clear fix (`<interpreter>
-m pip install numpy`) if not, instead of silently producing 32 files
that each failed at the same import line.

Each folder can also be run on its own, exactly like your existing
folders: `cd <folder> && python3 harness.py` (self-test), then
`python3 baseline.py`, then the attack script(s) -- including the new
`blackbox_attack.py` and `semi_adaptive_attack.py`.

## Manual commands, if you'd rather not use the script

For each of the 9 folders that got the two new files (every folder
except `count_min/`, which already had them), from inside that folder:

```
python3 blackbox_attack.py        # B-level: numeric query() oracle only
python3 semi_adaptive_attack.py   # S-level: one-bit alarm oracle only
```

(Swap in `PYTHON` / your own interpreter the same way as above if
`python3` doesn't have numpy.)

## Scope and how deep each sketch goes

Every one of the 10 sketches now has the full S / B / W adversary-level
progression:
  - **W** (white-box/offline): known public hash, zero live interaction,
    candidates computed entirely offline before anything is sent.
  - **B** (black-box): no hash knowledge, only a numeric `query()`-style
    readback after each probe -- the classic "probe-and-diff" cover-set
    search.
  - **S** (semi-adaptive): no hash knowledge, only a one-bit alarm
    (did a threshold trip, yes/no) -- the same search, blinder.

Count-Min also keeps its two defenses (keyed hashing, two-sketch
disagreement), which the other 9 sketches don't have a parallel for.
Each of the 7 originally-new sketches also keeps its one sketch-specific
attack built around that sketch's own distinctive mechanism (listed
below), in addition to the new, generic B/S-level pair every folder now
has.

Two sketches -- **HyperLogLog** and **UnivMon**'s distinct-count query --
answer a POPULATION-level cardinality question rather than a per-key
one, and their B/S-level files demonstrate a genuinely different
finding there: without hash knowledge, an attacker gains no real
shortcut over brute-force flooding (see those two folders'
`blackbox_attack.py`/`semi_adaptive_attack.py` docstrings for the
"collapse toward brute force" result, confirmed empirically). Every
other sketch's B/S-level attacks fully succeed, the same way Count-Min's
originally did, generally at a higher packet cost than the W-level
attack and sometimes with sketch-specific cost wrinkles called out in
each script's own interpretation text (e.g. NitroSketch's sampling tax,
HashPipe's coverage-flood requirement, CountLess's conservative-update
friction, UnivMon's level-landing tax).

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

- **hyperloglog/** (2 new files) -- `blackbox_attack.py` and
  `semi_adaptive_attack.py` show that, for HLL's population-level
  cardinality estimate, losing hash knowledge is NOT just "more
  expensive" the way it is for Count-Min -- it collapses the attack to
  brute force. Measured: a numeric-oracle search and a one-bit-alarm
  search both end up needing essentially the SAME number of real
  packets as an equally-sized ordinary benign traffic surge (1000 vs.
  1050 packets to trip the same alarm in the included run). Only
  `public_hash_attack.py`'s W-level attacker, who can identify
  high-value keys offline before sending anything, gets a real
  shortcut.

- **salsa/** (2 new files) -- `blackbox_attack.py` and
  `semi_adaptive_attack.py` run the standard probe-and-diff / one-bit
  cover-set search (after adding benign background traffic so bucket
  values aren't all tied) against both plain Count-Min and SALSA side
  by side, confirming SALSA's merge-on-overflow behavior transfers no
  extra protection at the B/S levels either -- the same conclusion
  `merge_exploit_attack.py` already reached at the W level.

- **elastic/** -- Elastic Sketch: a small hash table of EXPLICIT keys
  (the "heavy part") backed by an ordinary Count-Min sketch (the "light
  part"). `baseline.py` measures the real exact-count benefit heavy-part
  residency gives the top flows; `light_part_attack.py` shows the
  classic cover-set attack still works completely once a flow falls
  through to the light part; `heavy_part_eviction_attack.py` is the
  sketch-specific attack -- forcing a protected flow OUT of the heavy
  part on purpose by out-voting it. New: `blackbox_attack.py` and
  `semi_adaptive_attack.py` run the same light-part cover-set search
  using only a numeric query()/one-bit alarm (no hash knowledge),
  confirming it still fully succeeds.

- **hashpipe/** -- HashPipe: a multi-stage pipeline of explicit-key hash
  tables that evicts the smaller count at each stage and drops whatever
  falls off the end. `baseline.py` shows its one-sided UNDERcount
  failure mode (a real flow can be reported as an exact, confident
  zero) -- the opposite of Count-Min's one-sided overcount guarantee.
  `eviction_erasure_attack.py` is an EVASION attack: erasing a real,
  ongoing flow from the structure entirely, rather than inflating one.
  New: `blackbox_attack.py` and `semi_adaptive_attack.py` show that a
  numeric or one-bit oracle CANNOT target a specific stage the way the
  W-level attack does -- HashPipe's query() returns a value, not a
  location, so a partial eviction is invisible to either oracle. Both
  degrade to the same blind, width-scaling coverage flood (coupon-
  collector cost), with the numeric oracle giving no extra advantage
  over the one-bit oracle here -- a sketch-specific finding worth
  calling out in the report.

- **nitrosketch/** -- NitroSketch: an ordinary Count-Min wrapped with a
  fast, public, deterministic sampling schedule (only every Kth packet
  is actually written, scaled by K). `sampling_schedule_attack.py`
  shows a schedule-aware attacker gets ~Kx more damage per packet than
  a schedule-blind one, for equal attacker packet cost -- the same
  rescale that keeps the estimator unbiased for benign traffic also
  amplifies a predictable attacker's hits. New: `blackbox_attack.py` and
  `semi_adaptive_attack.py` show the standard cover-set search still
  works at the B/S levels, paying a ~K x raw-packet tax for the
  sampling schedule dropping most sends (fixed by resending each
  candidate K times in a row, since the schedule counts a public,
  non-secret global tick).

- **univmon/** -- UnivMon: a pyramid of geometrically-sampled levels
  (assigned per-key via a hash, the same "leading zero bits" idea
  HyperLogLog uses), each with its own small Count-Min sketch.
  `level_rescaling_attack.py` targets the DISTINCT-COUNT query (not
  per-key frequency): an attacker who finds keys that hash to a deep
  level gets each one rescaled by 2^level when the defender reads back
  the population estimate. New: `blackbox_attack.py` and
  `semi_adaptive_attack.py` attack the OTHER query (per-key frequency)
  with the standard cover-set search, paying a "level tax" (a candidate
  must land on the target's level before it can even collide) on top of
  the usual per-row cost; their interpretation text also explains why
  the distinct-count query shows HyperLogLog's same brute-force-collapse
  finding instead.

- **fcm_sketch/** -- FCM-Sketch, represented here as compact
  Morris-style probabilistic counters (increment with probability
  2^-c instead of always). `probabilistic_counter_attack.py` is the
  one sketch in this whole project where attacker cost grows
  EXPONENTIALLY, not linearly, with how far the counter's already been
  pushed -- a genuinely different, more favorable ferocity profile,
  confirmed both analytically and by repeating the attack many times.
  New: `blackbox_attack.py` and `semi_adaptive_attack.py` run a proper
  B/S-level search using ONLY the public `query()` API (unlike
  `probabilistic_counter_attack.py`, which deliberately uses internal
  access to isolate the cost curve) -- relaxing probe-and-diff's
  exact-match test to "did the value increase" to handle the counters'
  probabilistic, nonlinear reconstruction, and keeping the target's
  baseline low so discovery itself stays cheap.

- **countless/** -- CountLess, represented here as Conservative-Update
  Count-Min (only raise a row's counter as far as the new minimum
  requires). `baseline.py` shows this is a real, free accuracy win on
  benign traffic; `conservative_update_attack.py` shows it provides
  ZERO extra protection against the classic cover-set attack, which
  transfers essentially unchanged -- benign accuracy and adversarial
  robustness are not the same property. New: `blackbox_attack.py` and
  `semi_adaptive_attack.py` confirm the same holds at the B/S levels,
  though conservative update does add real search FRICTION at the
  B-level (more probe packets needed, since it occasionally suppresses
  the exact diff signal probe-and-diff looks for) without blocking the
  attack.

- **beaucoup/** -- BeauCoup, a per-flow distinct-DESTINATION (not
  packet-count) superspreader detector, using a coupon-collector /
  linear-counting bitmap keyed off a hash of (flow, destination).
  `baseline.py` confirms it separates real superspreaders from benign
  flows; `coupon_cover_attack.py` forges a false superspreader alarm
  against an innocent, quiet flow using only a couple hundred cheap,
  offline-found decoy destination names. New: `blackbox_attack.py` and
  `semi_adaptive_attack.py` forge the same false alarm without hash
  knowledge, paying for every wasted guess (a re-set of an
  already-set bit) as a real sent packet instead of a free offline
  rejection -- and the S-level version needs no per-candidate
  bookkeeping at all, since a wasted guess here can never set the
  target back.

## Numbers you'll want for the report

Every attack script prints its own "Interpretation" paragraph with the
specific measured numbers (packet counts, inflation factors, error
rates) -- the same style as your existing count_min/hyperloglog/salsa
scripts. Run `run_all_experiments.sh`, and paste me whichever outputs
you want turned into report paragraphs, the same way we did for the
earlier three sketches.
