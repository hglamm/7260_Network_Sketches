# Adversarial Robustness of Network Sketches

We implemented ten network sketch
designs from scratch — Count-Min, HyperLogLog, and eight newer systems-oriented
variants — and attacked all of them under a graded adversary model to find out
which design choices actually improve adversarial robustness, versus which just
look good on benign traffic.

What we found: most of these sketches' celebrated
optimizations (sampling, conservative update, bucket merging, a heavy-part
cache) are measurable wins on ordinary traffic, but provide little to no
protection against an attacker who crafts traffic in response to the sketch's
own output. The two exceptions consisting of HashPipe's opaque query interface and
population-level cardinality metrics (HyperLogLog, UnivMon's distinct-count
mode) are discussed in the report.

## Adversary model

Every attack script in this repo targets one of three adversary levels:

- **W (white-box / offline)** — knows the sketch's public hash function and
  computes a cover set entirely offline, with zero contact with the live
  sketch, before sending anything.
- **B (black-box)** — no hash knowledge, but gets a numeric `query()` readback
  after each probe. Finds collisions live via "probe-and-diff": send a
  candidate with a distinctive bump, check whether the target's reported value
  moved by exactly that amount.
- **S (semi-adaptive)** — no hash knowledge and no numeric readback, only a
  one-bit alarm (did a threshold trip, yes/no). Same idea as B-level, blinder.

Most folders have a W-level attack plus a B-level (`blackbox_attack.py`) and
S-level (`semi_adaptive_attack.py`) attack.

## Repo layout

Every sketch lives in its own directory, and (with minor naming differences
noted below) each one follows the same pattern:

- `harness.py` — the sketch implementation itself, plus a self-test that
  checks the implementation against the closed-form accuracy bound before any
  attack code gets to run.
- `baseline.py` — benign-traffic accuracy (and, where relevant, memory) vs.
  plain Count-Min at matched parameters. Run this sanity check first for any folder.
- `blackbox_attack.py` / `semi_adaptive_attack.py` — the generic B-level and
  S-level cover-set attacks, present in every folder.
- One or more sketch-specific files — a W-level attack (and sometimes a
  defense) built around whatever makes that sketch's design distinctive.

| Directory | Sketch | Extra files beyond the pattern above |
|---|---|---|
| `count_min/` | Count-Min Sketch | `public_hash_attack.py` (W-level), `keyed_defense.py`, `disagreement_defense.py` |
| `hyperloglog/` | HyperLogLog | `public_hash_attack.py` (W-level register-inflation), `keyed_defense.py` |
| `salsa/` | SALSA-CMS (Count-Min + bucket merging) | `public_hash_attack.py` (W-level), `merge_exploit_attack.py` (forces a merge to pollute a target's shared bucket) |
| `elastic/` | Elastic Sketch (heavy-part cache + Count-Min light part) | `light_part_attack.py` (cover-set attack once a flow misses the heavy part), `heavy_part_eviction_attack.py` (forces a protected flow out of the heavy part) |
| `hashpipe/` | HashPipe (multi-stage eviction pipeline) | `eviction_erasure_attack.py` (W-level — erases a flow entirely rather than inflating it) |
| `nitrosketch/` | NitroSketch (sub-sampled Count-Min) | `sampling_schedule_attack.py` (W-level — exploits knowing the sampling schedule) |
| `univmon/` | UnivMon (leveled pyramid of Count-Mins) | `level_rescaling_attack.py` (W-level — exploits the distinct-count query's level rescale) |
| `fcm_sketch/` | FCM-Sketch (probabilistic Morris counters) | `probabilistic_counter_attack.py` (studies the exponential cost of pushing one counter higher) |
| `countless/` | CountLess (Count-Min + conservative update) | `conservative_update_attack.py` (W-level — checks whether conservative update adds any real protection) |
| `beaucoup/` | BeauCoup (distinct-destination superspreader detector) | `coupon_cover_attack.py` (W-level — forges a false superspreader alarm) |

Root files:

- `run_all_experiments.sh` — runs every script in every folder and saves the
  output.

## Running everything

```bash
bash run_all_experiments.sh
```

This runs every harness, baseline, and attack script across all ten folders,
in order, printing output to the terminal and also saving it to
`experiment_output/<folder>/<script>.txt`.

This assumes that `python3` is the user's Python command, with `numpy`.

If your usual Python command isn't plain `python3`, or `python3` resolves to
interpreter instead of editing it:

### Running one folder, or one script, by hand

```bash
cd <folder>
python3 harness.py              # self-test: confirms the implementation matches theory
python3 baseline.py             # benign-traffic accuracy vs. plain Count-Min
python3 blackbox_attack.py      # B-level attack
python3 semi_adaptive_attack.py # S-level attack
python3 <sketch_specific_attack>.py   # the folder's own W-level / design-specific attack(s)
```

Every script is self-contained and prints its own interpretation of the
result at the end, so reading the terminal output (or the saved `.txt` file)
should make sense without needing to read the source first.

## Requirements

- Python 3.8+
- NumPy (`pip install numpy`)

Nothing else outside the standard library is required.