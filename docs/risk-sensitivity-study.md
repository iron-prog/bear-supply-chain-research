# Phase 6: sensitivity, uncertainty and ranking robustness

## Research question

Can a single inherited-exposure index be interpreted reliably when the
dependency inventory, score weighting, depth and availability of evidence
change? This study tests a deliberately simple **illustrative index**.
It does not estimate compromise probability, severity, reachability,
financial loss, or production risk, and is not an official BEAR model.
No policy weights are optimized or promoted as correct.

## Experimental design

The Phase 5 benchmark is the real empirical input: 15 pinned package
versions, 20 native target cases and 375 public security responses in a
common-window capture (2026-12-28). Phase 6 recomputes Phase 5 from its
original verified archives and rejects a mismatch with its frozen
result. It records the SHA-256 of those inputs, the benchmark result
and the Phase 6 protocol. No new API requests are required; this is a
secondary experiment on actual collected observations, not fabricated
package metadata or a fresh longitudinal sample.

The weight grid, baseline, depth alternatives, missing-evidence
levels, hash seeds, channels and scope/mapping controls were recorded
in [protocol.json](../examples/sensitivity-v1/protocol.json) before
running the Phase 6 computations. This is a prospective analysis
protocol for an already observed dataset, not an independent blind
registration. The shared-evidence masks are an additional exploratory
control. All outcomes are retained, not just favorable scenarios.

### Baseline

One case per root (Python Linux, npm captured host, Go Linux amd64
selected modules). Count distinct exact package-version identities
within each root, exclude the root itself, and do not collapse
versions or package ecosystems. There are 120 occurrences, 118 unique
identities and nine nonempty roots. Empty inventories are N/A for
inherited averages, not 0 risk. Root vulnerability evidence is outside
this index. Use each root's dependency set as its own denominator.

For each dependency identity i:

* V_i = 1 if there is at least one observed exact-version OSV match,
  0 if the completed lookup returned no match, [0,1] otherwise.
  Multiple advisory aliases do not increase this indicator. A partial
  positive remains positive.
* M_i = 1 - Scorecard_i / 10 if the canonical candidate repository
  observation is available, [0,1] otherwise. This is an illustrative
  security-practice deficit, not a calibrated measure of danger.
  Candidate repository mapping is not proven release ownership.
* Given OSV weight a and dependency weight w_i, the index is

  `R = sum_i w_i * (a * V_i + (1-a) * M_i) / sum_i w_i`.

All terms are nonnegative, so substituting each unknown with its
lower and upper endpoints yields exact individual-root bounds
conditional on that inventory, mapping and weighting policy. They
do not cover omitted dependencies, undetected advisories, incorrect
mappings or future changes. A no-match result is only evidence of
what the database returned, not absence of vulnerabilities. Repository
scores relate to captured repository revisions, not necessarily the
release being analyzed.

The baseline uses a=0.5 and w_i=1. It intentionally averages exposure
rather than count burden. A larger graph can have a lower mean despite
more affected identities; always retain dependency count and the Phase
5 advisory counts alongside this index. No severity or exploitability
weight enters the model.

### Weight and depth grid

5 OSV weights (0%,25%,50%,75%,100%) x 3 depth policies:

* flat: all weights 1;
* decay, unknown deep-like: direct 4, second 2, deeper 1, unknown 1;
* decay, unknown direct-like: same confirmed depth weights, unknown 4.

Unknown depth remains unknown. These are joint endpoint **scenarios**
for the weight of unknown-depth identities, not assigned graph edges
and not exhaustive bounds across every independent depth assignment.
Python native depth is unknown, while npm and Go have the respective
captured graph/static import evidence. The known-depth decay itself
is a sensitivity assumption; no claim that transitive exposure is
inherently less serious.

### Rankings and uncertainty

Use exact rational arithmetic internally (including Scorecard decimals)
to avoid rounding-induced tie breaks. Display floats only after
calculating ranks. Higher index means higher illustrative exposure;
the midpoint (L+U)/2 orders cases for comparison, not a probability
or imputed truth. Competition rank = 1 + count of strictly higher
midpoints. Top-k includes every tie at a qualifying rank.

For each root i, compute conservative positional bounds:

* best = 1 + count of other roots with L_j > U_i;
* worst = n - count of other roots with U_j < L_i.

The conditions include arbitrary tie orderings. Correlated evidence
and mutually constrained observations can make these outer bounds
loose. A position is guaranteed top three only if worst <= 3;
not ruled out if best <= 3. These are not percentiles or statistical
confidence intervals. Across the 15 model scenarios also report
observed minimum/maximum midpoint rank and count in top-three.

A pair comparison accounts for all unordered pairs in the common
nonempty cohort: strict concordance, strict reversal, a transition
into/out of tie, or tie in both. Agreement uses only strict-strict
pairs and is N/A without any. Top-three Jaccard is set intersection
divided by union, N/A for an empty union. Comparisons with <=3
rankable roots trivially include all roots in both top-three sets;
an overlap of 1 does not establish robust ordering. Report per-root
score changes and max competition-rank shift on the same cohort.

### Actual scope controls

At fixed baseline weights, compare the primary native inventory with:

* provider graph where validated (record unavailable roots separately);
* observed Syft set reconstructed from exact identity differences;
* raw Python lockfile scan (as opposed to requirements projection);
* Go manifest dependencies from verified Go archive;
* Go static import dependencies with known imported depths;
* Windows Python native selection.

Only the eligible ecosystem/cohort is compared; pairs are restricted
to roots nonempty in both scopes, with exclusions retained. A scope
adding or losing roots may be important even if remaining order is
unchanged. Report both nonempty counts; never interpret unavailable or
empty observations as negative security evidence. Scanner-only
identities retain unknown depth and use archived exact identity
security evidence. Go manifest and static import sets are different
reference scopes, not additional scanner outputs.

### Actual mapping controls

Compare canonical Scorecard observations with captured source-spelling
lookups, and require exactly the same unique candidate under the
HTTPS-only policy. The latter is a restrictive same-candidate
control, not a full alternative repository mapper. If the strict
candidate does not match, mark that score unknown rather than
guessing another source.

### Counterfactual missing-evidence controls

Select groups only from observed baseline evidence. OSV masks operate
on exact identity across all consumers; Scorecard masks operate on
canonical repository across all affected versions and consumers.
For each channel (OSV only, Scorecard only, both), each removal level
(0%,25%,50%,100%) and each of 20 fixed seeds, sort eligible groups by
SHA-256 of canonical JSON [channel, seed, group], then group key as
tie-breaker. Mask the first floor(n*p/100) groups. Prefixes are nested
within each seed/channel; both-channel experiments use the same
channel-specific masks as the single-channel experiments.

There are 240 evaluated cells/seeds, including repeated endpoint
controls. Removing real observations replaces them with [0,1], not
with zero. All per-root intervals must contain their unmasked
intervals; the engine checks that invariant for every trial. Report
min/mean/max across seeds, not independent replicates or confidence
intervals. These masks do not estimate real outages or missingness
mechanisms. The all-missing control must return [0,1] for every
nonempty root, all midpoint ranks tied, no certain top-three position.
A zero strict reversal count under this outage is **not** stability.

An exploratory shared-group mask measures interval width increase
for each root consuming the same exact identity or candidate
repository. It illustrates correlated evidence dependence, not a
cascade or attack simulation.

## Results

The complete generated tables and machine-readable outcomes are saved
in [summary.md](../examples/sensitivity-v1/summary.md) and
[result.json](../examples/sensitivity-v1/result.json).

* At equal weights no rankable root is guaranteed a top-three
  position. Seven of the nine are not ruled out. Mean interval width
  is 0.087 (on a 0–1 scale).
* Across 15 weight/depth scenarios, as many as 15 of 36 unordered
  pairs strictly reverse relative to the baseline. Top-three
  midpoint set Jaccard falls as low as 0.2. At equal OSV weight,
  switching from flat to depth decay produces 3 or 7 strict reversals,
  depending on the unknown-depth assumption.
* Restricting repository mappings to the same HTTPS-only candidate
  raises mean interval width from 0.087 to 0.220, produces four strict
  reversals and a top-three overlap of 0.5. Source-spelling lookup
  changes the mean width to 0.084 without reversing any strict pair.
* Primary scanner scope changes one strict pair ordering and at least
  one midpoint by 0.130. Manifest and static import scope comparisons
  each have a maximum absolute change of 0.130; their cohorts are
  too small for meaningful top-three stability claims.
* The provider comparison has six paired nonempty roots and no strict
  reversals; six of all 15 provider graphs are unavailable or invalid
  under the strict Phase 5 rule. Raw Python lock scanning has no
  paired nonempty case. Neither result supports universal agreement.
* Python Windows adds a rankable Click case (Colorama); the three
  already nonempty paired cases have unchanged scores.
* At 50% dual-channel masking the mean conditional width is 0.530
  (range 0.497–0.577), and mean midpoint top-three overlap is 0.425.
  A complete dual-channel mask yields width 1 and 36 tie transitions.
* There are four shared observed evidence groups: exact mime-db and
  mime-types versions, and their candidate repositories, each used
  by Express and Axios. Masking one group widens each affected
  interval by 0.0102 and 0.0227 respectively. This dependence means
  the observations are not independent across roots.

## Reproduction

After installing the locked Python environment, no network,
ecosystem tools or GUAC instance is required:

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.verify_research
uv run --offline --no-sync python -m bear_research.sensitivity \
  examples/benchmark-v1 examples/sensitivity-v1/protocol.json \
  --output /tmp/bear-sensitivity.json
cmp /tmp/bear-sensitivity.json examples/sensitivity-v1/result.json
uv run --offline --no-sync python -m bear_research.sensitivity_report \
  examples/benchmark-v1 examples/sensitivity-v1/protocol.json \
  --output /tmp/bear-sensitivity.md
cmp /tmp/bear-sensitivity.md examples/sensitivity-v1/summary.md
uv run --offline --no-sync pytest -q
```

The protocol is versioned and restricted to the predefined v1
specification; changing it requires a new model/protocol revision.
For fresh evidence, follow Phase 5 collection instructions then
generate its result.json first. Phase 6 can analyze such a new
benchmark with the same protocol, but the frozen numerical
regression is specific to the original data. Do not overwrite the
archived benchmark or reports. CI replays every phase.

## Limitations and proposed use

The sample is small and purposively assembled; rankings are not
population estimates. Historical vulnerable versions are included
as positive controls. Unknown depths, missing packages, candidate
mapping, Scorecard freshness, advisory coverage and static versus
runtime discrepancies all limit inference. Bounds are conditional;
outer rank bounds are conservative, not a joint probabilistic model.
There is no independently observed target variable to calibrate
weights, no claim that a specific model is predictive, and no
expanded GUAC run in this phase. The sensitivity scenarios are not
a new collection or temporal trend.

The practical recommendation is to present explicit inventory
scope, coverage and separate observed vulnerability/security-practice
signals first; if a composite is needed for exploration, show its
assumptions and ranges, not a definitive league table. A future
validation study would need an independently selected larger dataset,
predefined outcome, policy justification, and temporal evidence.
