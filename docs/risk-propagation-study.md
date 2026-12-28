# Phase 3: inherited exposure, depth and evidence sensitivity

## Question and contribution

Does expanding from direct dependencies to the full resolved inventory
change the observed security evidence, and does the dependency evidence
source change the result? The goal is not to construct a validated
probability of compromise. This pilot separates package advisory matches
from repository security-practice signals and explicitly reports
uncertainty rather than silently assigning missing evidence zero risk.

This work extends [Phase 1](inherited-risk-study.md) and
[Phase 2](native-resolution-study.md). It uses a paired design: the same
six pinned PyPI/npm roots, frozen provider graphs and native locks, and
a common new evidence capture over the union of their identities. The
Go root remains an unavailable provider control, not a zero-dependency
sample, and is excluded from paired totals.

## Reproduce

Dependencies: Python 3.11+, uv, committed lock. No native tools or network
calls are required for replay after dependency installation.

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.propagation \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip \
  examples/risk-propagation-v1/snapshot.zip \
  --output /tmp/bear-propagation-replayed.json
cmp /tmp/bear-propagation-replayed.json examples/risk-propagation-v1/result.json
uv run --offline --no-sync pytest -q
```

The evidence archive contains all requested public API response envelopes,
including failures; inventory and SHA-256 metadata; exact requested keys;
capture timestamps; and hashes binding both preceding input archives.
Replay reconstructs the inventories from original archives, verifies all
three archives and the version-query inventory, and parses OSV results
using the Phase 1 validation rules. Hashes establish internal integrity
and binding, not an authenticity guarantee or trusted timestamp.

### Fresh common-window collection

```sh
out="$(mktemp -d)"
uv run python -m bear_research.propagation_capture \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip "$out/evidence.zip"
uv run python -m bear_research.propagation \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip "$out/evidence.zip" \
  --output "$out/result.json"
```

Fresh collection queries deps.dev version metadata, the public OpenSSF
Scorecard API and OSV. It uses the already frozen dependency inputs,
not a new resolution; for new input graphs/locks rerun Phase 1 and Phase 2
first. Do not expect future API responses or reports to be byte-identical
to the archived run. Do not overwrite the original evidence. If the
environment uses a SOCKS proxy, configure HTTP(S) proxy support or install
the optional HTTPX SOCKS transport in a suitable environment; the archived
run used the configured HTTP(S) proxies.

## Experimental procedure

1. Validate both previous captures. Reconstruct provider minimum
   root-to-dependency shortest paths on actual indexed nodes. Reconstruct
   native npm minimum depth from Phase 2's lock location traversal
   (including resolved peers); preserve unknown depths for unvisited
   lock identities. Python locks retain inventory only: all native Python
   dependency depths are unknown. Exact package identities are the
   (ecosystem, normalized package name, literal version) tuple; do not
   merge PEP 440-equivalent spellings or infer a missing result from one.
2. Collect version metadata, Scorecard responses for candidate repositories
   (including spelling variants), exact-version OSV batches and advisory
   details over the union of all provider, native and scanner-only
   identities, including roots. All source comparisons use the same
   freshly collected evidence and canonical structured-mapping policy.
   Source spelling alternatives are retained but not substituted into the
   primary Scorecard calculation. The underlying graphs and APIs may
   nevertheless have different vintages.
3. For every root and source, exclude the root itself from dependency
   exposure. Count each exact identity once per root, independently of
   number of paths, then bucket by depth 1, 2, 3+, or unknown. For
   root-scoped aggregation, a package shared by two roots contributes
   two occurrences. For global union aggregation it contributes one.
4. OSV bounds: denominator N is the entire observed inventory; P is the
   number of package identities with at least one reported advisory,
   U is the number with unknown/partial results and no reported match.
   Report [P/N, (P+U)/N]. Partial positives count once in P. These are
   missing-evidence bounds, not statistical confidence intervals, and
   do not bound undetected vulnerabilities. An OSV no-match is not
   proof of security. Alias groups are deduplicated transitively using
   archived advisory details; unavailable details make the exact
   group count unknown.
5. Scorecard bounds: for each illustrative threshold t in {4, 6, 8},
   let L be identities with a candidate repository and an available
   score strictly below t. Let M be missing scores (including unmapped
   or ambiguous repository evidence). Report [L/N, (L+M)/N].
   These thresholds are exploratory choices, not OpenSSF policy or
   validated risk classifications. Repository signals are copied to
   package occurrences, not assumed to be package-version security
   scores; source metadata is not proof of release ownership.
6. Depth sensitivity uses a transparent illustrative weighting:
   w(1)=4, w(2)=2, w(3+)=1. Replace all counts in the preceding formulas
   with weighted sums, not probabilities. Do not calculate a weighted
   value if any inventory depth is unknown. Compare native/provider
   weighted results only for npm roots with complete native depth.
   Empty denominators yield null fractions; no scan results are not
   equivalent to no dependencies.
7. Compare provider-only, native-only and shared exact identity sets,
   including shared-depth changes where available. Recover observed
   SBOM sets from Phase 2's validated comparisons and quantify omitted
   native evidence rather than assigning scanned-out packages zero risk.
8. For Linux-Python/npm and Windows-Python/npm scenarios, aggregate
   exactly six paired roots; the unavailable Go root is excluded. npm
   host and lock scope stay the same in both scenarios. Report shared
   exact package identities and candidate repository owners across
   distinct roots. Alias-group root fan-out counts known affected roots
   once, not number of package paths or advisory identifiers. This is
   scope fan-out, not an estimated compromise probability.

## Observations

The common capture finished on 2026-12-28 at 17:05:51 UTC (started
17:05:29 UTC). It archived 257 responses: 103 version metadata requests
(all HTTP 200), 104 Scorecard repository spelling lookups (85 available,
19 HTTP 404), three successful OSV batch responses and 47 successful
advisory-detail responses. Root advisories are captured for completeness
but excluded from inherited-dependency counts.

Evidence archive SHA-256:
`71d41a56e61a39d39bd3f53036c53d5e44d08753dcbf7650f3535673ec07b06a`.

### Direct versus full provider scope

Across six paired roots, the provider graph has 112 dependency
occurrences: 48 direct and 64 deeper. The threshold-6 bounds expand
substantially as dependency scope expands.

| Scope | Occurrences | OSV positive | Scorecard available | Score below 6: lower–upper |
| --- | ---: | ---: | ---: | ---: |
| Direct | 48 | 3 | 46 | 17–19 (35.4–39.6%) |
| Known transitive | 64 | 0 | 39 | 32–57 (50.0–89.1%) |
| Full | 112 | 3 | 85 | 49–76 (43.8–67.9%) |

In this sample, deeper nodes do **not** add any observed OSV-positive
identity. All three matches are direct dependencies of Express 4.21.2:
body-parser 1.20.3, path-to-regexp 0.1.12 and qs 6.13.0. The eight
alias groups recovered from these dependency matches apply only to
Express in this paired sample. Express itself has a repository
Scorecard score of 8.9, illustrating that a high root repository
score does not rule out dependency advisory matches. No exploitability
or runtime reachability conclusion follows.

The 64 deeper dependency occurrences do add 32 known below-threshold-6
repository signals and 25 missing scores. This is the primary evidence
that restricting this study to direct dependencies hides both observed
security-practice signals and uncertainty. It does not demonstrate that
deeper dependencies are causally less secure.

### Inventory-source sensitivity

Linux and Windows paired scenarios produced the same identity-set
results for these roots. The following counts are per scenario, not
summed across the two Python targets.

| Metric | Provider | Native |
| --- | ---: | ---: |
| Root-scoped dependency occurrences | 112 | 106 |
| Distinct exact identities | 93 | 90 |
| Distinct identities with OSV matches | 3 | 3 |
| Recovered advisory alias groups | 8 | 8 |
| Shared exact identities across roots | 19 | 16 |
| Shared candidate repositories across roots | 19 | 15 |
| Scorecard available (occurrences) | 85 | 81 |
| Below threshold 6 (occurrences, bounds) | 49–76 | 47–72 |

Here choice of inventory changes evidence denominators and shared
dependency fan-out, but not the observed positive OSV package set.
Both inventories have complete OSV query responses for their matched
identities. Raw Python version spelling differences and provider
metadata identity validation can affect mapping coverage; no alias
substitution is done in this comparison. Differences cannot be
attributed to a provider defect.

### Depth sensitivity (npm only)

All native npm lock identities in this sample were assigned known depth.
The npm-only comparison has 34 direct occurrences in both sources;
provider has 62 deeper, native 56.

| Metric | Provider | Native |
| --- | ---: | ---: |
| Unweighted dependency occurrences | 96 | 90 |
| Depth-weighted units | 221 | 215 |
| Weighted OSV-positive units | 12 | 12 |
| Weighted below-threshold-6 bounds | 102–131 | 100–125 |

The weights favor nearer dependencies by construction and are not
validated against outcomes. Native Python has 16 unknown-depth
occurrences per scenario: aggregate native weighting is suppressed,
rather than incorrectly classifying these as direct dependencies.

### SBOM scanner control

The Phase 2 isolated Python pylock scans contained no selected identities;
the requirements projection recovered all 32 root-scoped target
occurrences. Phase 3 reports the missing native inventory and its
evidence separately, with null exposure fractions for an empty observed
inventory. npm lock scanning retained all 90 dependency occurrences.
These are the same frozen Syft controls, not a new scanner experiment.

## Limitations and extension

* Six convenience-sample roots, two ecosystems, two Python profiles;
  Go is explicitly excluded from paired conclusions. No representative
  sampling, trend claim or statistical inference.
* No native Python graph, installed or runtime inventory, build scope,
  severity aggregation, exploit path or causal model. npm traversals
  reflect lock path relationships, including peers, not execution paths.
* Exact identity and candidate repository joins are imperfect.
  Missing-response bounds are conditional on observed inventory, which
  itself may be incomplete. Provider graph and native lock resolution
  dates and semantics can differ.
* Scorecard observations are repository-level measurements at a commit
  and date, not package-specific release attestations. Bounds do not
  combine these signals with advisories into a synthetic overall score.
* All dependency OSV positives happened to be direct in this sample;
  the transitive-positive regression test is explicitly synthetic.
  Future work should add prespecified transitive-positive roots and
  negative controls, Go graph evidence, independent runtime scope checks,
  and graph ingestion into GUAC.
