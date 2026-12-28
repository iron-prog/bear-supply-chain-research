# Measuring inherited supply-chain evidence across ecosystems

**Independent BEAR-aligned research prototype — December 28, 2026**

## Abstract

Software supply-chain evidence is sensitive to package identity, dependency
scope and data availability. This project evaluates those factors across
PyPI, npm and Go using frozen public API responses, native resolver output,
CycloneDX SBOMs and a real GUAC GraphQL graph. The work is a methodological
pilot, not a representative measurement of ecosystem risk.

The expanded benchmark prespecified 15 version-pinned roots (five per
ecosystem) and produced 20 native resolution cases. Under the primary
Linux scenario, 120 root-scoped dependency occurrences represented 118
distinct package-version identities. All 118 had complete OSV query
responses; nine had observed advisory matches and 102 had available
repository Scorecard observations. A real static Go import graph reached
one OSV-positive dependency at depth three. Scope, target platform and
identity spelling materially affected evidence joins. Negative results and
unavailable graphs are preserved rather than converted to empty successes.

## 1. Research questions

* **RQ1:** How does source-project mapping affect repository evidence
  coverage for exact dependency versions?
* **RQ2:** How do native resolution, provider graphs and SBOM inputs differ?
* **RQ3:** How does dependency depth change observed inherited exposure
  and uncertainty?
* **RQ4:** Does a graph backend preserve scope, version identities and
  evidence provenance?
* **RQ5:** Do findings persist in a larger, explicitly balanced benchmark,
  including positive and negative controls?

## 2. Reproducibility

The entire project is independently replayable with Python 3.11+ and uv.
A reviewer does not need Go, npm, Syft, GUAC, public API credentials or
network access after dependency setup.

```sh
git clone https://github.com/iron-prog/bear-supply-chain-research.git
cd bear-supply-chain-research
uv sync --locked
uv run --offline --no-sync python -m bear_research.verify_research
uv run --offline --no-sync pytest -q
```

The consolidated verification command recomputes seven JSON reports
(Phase 4 has two) and both generated Markdown summaries and
requires byte equality with the committed results. CI also runs
this verification. The captures retain SHA-256 evidence inventories
and anchor downstream captures to their specific input archives.
These establish local integrity and reproducibility, not signed
attestations or a trusted timestamp.

## 3. Evidence pipeline

```mermaid
flowchart TD
    A[Pinned roots and study protocol] --> B[Provider graph API]
    A --> C[Native resolver and static import evidence]
    C --> D[Syft SBOM observations]
    B --> E[Exact inventory identities]
    C --> E
    D --> E
    E --> F[Common version metadata, OSV and Scorecard capture]
    F --> G[Exposure and missing-evidence bounds]
    E --> H[GUAC scoped graph pilot]
    H --> I[Independent graph reconciliation]
    G --> J[Frozen reports and regression tests]
    I --> J
```

The analysis separates package version, repository candidate, advisory
identifier and graph occurrence. No composite risk score is fitted to an outcome; Phase 6 stress-tests
an illustrative index.
OSV evidence is exact-version query evidence, not exploitability,
reachability at runtime or proof of safety. Scorecard is a repository
observation at a recorded commit and date, not a package-version rating.

### Earlier phases and empirical controls

| Phase | Result | Reference |
| --- | --- | --- |
| 1 | 260 captured API responses; structured mapping scored 76/93 identities vs 19/93 under strict HTTPS links | [Mapping study](inherited-risk-study.md) |
| 2 | Nine native cases; isolated pylock scan 0/32, exact requirements projection 32/32, npm lock scan 90/90 | [Native resolution study](native-resolution-study.md) |
| 3 | 112 provider vs 106 native occurrences; 64 deeper provider occurrences added 32 observed below-6 scores but no additional OSV-positive identity | [Exposure study](risk-propagation-study.md) |
| 4 | Live GUAC graph recovered 118/118 package identities, 345/345 scoped edges, 203/203 depths; 49/49 normalized OSV observations | [GUAC/Go study](guac-graph-study.md) |

These are distinct captures and samples. Counts should not be summed
into one denominator. The Phase 4 GUAC experiment is direct GraphQL
projection into an in-memory backend, not native GUAC file ingestion.

## 4. Expanded benchmark protocol

The [sample manifest](../examples/benchmark-v1/sample.json) was fixed
before any Phase 5 graph or security capture and contains a reason for
each version. This is balanced purposive sampling, not a random draw
or an externally registered study. It includes prior pilot cases,
historical-version hypotheses, a Windows marker control, zero-dependency
controls and a semantic Go import path control. We did not discard
negative results or replace roots after observing their responses.

| PyPI | npm | Go |
| --- | --- | --- |
| requests 2.19.0 | express 4.17.1 | cobra v1.9.1 |
| click 8.1.7 | axios 1.7.9 | go-restful/v3 v3.7.4 |
| flask 3.1.2 | commander 12.1.0 | uuid v1.6.0 |
| idna 3.10 | lodash 4.17.21 | pkg/errors v0.9.1 |
| rich 13.9.4 | yargs 17.7.2 | zerolog v1.33.0 |

* Python: uv pip compile with pinned CPython 3.12.0 targeting Linux
  x86_64 or Windows x86_64. Raw pylock and lossless exact requirements
  projection are scanned separately.
* npm: npm package-lock-only v3 resolution, scripts disabled, one
  Linux-host lock per root. Preserve location-specific path edges.
* Go: one synthetic consumer per module, Linux amd64 CGO disabled.
  Record `go mod edit -json`, `go list -m -json all`,
  `go mod graph`, `go list -deps -json .`, manifest, checksum
  file and Syft output. Preserve full semantic import paths and MVS
  requirement vs selected version. Selected-but-not-imported depth
  is unknown, not direct.
* Collect provider graph responses for every root, including unavailable
  results. Then query one common security-evidence window over the union
  of native, provider and extra scanner version identities plus roots.
  Earlier Go OSV queries are included in the native archive but not
  used in the main comparison; the common collection is authoritative.

The original sample SHA-256 is
`79b5f232e340d92474839cfc5e52a3caa387e98c5887bac154502abf3dd7daca`.

The common evidence capture ran on 2026-12-28 17:32:51–17:33:11 UTC.
It contains 141 version responses, 135 Scorecard spelling lookups
(119 available, 16 not found), three successful OSV batches, and 96
advisory-detail responses. The graph archive separately contains
15 responses. All version requests returned HTTP 200; an HTTP success
is not sufficient for a valid identity join. See the
[generated summary](../examples/benchmark-v1/summary.md) for all input
digests and per-root results.

### Metrics

Reference recovery is |reference ∩ observation| / |reference|;
observed agreement uses |observation| as denominator. Jaccard uses
the union. These are set agreement metrics, not proof that a reference
is ground truth. Literal version strings are retained; PEP 440
equivalent spellings are separately exposed. Report micro aggregation
over root-scoped occurrences and macro mean over nonempty reference
cases; zero denominators are null, never a fabricated 100%.

For OSV, observed positives include partial results with IDs, and
unknown without observed IDs contributes to the upper missing-evidence
bound. For Scorecard threshold t, lower count is observed scores
strictly below t; upper adds all unscored identities. Thresholds
4, 6 and 8 are exploratory, not official security categories.
The pilot's depth weighting is illustrative, never a calibrated risk
probability. Native Python depth remains unavailable. Root advisories
are separate from dependency observations.

The primary scenario uses one Linux Python case, one npm lock and
one Go selected list per root; a secondary scenario changes only the
Python target to Windows. Do not aggregate both scenarios as independent
samples. Go comparison to provider graphs is unavailable by design
of the observed evidence, not zero dependency count.

## 5. Results

### 5.1 Availability and identity

Ten graph requests returned HTTP 200. The idna 3.10 request returned
a graph SELF node with literal version 3.10.0: PEP 440-equivalent
but rejected by the strict literal root check. Thus nine graphs are
available, one invalid under the strict policy, five HTTP 404 (all Go).
This is an observation about this endpoint, request and date, not a
claim that deps.dev has no Go data. The raw response is archived.

| Ecosystem | Available paired roots | Provider reference occurrences | Native occurrences in paired roots | Exact matches | Micro recovery | Macro recovery |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PyPI Linux | 4 | 13 | 13 | 9 | 69.2% | 61.1% |
| npm | 5 | 89 | 86 | 85 | 95.5% | 94.7% |
| Go | 0 | N/A | N/A | N/A | N/A | N/A |

The empty available cases remain in the case counts but are excluded
from macro denominators. Literal spelling and resolution vintages can
both explain differences, so these are not provider accuracy rankings.

### 5.2 Scanner scope

| Reference scope | Observed exact identities / reference occurrences |
| --- | ---: |
| PyPI Linux isolated pylock | 0/13 |
| PyPI Linux requirements projection | 13/13 |
| PyPI Windows isolated pylock | 0/14 |
| PyPI Windows requirements projection | 14/14 |
| npm package-lock | 86/86 |
| Go selected module list | 8/21 |
| Go manifest requirements | 8/8 |
| Go static-import inventory | 4/4 |

Go scanner observations include four additional identities beyond the
static-import scope. The same Syft output fully agrees with manifest
requirements, but not the larger selected list or narrower static
import list. Input formats and scope therefore matter; this does not
establish a Syft defect. Native Python requirements projection is
derived from the original lock, not a second independent resolution.

### 5.3 Inherited exposure

| Primary Linux scenario | Occurrences | OSV-positive | Scorecard available |
| --- | ---: | ---: | ---: |
| PyPI | 13 | 2 | 10 |
| npm | 86 | 6 | 76 |
| Go | 21 | 1 | 18 |
| Total | 120 | 9 | 104 |

All 120 root-scoped occurrences had complete OSV query results. After
deduplicating across roots, there were 118 identities, nine with
observed OSV matches and 28 alias groups. There were 113 identities
with candidate repository mappings and 102 with available Scorecard
observations. The below-6 bound is 70–86 of 118 (59.3–72.9%).
These are repository-practice signals; neither fraction is a
probability of a security incident.

The native Go zerolog v1.33.0 static import closure includes
`golang.org/x/sys@v0.12.0` at known depth three; the exact OSV query
has observed advisory identifiers. This is a genuine transitive-positive
control, not an injected vulnerability. It does not establish runtime
exploitability. The prespecified older Express hypothesis had six
positive dependencies, all direct in this sample. Native Python
positives cannot be attributed to depth without a graph.

There are two shared exact dependency identities across distinct
primary roots and zero observed cross-ecosystem candidate repository
bridges. Candidate links are not proof of release ownership. Absence
of bridges in this small sample is not a general cross-ecosystem result.

### 5.4 Positive, negative and synthetic controls

* Click 8.1.7 has zero dependencies in the Linux capture but selects
  colorama 0.4.6 in Windows. The other four Python roots do not change
  selected identities across the two targets.
* Commander, lodash, UUID and pkg/errors were successful native
  zero-dependency controls; idna also had an empty native inventory.
  Some zero-dependency roots have own OSV matches, demonstrating that
  dependency-free does not mean vulnerability-free.
* Go-restful/v3 preserves the complete module path and root is
  OSV-positive, as in Phase 4. Root matches stay out of inherited counts.
* Thirteen nonempty native target cases were each subjected to synthetic
  omission, same-count version substitution and duplicate controls.
  All 13/13 version substitutions were detected by set reconciliation;
  a count-only comparison detects 0/13. These are intentionally
  simulated identity mutations of captured sets, not observed scanner
  errors or an independent sensitivity estimate.

## 6. Fresh replication

Use the tool versions recorded in the native and Go archives (uv, npm,
Node, Go, Syft), with the required tools on PATH. The archived platform
was Linux x86_64. The collection is lock-only/static analysis, does not
run application code or dependency tests, and uses public registries
and APIs. No existing project is modified.

```sh
out="$(mktemp -d)"
cp examples/benchmark-v1/sample.json "$out/sample.json"
uv run python -m bear_research.benchmark_capture "$out"
uv run --offline --no-sync python -m bear_research.benchmark "$out" \
  --output "$out/result.json"
uv run --offline --no-sync python -m bear_research.benchmark_report "$out" \
  --output "$out/summary.md"
```

The capture command can also run separate stages using
`--stage graphs`, `--stage native`, `--stage go`, `--stage security`.
Run graphs before native, and both native and Go before security.
Outputs refuse overwrite. Fresh collection timestamps, registry
resolution and API responses can differ; only frozen replay is
expected to be byte-identical. Use a working HTTP(S) proxy configuration
if needed; SOCKS support is optional. The original archives are not
overwritten by fresh runs.

## 7. Limitations and threats to validity

* Small purposive sample, no random sampling, confidence intervals or
  population-level claims; historical-version controls may overstate
  exposure relative to typical maintained consumer versions.
* Provider graphs, native locks and security APIs have separate
  collection vintages and semantics. Exact-string joins intentionally
  surface normalization problems rather than infer equivalence.
* Static imports and selected module lists are not installed or runtime
  scope. Native Python has inventory only; Go provider requests were
  unavailable. npm resolution uses one host target.
* The Scorecard mapping is candidate metadata, not source ownership
  verification. OSV matches are reported observations; no match does
  not guarantee safety. Alias groups depend on available details.
* Missing-evidence bounds do not account for vulnerabilities outside
  the database, omitted packages, or unsupported ecosystems.
* The larger benchmark does not rerun GUAC ingestion on all 15 roots;
  GUAC compatibility is established on the Phase 4 sample only.
* No timing or performance scalability ranking is inferred.
  The expanded experiment is a coverage/identity benchmark.
* Findings are local tool/version observations; they do not imply
  defects or claim novelty over ongoing BEAR research.

## 8. Suggested BEAR follow-up

1. Agree on a shared definition of resolver, manifest, static-import and
   deployed scopes before assessing inherited exposure.
2. Include exact-version and source-repository identity diagnostics in
   evidence ingestion, including canonicalized spelling controls.
3. Preserve unknown/partial evidence rather than treating missing scores
   or empty scanner outputs as low risk.
4. Extend the sample with predeclared population criteria, platform
   matrix, Go provider alternatives and independent runtime evidence.
5. Validate GUAC-native ingestion formats and persistent backends on
   a larger matched corpus, with independent graph query controls.

## 9. Phase 6: sensitivity and uncertainty

The [sensitivity study](risk-sensitivity-study.md) tests a bounded,
illustrative exposure index over the archived benchmark, with 15
weight/depth scenarios, observed scope and mapping alternatives, and
240 deterministic missing-evidence trials. Among nine rankable roots,
no root is guaranteed a top-three position under the baseline bounds.
At 50% dual-channel masking, mean interval width rises from 0.087
to 0.530. These are conditional bounds and counterfactual stress
outcomes, not validated risk probabilities. See the
[generated results](../examples/sensitivity-v1/summary.md) for all
scenarios and the exact input digests.

## 10. Mentor-facing demonstration

Use the [walkthrough](mentor-demo.md) and [architecture map](research-architecture.md)
to reproduce and discuss the findings. The demonstration verifies frozen
reports before presenting a compact summary; the full underlying data
and limitations remain available in each phase.

## References and source interfaces

* [OpenSSF BEAR working group](https://github.com/ossf/wg-bear)
* [BEAR issue #115 — package identity validation](https://github.com/ossf/wg-bear/issues/115)
* [deps.dev API](https://docs.deps.dev/api/v3/)
* [OpenSSF Scorecard](https://securityscorecards.dev/)
* [OSV API](https://google.github.io/osv.dev/api/)
* [Syft](https://github.com/anchore/syft)
* [GUAC GraphQL](https://docs.guac.sh/guac/graphql/)
* [PEP 440 version identification](https://peps.python.org/pep-0440/)
* [Go module reference](https://go.dev/ref/mod)
