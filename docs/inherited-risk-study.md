# How a source-repository join changes inherited-risk evidence

**Independent methodological pilot — capture: 2026-12-28 UTC.**
This report is supplementary exploratory research for OpenSSF BEAR, not
a mentorship deliverable, production scanner, or representative population
estimate. It asks how source-mapping policy, graph depth, and missing
repository security evidence affect what we can observe about dependency
versions. It does not rank maintainers or equate a low score with a vulnerability.

## Reproduce the complete result from a clean clone

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.study \
  examples/inherited-risk-study-v1/snapshot.zip \
  --output /tmp/bear-study-replayed.json
cmp /tmp/bear-study-replayed.json examples/inherited-risk-study-v1/result.json
uv run --offline --no-sync pytest -q
```

The archive includes 260 public API response envelopes and an integrity
manifest. Each envelope preserves the endpoint, method, query payload
(where relevant), HTTP/status evidence, collection timestamp, and parsed
body on success. Every envelope is SHA-256 checked during replay. The raw
JSON is readable using `unzip -l` or `unzip -p`; no extraction is required
for analysis. Hashes attest to archive integrity, not service authenticity.
Archive SHA-256:
`c8fe1342788579a0fc73ef59a6ffc5e1bd1b51a14ff7c57f9aa18fdb170fac2f`.

For a fresh, network-dependent collection (not guaranteed to reproduce the
same API contents), choose a new output directory:

```sh
uv run python -m bear_research.study_capture \
  examples/inherited-risk-study-v1/sample.json /tmp/bear-study-fresh
uv run --offline --no-sync python -m bear_research.study \
  /tmp/bear-study-fresh --output /tmp/bear-study-fresh.json
```

No package installation, compilation, Git checkout, or execution of
untrusted package code is performed by this study. The collector uses a
fixed allowlist of service endpoints; it never requests a URL supplied by
package metadata. API coverage depends on network and service availability.

## Question 1: what is the effect of repository mapping?

### Sample design

The intentionally small sample uses three PyPI and three npm roots with
pinned versions, plus a Go graph-availability control. The selection is
purposive: familiar HTTP/web packages, a dependency-free CLI package,
and an independent Go control. It is not random or criticality-stratified.
Versions were specified before collection (see the sample manifest).
The deps.dev graphs represent provider resolution at query time;
they are not historical installation locks or native resolver captures.

| Root | Version | Reachable dependency versions | Observed Scorecards (structured policy) | OSV matches |
| --- | --- | ---: | ---: | ---: |
| PyPI requests | 2.32.5 | 4 | 4 | 0 |
| PyPI flask | 3.1.2 | 6 | 5 | 0 |
| PyPI httpx | 0.28.1 | 6 | 6 | 0 |
| npm express | 4.21.2 | 71 | 56 | 3 |
| npm axios | 1.7.9 | 25 | 14 | 0 |
| npm commander | 12.1.0 | 0 | 0 | 0 |
| Go cobra | v1.9.1 | unavailable (HTTP 404) | N/A | N/A |

Six graphs were available and traversable; the seventh had an unavailable
graph response. Cobra's exact-version metadata and repository Scorecard
were available, but that does not establish a dependency graph.
The zero-dependency commander graph is a separate valid observation.

We traverse original graph node indices with breadth-first search before
coalescing exact (ecosystem, name, version) identities. This prevents
accidentally connecting disconnected copies of the same identity.
The minimum observed hop count describes a dependency's depth.
The root is excluded from inherited counts. Malformed graph indices,
wrong roots, unavailable graphs, node errors, and unreachable nodes
are explicitly identified; partial graphs report observed evidence only.

### Mapping control

Run both policies on the **same 93 distinct reachable dependency versions**
and the same frozen Scorecard responses:

- **HTTPS-only baseline:** accept labeled SOURCE_REPO links with
  exact HTTPS GitHub owner/repository paths.
- **Structured policy:** in addition, use normalized GitHub project
  IDs from deps.dev `relatedProjects` records explicitly identified as
  SOURCE_REPO. Conflicting source candidates remain ambiguous.
  Never infer a source repository from a homepage, issue tracker,
  package name, or arbitrary link.

The HTTPS-only policy is an intentionally restrictive control, not a
claim that it reflects all existing tools. Both policies identify
**candidate repository associations**, not verified release ownership.
The service preserves relation provenance (for example,
UNVERIFIED_METADATA or SLSA_ATTESTATION) in the archived data; this
pilot does not independently verify such attestations.

| Denominator | HTTPS-only scored | Structured scored |
| --- | ---: | ---: |
| All distinct dependency versions (93) | 19 (20.4%) | 76 (81.7%) |
| npm distinct versions (79) | 6 (7.6%) | 63 (79.7%) |
| PyPI distinct versions (14) | 13 (92.9%) | 13 (92.9%) |

The structured policy (using lowercase repository IDs) yields 57 additional dependency-version Scorecard
observations — a 61.3 percentage-point increase overall in this specific
sample. For example, the npm metadata for `body-parser@1.20.3` uses
a git+https source URL and also supplies the normalized project
`github.com/expressjs/body-parser`. A strict HTTPS-only join loses that
candidate; the structured policy retains it.

This result does **not** show that those 57 repositories improved security.
The inputs and query responses are fixed; the difference comes from
the join policy. Mapping rules can create apparent ecosystem-wide
differences even when the relevant repository metadata exists.

### Case-sensitive lookup control

Issue [#101](https://github.com/ossf/wg-bear/issues/101) already reported
that Scorecard URL path casing changes available results. We independently
tested both lookup spellings for the five distinct dependency versions
whose source-link spelling differed from the provider's normalized
repository ID. The source-link spelling is retained only when it is an
exact, unambiguous match for the canonical repository candidate.

| Version | Lowercase repo lookup | Source-link spelling lookup |
| --- | --- | --- |
| function-bind 1.1.2 | HTTP 404 | 4.5 |
| generator-function 2.0.1 | 3.1 | HTTP 404 |
| hasown 2.0.4 | 3.8 | HTTP 404 |
| safer-buffer 2.1.2 | HTTP 404 | 2.1 |
| proxy-from-env 1.1.0 | HTTP 404 | 2.9 |

This capture confirms sensitivity **in both directions**: source spelling
recovers three results, while lowercase recovers two results the source
spelling misses. Lowercase-only gives 76/93, source-spelling-first gives
77/93, and at least one lookup returns a usable result for 79/93.
The last count measures availability only; it does not resolve competing
scores or establish which scan is authoritative. All primary analyses in
this report retain the lowercase structured control for comparability.
The raw response and scan dates/commits for both spellings are archived.
A production workflow needs a policy for freshness and conflicting
scores, instead of accepting the first successful response blindly.

### Distinguish three denominators

The structured policy produces the following coverage, with exact-version
identity deduplication across the sample:

| Measurement unit | Observed / total |
| --- | ---: |
| Root-scoped version occurrences | 85 / 112 (75.9%) |
| Globally unique dependency versions | 76 / 93 (81.7%) |
| Unique candidate mapped repositories | 75 / 92 (81.5%) |

There are 19 shared dependency version identities. The three denominators
must not be interchanged. The repository denominator only includes
candidate-mapped repos; unmapped versions would not enter that denominator.
Seventeen distinct dependency versions remained unscored under the
lowercase structured policy (HTTP 404). Missing Scorecard data is not a zero.

## Question 2: inherited advisory evidence versus repository health

OSV queries are bound to exact ecosystem, package and version, in archived
request/response batches. A complete query with no returned records is
reported as no observed match, not proof of absence of vulnerabilities.
Pagination is conservatively marked partial (the collector does not
yet follow continuation tokens); malformed batches and failed requests
cannot establish negatives. The frozen capture has no incomplete
dependency-version queries. Advisory IDs are separately retrieved and
grouped by transitive alias connectivity; a missing detail record prevents
a complete alias count.

The 93 distinct dependency identities had 3 exact-version matches
(90 no observed matches). Across 112 root-scoped occurrences,
all 3 matched identities belong to the express graph. They account
for 8 returned advisory IDs and 8 alias groups in the captured evidence.

The express repository Scorecard score was 8.9 at its reported
2026-12-21 scan, yet three dependencies have OSV matches in the captured
graph. This illustrates that a repository-practices score and
dependency-version advisory evidence describe different dimensions.
It does not establish runtime exploitability or risk at release time.

| Minimum dependency depth | Root-scoped occurrences | Scored | OSV match occurrences |
| --- | ---: | ---: | ---: |
| 1 (direct) | 48 | 46 | 3 |
| 2 | 25 | 25 | 0 |
| 3 or more | 39 | 14 | 0 |

This sample illustrates that Scorecard availability can vary sharply with
depth. It does not imply indirect dependencies are safer. In particular,
the sample is small, shared dependencies are correlated, and graphs
are not independent observations.

## Question 3: how sensitive is a weak-score count to missing data?

Define a score threshold T (not an assertion that a project is insecure).
For the 93 observed distinct identities, the lower bound counts only
seen scores below T. The upper bound includes all 17 currently unscored
identities as potentially below T.

| Strict threshold | Lower count | Upper count | Range |
| --- | ---: | ---: | ---: |
| Score below 4 | 26 | 43 | 28.0–46.2% |
| Score below 6 | 44 | 61 | 47.3–65.6% |
| Score below 8 | 72 | 89 | 77.4–95.7% |

These are deterministic worst-case bounds over observed identities, **not**
confidence intervals, population estimates or risk probabilities.
Roots whose graphs are unavailable are absent from the dependency
denominator, rather than treated as empty. Any partial graph similarly
limits findings to its observed reachable subset.

## Related BEAR research and contribution scope

- [#44](https://github.com/ossf/wg-bear/issues/44): sampling design.
- [#65](https://github.com/ossf/wg-bear/issues/65): version versus repository
  coverage. This pilot reports both.
- [#101](https://github.com/ossf/wg-bear/issues/101): repository joining.
  The policy comparison adds a controlled quantitative observation;
  it does not claim scientific priority.
- [#88](https://github.com/ossf/wg-bear/pull/88) and
  [#40](https://github.com/ossf/wg-bear/pull/40): related inherited-risk pilots.
- [#115](https://github.com/ossf/wg-bear/issues/115): identity validation before
  ingestion. A native Go graph and SBOM comparison are separate research
  work, not assumed to exist here.

Official interfaces used: [deps.dev API v3](https://docs.deps.dev/api/v3/),
[OSV querybatch](https://google.github.io/osv.dev/post-v1-querybatch/),
and [OpenSSF Scorecard](https://github.com/ossf/scorecard).

## Limitations and extension priorities

1. Candidate repository associations require independent validation using
   release provenance, immutable tags and package publication evidence.
   Repository renames and monorepos require more careful handling.
2. Provider graphs may differ from a native lockfile, target platform,
   resolved installation or runtime reachability. Root release versions
   are pinned, but transitive resolution is a dated provider observation.
3. Current published Scorecards are not historical scores for the exact
   package releases. Preserve reported repository commit and scan date.
4. The pilot intentionally excludes Go from aggregate graph measurements
   when its endpoint is unavailable. Native Go MVS graph/SBOM reconciliation,
   including controlled Syft configurations, is a high-priority extension.
5. GUAC ingestion, validation of graph edge semantics, and a representative
   criticality-stratified sample remain future work. Do not claim completed
   GUAC validation from this study.
6. No vulnerability severity/exploitability or composite risk index is
   calculated. A provider outage, incomplete results or missing score is
   unknown evidence, not a security conclusion.

The collector, experiments and documentation were developed with
AI assistance; the captured evidence and automated replay are provided to
support independent review and verification.
