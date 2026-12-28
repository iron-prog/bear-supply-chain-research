# Phase 4: GUAC graph round trip and native Go coverage

## Research questions

1. Can a real graph backend preserve exact package identities, dependency
   edges, evidence provenance and exposure observations from the previous
   research phases without merging unrelated root scopes?
2. Does a native Go experiment recover evidence for the previously unavailable
   Cobra provider graph, and distinguish module-selection, manifest and
   static-import scope?
3. Can graph-query results reproduce independent Python reachability and
   shared dependency measurements?

This is a local empirical integration pilot, not a proposal to replace
BEAR's existing research. It complements issue
[#115](https://github.com/ossf/wg-bear/issues/115) on package identity
loss and the prior [Phase 1](inherited-risk-study.md),
[Phase 2](native-resolution-study.md), and [Phase 3](risk-propagation-study.md).

## Reproduce offline

After installing the repository's locked Python environment, neither Go,
Syft nor GUAC is required for frozen evidence replay.

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.phase4_go replay \
  examples/guac-graph-v1/go-snapshot.zip --output /tmp/bear-go-replayed.json
cmp /tmp/bear-go-replayed.json examples/guac-graph-v1/go-result.json

uv run --offline --no-sync python -m bear_research.phase4_guac replay \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip \
  examples/risk-propagation-v1/snapshot.zip \
  examples/guac-graph-v1/go-snapshot.zip \
  examples/guac-graph-v1/guac-snapshot.zip \
  --output /tmp/bear-guac-replayed.json
cmp /tmp/bear-guac-replayed.json examples/guac-graph-v1/guac-result.json
uv run --offline --no-sync pytest -q
```

Each archive includes a complete SHA-256 inventory. The GUAC query archive
is bound to the exact four input snapshots. Replay validates the expected
query matrix, package identities, edge provenance and scoped query
isolation. Digest verification establishes local evidence integrity, not
cryptographic source authenticity. Archived outputs are real tool/API
observations, not hand-written fixtures.

| Archive | SHA-256 |
| --- | --- |
| Go | `bcf8df04998511032bf397acd76afe8559fc68adacfe467b098348586a6ceed3` |
| GUAC | `b41926cc40fd7072d2e48cb5308b343a4cbb03649e86aabd575752ad8704ac19` |

## Fresh experiments

The archived environment used Linux x86_64, Go 1.27.5, Syft 1.57.2,
and official GUAC v1.1.0 `guacgql` with the keyvalue/memmap backend.
The Go and GUAC binaries were retrieved from official releases and the
Linux amd64 checksums were verified:

* Go distribution: `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`
* guacgql: `afd3231a3fa65933385a7f03caeee11e83120bee095ba23a06e6635242fed534`

See [Go downloads](https://go.dev/dl/),
[GUAC v1.1.0 release](https://github.com/guacsec/guac/releases/tag/v1.1.0),
[GUAC configuration](https://docs.guac.sh/guac/guac-configuration/)
and [GraphQL API](https://docs.guac.sh/guac/graphql/).
The direct GraphQL mutations and queries were exercised against the
server's actual schema. No external GUAC deployment was used.

### Go collection (network required)

With pinned Go and Syft available on PATH:

```sh
out="$(mktemp -d)"
uv run python -m bear_research.phase4_go capture "$out/go.zip"
uv run python -m bear_research.phase4_go replay "$out/go.zip" \
  --output "$out/go-result.json"
```

Use a working HTTPS proxy configuration if required; HTTPX SOCKS support
is optional and not installed by default. The archived run used HTTP(S)
proxy settings. Native collection may download registry source archives
and checksum information; it does not execute dependency code or run
dependency tests. The wrapper and toolchain are constrained to Linux
amd64, CGO off, workspace and toolchain auto-selection disabled, public
Go proxy and checksum database. Capture generates temporary wrappers;
no user's Go project is modified. The Go version must support the
wrapper's go 1.25.0 directive. Exact future registry results may differ.

### GUAC collection (local server required)

Start a **disposable empty** server in a separate terminal. Do not use a
shared or production graph: the experiment writes data and refuses a
nonempty package/dependency/vulnerability graph. GUAC's server listener
may bind beyond loopback; run within a trusted isolated environment,
avoid public exposure, and stop the process when finished.

```sh
guacgql --gql-backend keyvalue --kv-store memmap --gql-listen-port 19688
```

The server executable may be called `guacgql-linux-amd64` or be packaged
in a container. On macOS ARM, use a release-supported container or
build the matching version from source if no native server asset is
available. Offline replay works on macOS without GUAC.

In another terminal, run the same capture with the frozen Go input:

```sh
out="$(mktemp -d)"
uv run python -m bear_research.phase4_guac capture \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip \
  examples/risk-propagation-v1/snapshot.zip \
  examples/guac-graph-v1/go-snapshot.zip "$out/guac.zip" \
  --url http://127.0.0.1:19688/query --guac-version v1.1.0
uv run python -m bear_research.phase4_guac replay \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip \
  examples/risk-propagation-v1/snapshot.zip \
  examples/guac-graph-v1/go-snapshot.zip "$out/guac.zip" \
  --output "$out/guac-result.json"
```

Use the actual server version for the version label. To use a fresh Go
snapshot replace the fourth input in both GUAC commands. Query row order
may differ; compare interpreted results, not raw query response bytes.
The archived snapshot was captured from a clean in-memory server on
2026-12-28 17:20:30–17:20:31 UTC. Restart the disposable server before
each capture. The collector uses only a local HTTP /query endpoint,
disables environment proxy use for it, and never performs external
GUAC enrichment.

## Go method and results

Native capture ran on 2026-12-28 17:19:01–17:19:42 UTC. Two pinned
library roots are each imported by a fresh synthetic consumer:
Cobra v1.9.1 (Phase 1 unavailable control) and go-restful/v3 v3.7.4
(semantic import path and exact-version control from issue #115).

For each root:

* `go mod tidy` produces go.mod and go.sum.
* `go mod edit -json` describes the consumer manifest requirements,
  including indirect requirements.
* `go list -m -json all` gives the selected module build list;
  `go mod graph` supplies declared requirement edges and versions.
  Requirement and selected version are retained separately; a
  root's requested version is never conflated with a selected version.
* `go list -deps -json .` gives static package imports for the
  synthetic consumer, excluding standard library and wrapper from
  module dependency measurements. Project package imports to
  exact selected module edges and compute BFS depth. This is a
  static import approximation for one target, not execution or test
  reachability. The Go archive holds all these original outputs.
* Syft's isolated go-module-file-cataloger scans the consumer
  directory. Compare exact golang PURLs with each scope, excluding
  root and wrapper from the denominator but verifying their presence.
* OSV batch queries use the complete selected module keys, including
  roots; validate exact request keys and preserve missing/partial
  statuses. Archive the actual response. No advisory details or
  alias deduplication are performed for the new Go evidence.

| Root | Manifest dependencies | Selected module dependencies | Static imported dependencies | Syft matches manifest | Syft matches selected |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cobra v1.9.1 | 2 | 6 | 1 | 2/2 | 2/6 |
| go-restful/v3 v3.7.4 | 3 | 8 | 0 | 3/3 | 3/8 |

The sole Cobra static imported dependency is github.com/spf13/pflag
v1.0.6. For this build profile go-restful has no external modules in
its static package-import closure, despite its manifest and selected
module list being nonempty. Both roots' exact PURLs were present,
including `pkg:golang/github.com/emicklei/go-restful/v3@v3.7.4`.
All 16 selected module identities including roots received complete OSV
results. The go-restful *root* returned GHSA-r48q-9g5r-8q2h and
GO-2022-0619; these are two observed advisory identifiers, not a claim
of two distinct vulnerabilities. No selected dependency returned a
positive OSV match. The roots are excluded from inherited counts.

This is evidence of **scope sensitivity**, not missing packages or a
Syft defect per se: all five declared dependencies were recovered,
but only five of 14 selected module-list dependencies were observed.
The static import closure was a third, narrower inventory. No
provider comparison is claimed for Go and no previous results are
retroactively changed.

## GUAC projection

The integration uses actual GraphQL mutations rather than an invented
database or simulated GraphQL server. It is a research adapter, not an
evaluation of GUAC's built-in CycloneDX/Scorecard parser or a full
production installation.

1. Reconstruct the Phase 1–3 inputs through the validated analyzers.
   Build exact package nodes for the union, including the selected Go
   inventory. Preserve ecosystem namespaces and raw version strings.
2. Ingest package nodes, immediate projected dependency edges and
   positive OSV package/advisory observations. The mutation metadata
   records archive SHA-256 and root/source scope in documentRef,
   evidence origin, collector name and actual OSV capture time. The
   GraphQL edge label DIRECT means one immediate projected edge,
   not necessarily a direct dependency of the research root.
   Native npm edges include resolved peers, as in its Phase 3 depth
   analysis. Go uses static import edges only. Python native inventory
   contributes package nodes but no fabricated dependency edges.
3. Query all versioned packages, all IsDependency edges and all
   CertifyVuln attestations, then query IsDependency independently for
   each of eleven documentRef scopes. Parse returned PURLs and require
   them to agree with returned graph fields. Verify provenance, then
   compute independent BFS and exposure joins over the returned graph.
4. Compare exact sets and depth observations with those reconstructed
   from original snapshots, including scope-specific shared fan-out.
   The comparison checks a lossy identity projection against the actual
   original graph traversal, so graph merging that alters paths can
   show up as depth differences. Root-scoped queries prevent edges
   from another root's evidence from being mixed in.
5. Compare literal advisory IDs first; GUAC v1.1.0 lowercased every
   identifier returned in this sample. Apply a narrow normalization for
   GHSA, PYSEC, GO and CVE-shaped identifiers only, reject collisions,
   keep literal differences, and compare provenance after normalization.
   No vulnerability alias inference or arbitrary case folding.
6. Join query-derived reachable package identities back to archived
   Phase 3 candidate repository metadata for cross-ecosystem candidate
   discovery. This is an offline join, not a GUAC-native Scorecard
   attestation or proof of shared source ownership.

## Actual live GUAC round-trip results

| Validation | Expected | Recovered |
| --- | ---: | ---: |
| Exact package-version nodes | 118 | 118 |
| Provenance-scoped dependency edge pairs | 345 | 345 |
| Dependency-depth observations across 11 scopes | 203 | 203 |
| Literal OSV identifier/package pairs | 49 | 0 |
| ID-family-normalized OSV identifier/package pairs | 49 | 49 |
| Duplicate edge rows | 0 | 0 |
| Vulnerability provenance mismatches | 0 | 0 |

The 49 positives include root advisories, not 49 inherited
vulnerabilities. Graph query joins for both Express graphs recover
eight package/advisory identifier pairs for its three positive
dependency identities. This independently reproduces the observed
positive dependency scope (the Phase 3 alias grouping is not repeated
in GUAC). Go has one known-depth dependency observation, with a
complete no-match OSV response; the second Go imported dependency set
is empty. Do not infer absence of vulnerabilities outside queried
identities or static imports.

| Shared fan-out (distinct exact identities with multiple roots) | Expected | Query derived |
| --- | ---: | ---: |
| Six provider roots | 19 | 19 |
| Three native npm roots | 14 | 14 |
| Two Go static-import roots | 0 | 0 |

There were zero cross-ecosystem candidate repository bridges in the
paired provider sample (93 reachable identities with candidate
mappings). Native npm and Go are separately scoped; the Go samples do
not yet include repository/Scorecard mapping and hence cannot support
a Go/Python/npm cross-language bridge claim. Native Python membership
remains inventory-only; global package presence is checked, but
root-scoped graph reachability is not invented.

## Limitations and next research

* In-memory backend, one version of GUAC, direct API projection, not
  native GUAC file ingestion or production deployment validation.
* All graph inputs are small convenience samples. Contextual package
  identities and relation types can be lost during projection; zero
  observed mismatches here is not a general proof of equivalence.
* GUAC stores positive query observations only. Unknown/no-match
  evidence and repository-level observations are retained in the
  archived inputs and joined during replay rather than represented as
  negative attestations. No Go repository mapping or risk score.
* Scope mismatch and casing controls are finding candidates, not
  defect claims; further test representative samples, installed and
  runtime scope, raw file-ingestion behavior, and independent versions.
* No user package execution, exploitability analysis, or validated
  causal risk model. A later benchmark should prespecify sample
  selection and publish reproducibility and coverage limitations.
