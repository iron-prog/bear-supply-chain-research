# GUAC document-scoped ingestion audit

This second pilot examines whether GUAC preserves the package identities
already emitted by Syft, and separates SBOM-declared relationships from
additional relationships that GUAC constructs. It extends the
[Go identity pilot](go-validation.md), not the coverage denominator from
that experiment. It is independent exploratory work inspired by OpenSSF
BEAR; it does not claim runtime reachability, vulnerability exposure or an
official upstream fix.

## Why document scope matters

GUAC represents package coordinates as a hierarchy of ecosystem, namespace,
name, version, qualifiers and subpath. A global package query can contain
data from unrelated documents. The audit instead requests `HasSBOM` using
the SHA-256 of the exact submitted document, including its
`includedSoftware` and `includedDependencies` fields. Every dependency's
document reference is checked against that digest.

The query is compatible with GUAC v1.1.0. See the
[GUAC GraphQL documentation](https://docs.guac.sh/guac/graphql/) and
[SBOM ingestion guide](https://docs.guac.sh/guac/ingesting-sboms/).

## Compatibility and collection

The tested Syft 1.57.2 default output is CycloneDX 1.7. GUAC v1.1.0 rejected
the original Cobra 1.7 document with a document-processor error. Notably,
`guacone collect files` returned exit status zero and logged that zero of
one documents were ingested. A zero exit status is therefore not our
success criterion.

The collector now supports `--cyclonedx-version 1.6`, which requests
Syft's native `cyclonedx-json@1.6` encoder. It verifies the emitted
specification version rather than editing the 1.7 version field.
The four new 1.6 SBOMs yielded the same Go inventory comparisons as their
original 1.7 counterparts in our pilot.

The capture command:

- Accepts only a local GraphQL port and disables dependency, vulnerability,
  license and EOL enrichment during GUAC ingestion.
- Rejects a digest already present in the graph and confirms that the new
  document is reported after ingestion, including on an empty SBOM.
- Rejects GUAC error logs, HTTP failures, GraphQL errors (including partial
  responses), absent or ambiguous HasSBOM evidence, and mismatched
  document references.
- Keeps the source bytes and query data identifiable by the original SHA-256.
  No raw local file origin paths or GUAC node IDs are exported.

The audit compares canonical **versioned PURLs**, including qualifiers
and subpaths, not shortened names. Duplicate source identities, files,
missing PURLs/versions and conflicting source versions are tracked
separately. GUAC-generated internal package coordinates and the source
metadata subject are separated from component identities. Empty denominators
produce JSON `null`.

The report resolves the CycloneDX `dependencies` array using `bom-ref`
identifiers. Only pairs with identifiable versioned endpoints enter the
source-pair denominator. Unresolvable references remain visible. GUAC's
reported dependency type and justification are retained. A record may
coincide with a declared pair, be marked heuristic, or be a non-source pair.
Unknown and inferred connections are not evidence of direct runtime
dependencies. The report does not compute transitive risk.

## Results from the live pilot

Collected 2026-12-17 on Linux amd64 with Go 1.26.4, Syft 1.57.2 and GUAC
v1.1.0 (keyvalue/memmap). Each final snapshot was taken from a fresh
GUAC graph with enrichment disabled.

| Root (same pinned commits as Phase 1) | Source PURLs | Matched | GUAC dependency records | Heuristic / UNKNOWN |
|---|---:|---:|---:|---:|
| go-chi/chi v5.2.1 | 0 | 0 | 0 | 0 |
| spf13/cobra v1.9.1 | 4 | 4 | 5 | 5 |
| prometheus/client_golang v1.21.1 | 21 | 21 | 22 | 22 |
| emicklei/go-restful-openapi v2.9.1 | 3 | 3 | 4 | 4 |
| Total per-root observations | 28 | 28 | 31 | 31 |

All 28 versioned PURLs were present, including the actual
`github.com/emicklei/go-restful/v3@v3.7.3` identity.
The Chi SBOM was empty and its HasSBOM record was present, so its exact
identity coverage is undefined rather than 100%.

None of these manifest-only source SBOMs declared dependency pairs.
GUAC generated 31 records via its top-level package heuristic (including
three file-related records). All had dependency type UNKNOWN. They must
not be reinterpreted as 31 declared runtime dependencies.

This is 100% preservation of the **28 observed SBOM package identities**
with a nonzero denominator. It does not mean 100% selected-module
coverage: the earlier Go comparison reported only 28 out of 80 selected
module observations. Identifiers absent from the source SBOM cannot be
recovered by this ingestion audit.

### Explicit graph control

The synthetic [chain fixture](../tests/fixtures/guac/explicit-chain.cdx.json)
declares a root -> library -> leaf relationship with two distinct
explicit pairs. We also ran it against the real GUAC server. The
[digest-bound snapshot](../tests/fixtures/guac/explicit-chain.snapshot.json)
contains both pairs marked DIRECT and one additional root -> leaf
relationship marked INDIRECT. It demonstrates that even a record with
a non-heuristic justification may be derived rather than a literal source
edge. No real software exposure is inferred from the synthetic fixture.

## Reproduce offline

The [examples](../examples/guac-validation) contain actual native
CycloneDX 1.6 documents, raw document-scoped GraphQL response data, and
the Go/Syft collection provenance for each root. The SBOM bytes are not
minimized or rewritten, because the exact bytes determine the GUAC digest.
The provenance's original Go input hashes describe the collection;
those local module outputs are not duplicated in this directory.
Use the Go pilot's reduced inputs and the pinned source commits for
additional comparisons.

From the research repository:

```bash
uv sync --locked
for directory in examples/guac-validation/*/; do
  name=$(basename "$directory")
  uv run --offline --no-sync bear-guac-validate compare \
    --sbom "${directory}sbom.json" \
    --snapshot "${directory}snapshot.json" \
    --output "reports/guac/$name.json"
done
```

No GUAC server or network connection is needed for the saved snapshots.
Comparisons of unchanged inputs are deterministic. Use a new output path
when rerunning to avoid overwriting collected evidence.

## Recollect and run live

Use GUAC v1.1.0's [official release](https://github.com/guacsec/guac/releases/tag/v1.1.0)
or build its CLI from the pinned module source on your platform. For Go
users, one build approach is:

```bash
mkdir -p "$HOME/.local/bin"
GOBIN="$HOME/.local/bin" go install github.com/guacsec/guac/cmd/guacone@v1.1.0
export PATH="$HOME/.local/bin:$PATH"
guacone --version
```

Start a fresh in-memory GUAC server. Prefer a loopback-only Docker port
mapping if Docker is available. The image and executable are the ones
referenced by the GUAC v1.1.0 release compose file:

```bash
docker run --rm -p 127.0.0.1:18555:8080 \
  ghcr.io/guacsec/guac:v1.1.0 \
  /opt/guac/guacgql --gql-backend keyvalue --kv-store memmap
```

Alternatively build `guacgql` from the same Go module tag and run the
native server on a trusted, isolated machine. GUAC v1.1.0 does not expose
a listen-host flag: the native server can listen on all interfaces, so
do not expose it on an untrusted network. Stop the server after collecting.

```bash
GOBIN="$HOME/.local/bin" go install github.com/guacsec/guac/cmd/guacgql@v1.1.0
guacgql --version
guacgql --gql-backend keyvalue --kv-store memmap --gql-listen-port 18555
```

Keep the server running in a separate terminal. In the research repository
with the pinned clean Cobra checkout from Phase 1:

```bash
uv run --locked bear-go-collect --cyclonedx-version 1.6 \
  repos/cobra-v1.9.1 data/guac/cobra-cdx16

uv run --locked bear-guac-validate capture \
  --sbom data/guac/cobra-cdx16/sbom.json \
  --output data/guac/cobra-snapshot.json

uv run --offline --no-sync bear-guac-validate compare \
  --sbom data/guac/cobra-cdx16/sbom.json \
  --snapshot data/guac/cobra-snapshot.json \
  --output reports/guac/cobra-live.json
```

The capture command verifies the document data even if guacone exits
successfully. A failed ingestion does not publish a successful snapshot.
Do not reuse a graph after partial or failed ingestion: restart its
in-memory server before retrying. Raw SBOM timestamps and serial numbers
may differ across fresh collections, so the document hashes will differ.

## Limitations and follow-up

- The experiment tests one GUAC release, one Syft release, a four-root
  convenience sample and a synthetic graph. It supports no general accuracy
  estimate for all SBOMs or all GUAC versions.
- GUAC's response is captured data, not cryptographically signed evidence
  of server execution. The client version is recorded; the live pilot's
  server version was independently checked from its release binary.
- The audit does not reconstruct transitive runtime dependency graphs,
  assign repositories to packages, query OSV, or rank inherited risk.
- Inferred, unknown, and explicit source links remain separate so later
  research cannot silently elevate missing graph evidence into certainty.
