# Go manifest SBOM identity pilot

This independent pilot investigates the package-identity question in
[BEAR issue #115](https://github.com/ossf/wg-bear/issues/115).
It is not an official OpenSSF deliverable, a vulnerability assessment, or
evidence of production runtime reachability.

## Research question

Does a manifest-only Syft CycloneDX SBOM preserve exact Go module paths and
versions, and how does the reported inventory differ from the Go selected
module list?

The two inventories deliberately have different scopes. The Go build list
comes from `go list -m -json all`; it is not a runtime call graph. A Go sum
file is not a lockfile or a list of selected modules. For background, see
the [Go module reference](https://go.dev/ref/mod) and
[Syft Go cataloger documentation](https://oss.anchore.com/docs/capabilities/go/).

## Method

- Select a small convenience sample that includes a zero-dependency control,
  ordinary requirements, major-version path suffixes, pseudo-versions and
  different module graph sizes. Pin each checkout to its exact commit;
  see [sample.json](../examples/go-validation/sample.json).
- Run the Go commands with the workspace disabled, local toolchain enforced
  and module updates disabled. Require a clean, tracked source checkout.
- Collect `go mod edit -json` and the concatenated JSON stream from
  `go list -mod=readonly -m -json all`. Reject failed commands,
  invalid inputs and missing declared module paths.
- Scan a temporary directory containing only the selected module's
  `go.mod` and optional `go.sum` with Syft's Go file cataloger.
  This avoids accidentally including binaries, nested modules or vendored
  inventories. The scan is intentionally not a full repository SBOM.
- Compare full, case-sensitive module paths and exact versions from
  `pkg:golang` PURLs. Ignore the main module. Report duplicate and
  unresolved components explicitly; do not recover missing identities
  by guessing from shortened names.
- For a versioned replacement compare its effective module path and
  version, retaining the original request separately. Local replacements
  remain unversioned/unknown and are excluded from the comparable
  denominator. The synthetic regression fixture exercises both cases;
  none appeared in this initial live sample.
- Compare declared requirement identities separately from selected
  effective identities. A declared requirement can differ from its
  selected version. Direct/indirect declaration flags are not proof of
  runtime or development scope.

Exact selected-module coverage is the number of distinct matched effective
`(path, version)` pairs divided by the number of distinct comparable
effective selected pairs. A zero denominator yields JSON `null`.
`not_observed` is an inventory difference, not a claim that a dependency
is vulnerable, absent at runtime, or that a scanner is defective.

## Results

Collected on 2026-12-17 with Go 1.26.4 and Syft 1.57.2 (Linux amd64).
All four collections completed successfully.

| Root (tag) | Declared | Declared matched | Selected | Selected matched | Coverage |
|---|---:|---:|---:|---:|---:|
| go-chi/chi v5.2.1 | 0 | 0 | 0 | 0 | N/A |
| spf13/cobra v1.9.1 | 4 | 4 | 6 | 4 | 66.67% |
| prometheus/client_golang v1.21.1 | 21 | 21 | 44 | 21 | 47.73% |
| emicklei/go-restful-openapi v2.9.1 | 3 | 3 | 30 | 3 | 10.00% |
| Total repository-module observations | 28 | 28 | 80 | 28 | 35.00% |

All 28 declared identities were preserved exactly, including
`github.com/emicklei/go-restful/v3@v3.7.3`,
`github.com/cespare/xxhash/v2@v2.3.0`,
`github.com/cpuguy83/go-md2man/v2@v2.0.6` and
`github.com/munnerz/goautoneg@v0.0.0-20191010083416-a7dc8b61c822`.
The issue's particular v3.7.4 example is also covered by a synthetic
regression test; the live OpenAPI sample declares v3.7.3.

There were 52 additional selected-module observations not reported by the
manifest-only SBOMs, no observed version mismatches, no extras and no
unresolved components. The totals sum per-repository identities (not
globally deduplicated packages). Chi's valid empty output omits the
optional CycloneDX components array; coverage is not 100% in that case,
because the denominator is zero.

The pilot supports separating declared identity fidelity from selected
module coverage. It does **not** reproduce the name-truncation error from
the original issue in Syft. The 35% figure describes this narrow manifest
scan against the selected module list; it is not a general Syft accuracy
estimate and does not imply that the 52 differences are runtime misses.

## Reproduce the comparison offline

The checked-in [examples](../examples/go-validation) contain reduced actual
tool outputs, not synthetic measurements. Go module rows retain Path,
Version, Main and Indirect; manifest JSON retains Module, Go and Require;
CycloneDX retains the document fields and component identity fields.
Local/cache locations, timestamps, and unrelated metadata are removed.
The per-root provenance records tool versions, pinned commits, commands,
original input hashes (for the original local collection), and hashes of
the published reduced inputs. Reduced inputs yield the same comparison
as their original inputs apart from the changed input hashes.

From the research repository:

```bash
uv sync --locked
for directory in examples/go-validation/*/; do
  name=$(basename "$directory")
  uv run --offline --no-sync bear-go-validate \
    --modules "${directory}modules.json" \
    --manifest "${directory}manifest.json" \
    --sbom "${directory}sbom.json" \
    --output "reports/go/$name.json"
done
```

The reports enumerate both observed and missing identities, source
requirements, replacements, version differences, and unresolved records.
Compare the `summary` object with each published `summary.json`.
The automated tests verify the reduced input hashes and expected summaries.

## Recollect evidence live

Install the Go and Syft CLI versions above (or record different versions
as a new experiment). Use public, trusted checkouts and the default public
Go module proxy or another explicitly trusted source. Collection may
download module metadata; it does not run application code, tests or builds.

For example, clone Cobra into a fresh checkout:

```bash
git clone --depth 1 --branch v1.9.1 \
  https://github.com/spf13/cobra.git repos/cobra-v1.9.1
test "$(git -C repos/cobra-v1.9.1 rev-parse HEAD)" = \
  "40b5bc1437a564fc795d388b23835e84f54cd1d1"
uv run --locked bear-go-collect repos/cobra-v1.9.1 data/go/cobra-live
uv run --locked bear-go-validate \
  --modules data/go/cobra-live/modules.json \
  --manifest data/go/cobra-live/manifest.json \
  --sbom data/go/cobra-live/sbom.json \
  --output reports/go/cobra-live.json
```

Repeat for the other three pinned checkouts listed in `sample.json`.
The collector requires a fresh destination outside the source checkout.
Do not bypass its clean-source checks if Go requests a manifest update.
Such a failure is unavailable evidence, not an empty inventory.

The collector records the exact bytes of the original manifests and
command outputs and publishes them only after all steps succeed.
Raw Go output can contain local filesystem paths. Review and minimize
outputs before publishing. Syft timestamps and serial numbers can differ
on re-collection; do not expect raw output hashes to remain identical.
Repeated comparisons on unchanged input bytes are deterministic.

## Limits and follow-up

- This is a four-root convenience sample, not representative of Go.
- Only a single module's source manifests are scanned; no binaries,
  workspaces, vendored trees or dependencies' source trees.
- Module selection may include build, test and unused dependencies.
  It does not establish actual imported packages or executable reachability.
- Comparison is at module level, not individual imported Go packages.
- No real replacements or malformed identities were observed in this sample;
  synthetic fixtures cover those cases but do not establish their frequency
  in public repositories.
- No OSV vulnerability matching or GUAC graph validation is performed here.
  Evaluate those separately before making any inherited-risk claim.
