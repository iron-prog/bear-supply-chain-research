# Research architecture and evidence flow

The project separates mutable collection from deterministic analysis.
The archived evidence is the input contract, not the live service.
Every downstream phase binds its input archives and checks identity
and scope before computing results.

```mermaid
flowchart TD
    P[Pinned root versions and capture protocol]
    P --> G[Provider graph capture]
    P --> N[Native resolver capture: uv, npm, Go]
    N --> S[Syft observations]
    G --> A[Verified archives and exact identities]
    N --> A
    S --> A
    A --> E[Common evidence window: metadata, OSV, Scorecard]
    E --> J[Identity and repository candidate joins]
    A --> J
    J --> B[Scope-specific exposure, depth and bounds]
    B --> T[Weight, scope and missing-evidence sensitivity]
    T --> O[Frozen JSON and Markdown reports]
    A --> Q[Separate Phase 4 scoped GUAC projection]
    Q --> R[Archived GraphQL read-back and independent BFS]
    R --> O
    O --> V[verify_research: regenerate and compare bytes]
    V --> M[mentor_demo: summarize verified results]
```

The GUAC branch covers the earlier pilot, not all expanded benchmark
roots. It is an in-memory direct GraphQL projection, not a test of
GUAC native file ingestion. Python native inventory has no invented
edges. The Go static-import graph is restricted to the captured build
profile and does not imply runtime execution.

## Module map

| Layer | Modules in `src/bear_research/` | Responsibility |
| --- | --- | --- |
| Acquisition | `study_capture`, `native_capture`, `propagation_capture`, `benchmark_capture` | Save observations, including failures, and bind captures to inputs |
| Identity and scope | `study`, `native_resolution`, `phase4_go` | Validate exact ecosystem/name/version, reconcile inventories, preserve unknown depth |
| Graph | `phase4_guac` | Project scoped edges, query actual graph, independently compare identities, depths and provenance |
| Exposure | `propagation`, `benchmark` | Join version observations to candidate repository evidence, separate root from inherited findings |
| Robustness | `sensitivity` | Exact arithmetic, conditional bounds, paired cohort comparisons, correlated masks |
| Presentation | `benchmark_report`, `sensitivity_report`, `verify_research`, `mentor_demo` | Deterministic outputs, byte equality, concise verified summary |

## Identity and trust boundaries

* Package identity is (ecosystem, normalized name where established,
  exact version string); strict discrepancies are retained. Repository
  candidate and advisory identifier are distinct entities.
* Root-scoped occurrences are not globally unique identities. Inventory
  membership is separate from graph depth and reachability.
* A missing graph, unavailable Scorecard or failed lookup is not
  equivalent to an empty graph, low risk or no vulnerability.
* Archives contain response metadata and checksums. Verification checks
  local consistency, not signed attestations, source ownership or
  trusted timestamps.
* Entry points for fresh captures use native tools and public APIs.
  Offline replay uses only the checked-in archives and locked Python
  dependencies. Fresh results can legitimately differ.
* Composite exposure is illustrative, with no calibrated outcome.
  Individual-root bounds assume fixed scope/weights; they do not cover
  unobserved dependencies or vulnerabilities outside queried databases.

See [the consolidated report](BEAR-research-report.md) for methodology
and [the mentor demonstration](mentor-demo.md) for reproduction.
