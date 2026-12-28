# Mentor demonstration

**Independent research prototype for the OpenSSF BEAR discussion.**
The aim is to show the evidence and ask which narrow validation work
would be most useful upstream. This is not an official BEAR result,
production deployment, selection claim or calibrated risk model.

## Prepare (once)

After Phase 7 is committed to your clone, run the following from a fresh
checkout or your existing working copy. For an independent review record
the commit with `git rev-parse HEAD`. Python 3.11+ and uv are required.
Initial environment setup may use the network.

```sh
git clone https://github.com/iron-prog/bear-supply-chain-research.git
cd bear-supply-chain-research
git rev-parse HEAD
uv sync --locked
```

## Live walkthrough (about 5 minutes)

**1. Verify the evidence and display the core findings.**

```sh
uv run --offline --no-sync python -m bear_research.mentor_demo
```

The command regenerates all six phases (seven JSON reports and two
Markdown summaries) from the original archives and requires byte
equality before summarizing results. A failure exits nonzero and does
not print the findings. No native resolver, Syft, live GUAC or API
credentials are needed after setup.

**2. Check the exact transcript.**

```sh
out="$(mktemp)"
uv run --offline --no-sync python -m bear_research.mentor_demo > "$out" &&
  diff -u examples/mentor-demo-v1/expected.txt "$out"
rm -f "$out"
```

An empty diff means the transcript matches the frozen reference.
Use the full JSON reports for other roots and the exact denominators.
The expected transcript is an artifact of this benchmark, not an
assertion about every dataset or future live capture.

**3. Explain the findings instead of reciting tool names.**

| Finding | Evidence | Qualification |
| --- | --- | --- |
| Repository mapping changes evidence coverage | 19/93 to 76/93 in Phase 1 | Same identities, different candidate policy; not improved security |
| Scope changes the observed SBOM inventory | Go manifest 8/8, selected modules 8/21, static imports 4/4 | Phase 5, different reference scopes; four extra scanner identities in static comparison |
| Inherited exposure can occur beyond the first edge | Zerolog to x/sys v0.12.0 at known depth 3 | Static import evidence, not exploitability |
| Graph projection preserves the pilot scopes | 118/118 package nodes, 345/345 scoped edge pairs, 203/203 depths | Separate Phase 4 pilot; literal OSV IDs 0/49, narrow normalization 49/49 |
| Rankings are conditional | 0/9 guaranteed top three; 0.087 to 0.530 mean width with half masking | Phase 6 counterfactuals on frozen observations, not predictive probabilities |

**4. Show the architecture and supporting files.**

- [Evidence flow and module map](research-architecture.md)
- [Consolidated technical report](BEAR-research-report.md)
- [Benchmark results](../examples/benchmark-v1/summary.md)
- [Sensitivity results](../examples/sensitivity-v1/summary.md)
- [GUAC pilot](guac-graph-study.md)

For regression checks:

```sh
uv run --offline --no-sync pytest -q
uv run --offline --no-sync ruff check src tests scripts
uv run --offline --no-sync ruff format --check src tests scripts
```

## Discussion and suggested next work

Ask mentors whether they prefer scope-specific Go identity validation
and fixtures, additional resolver coverage, or a graph provenance
control. Offer one bounded contribution instead of asking them to merge
the entire independent research repository. Issue #115 is a relevant
starting point for discussion, not a claim of ownership or novelty.

A larger prespecified sample and independent runtime/deployed inventory
would help assess external validity. Weight choices need an independently
defined outcome before using a composite for decisions. No ranking
should be interpreted as an empirical probability of compromise.

## Troubleshooting

* File not found: run from the repository root, or use
  `--examples /absolute/path/to/examples`.
* Report mismatch: stop on the first failure. Check the commit, locked
  environment, and whether any archive/report was changed. Do not
  overwrite a mismatch just to make verification pass.
* Fresh capture differs: mutable APIs and registries can change.
  Follow the capture instructions in the previous studies using a new
  output directory. Frozen replay is the reference for this demo.
