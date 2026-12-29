# CI routing notes

The repository keeps one workflow that always starts, classifies the change and
ends in the fixed `Required Quality Aggregate` check. This note records the
routing contract and the measured timings observed so far.

## Contract

- Selection comes from [`tools/ci/classify.py`](../tools/ci/classify.py) and is
  derived from [`plugins/registry.json`](../plugins/registry.json): each of the
  12 active plugins declares its directory, language, platforms,
  install/test/contract/package entries and the shared protocols it depends on.
- Lightweight declaration, link, forbidden-artifact checks, 37 offline
  runtime-import tests, runtime-importer package tests, and the dedicated
  `runtime-import-lifecycle` / `runtime-import-podman` acceptance jobs always run.
- `runtime-importer` uses the single allowed `dedicated_ci` route
  (`runtime-importer`), so it is excluded from the generic plugin matrix and
  gated directly by the required importer acceptance jobs.
- Plugin checks run only for the affected plugins in the matrix, alongside the
  `source-risk-candidate` (0.4.0), `source-risk-published03` (0.3.0),
  `source-risk-core-acceptance` (0.2.0), `presets`, and `compatibility` jobs.
  The plugin job unconditionally requires an implemented executor for the
  selected language and fails explicitly for a language whose executor has not
  landed yet.
- A registered shared protocol change affects only the plugins that declare it;
  other shared paths stay conservative and select every plugin. Unknown paths,
  an empty diff or a classification failure also select the conservative full
  set, and the aggregate fails closed on missing or invalid selections.
- The aggregate (`tools/ci/aggregate.py` and `required_aggregate` in
  `.github/workflows/ci.yml`) rejects a failed classification, any selected task
  that did not succeed, a missing or invalid selection, and a missing
  lightweight or required importer acceptance run.

## Measured runs

Timings are wall-clock job durations from GitHub Actions on the public
repository; they are observations, not guarantees.

| Run | Scope | Classify | Lightweight | Plugins | Aggregate | Whole run |
| --- | --- | --- | --- | --- | --- | --- |
| PR #1 | 23 files, plugin and shared | 5s | 6s | 11s | 3s | 25s |
| PR #2 | 9 files, plugin, shared, unknown | 3s | 6s | 12s | 4s | 26s |
| PR #3 | executor guard, plugin and shared | 5s | 4s | 15s | 4s | — |

A pure-documentation change selects only the lightweight and aggregate jobs;
the plugin job is skipped by classification, and the aggregate accepts the
skip because the plugin tier was not selected.
