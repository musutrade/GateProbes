# GateProbes

Independent collector plugins for [Harness-Gate](https://github.com/musutrade/Harness-Gate).
GateProbes owns language/tool-specific measurement. It never decides gate
pass/fail and never approves permission: the released Harness-Gate Core owns
protocol validation, budgets, thresholds, baselines and the final decision.

## Layout

| Path | Contents |
| --- | --- |
| `plugins/typescript-risk/` | TypeScript plugin: original-TypeScript AST complexity, coverage and exact rational CRAP |
| `plugins/rust-measure/` | Rust plugin: AST inventory consumed by the pinned Core function-risk gate |
| `plugins/http-json-contract/` | TypeScript plugin: HTTP/JSON contract and Angular client-drift measurement |
| `plugins/rust-source-risk/` | Python-entry plugin with a Rust AST inventory: Rust source complexity, coverage and CRAP |
| `plugins/rust-native-plugin/`, `plugins/rust-native-driver/` | External-toolchain native plugin: compiler-private MIR driver plus the unpackaged plugin builder (Linux acceptance) |
| `plugins/postgres-service/` | Postgres isolation/health, recipes and migration; verified Core 0.5.0 pin |
| `plugins/github-check/` | Python consumer: maps independently verified saved Core results to an existing GitHub Check |
| `plugins/onboarding-presets/` | Execution presets and offline onboarding product catalog (`products/onboarding/products.json`) |
| `plugins/github-actions/` | Advisory GitHub Actions for PR findings feedback and HTML report artifact transport |
| `plugins/operator-lifecycle/` | Rust CLI (`gateprobes-operator`): explicit host integration and operator lifecycle helper |
| `plugins/docker-runtime/` | Archived historical `gate-runtime/v2` Docker inspect adapter (`0.1.1`; superseded by `docker-lifecycle`/`podman-lifecycle`) |
| `plugins/runtime-importer/` | Offline installer for pinned container runtime adapters (`0.7.0`, verified with Core 0.13.0 and 0.14.1) |
| `plugins/docker-readiness/` | Archived historical `gate-runtime/v3` Docker readiness adapter (`0.2.0`; superseded by `docker-lifecycle`/`podman-lifecycle`) |
| `plugins/docker-lifecycle/` | Rust container lifecycle adapter (`gateprobes-docker-lifecycle`, `gate-runtime/lifecycle-v1`) |
| `plugins/podman-lifecycle/` | Rust rootless Podman lifecycle adapter (`gateprobes-podman-lifecycle`, published `0.3.0`) |
| `plugins/rust-lean-formal/` | Pure-Rust plugin (`gateprobes-rust-lean`): `cargo-hax` + Lean 4 formal verification and kernel axiom allowlist gate |
| `plugins/registry.json` | Plugin registry: directory, language, platforms, entries and shared protocols |
| `plugins/releases.json` | Independent plugin tag prefixes and package identities |
| `protocol/collector-protocol.schema.json` | Generated copy of the Core host contract; Core is the editable source |
| `docs/ownership.json` | Migration provenance, path mapping and the pinned Core contract identity |
| `runners/`, `tools/runners/` | Cargo runner v2 declarations, explicit migration and candidate-Core acceptance; see [runner guide](docs/runners.md) |
| `tools/ci/` | Change classifier, lightweight checks, aggregate and their tests |

## Migration provenance

The initial source snapshot records the Harness-Gate repository, the full source
commit and the path mapping in `docs/ownership.json`. Historical CI logs,
screenshots, manual acceptance reports, build caches, old binaries and Git
history are intentionally not copied.

## CI tiers

`.github/workflows/ci.yml` always starts, classifies the change and ends in one
fixed `Required Quality Aggregate` check. Selection values must be present and
valid; a missing or invalid selection, unknown scope or a classification failure
never passes. Unknown scope runs the conservative full set.

| Change | Routed checks |
| --- | --- |
| Any | Lightweight declaration, link and forbidden-artifact checks (stdlib, no language toolchain) |
| Any (Linux) | `tests/runtime-v2-wire`: 51 Python runtime adapter tests and 24 Rust sealed-fd acceptance tests against the clean pinned Core `1d066cc` checkout; both assert exact counts and zero skips |
| `plugins/<name>/**` | That plugin's language checks and the pinned-Core protocol acceptance |
| A registered shared protocol | Only the plugins that declare that protocol in `plugins/registry.json` |
| Other shared paths (`tools/**`, `.github/**`, root manifests, `docs/ownership.json`, `LICENSE`) | All registered plugins (conservative) |
| Unknown, empty diff or classification failure | Conservative full set, and the aggregate fails closed |

`plugins/registry.json` registers each plugin's directory, language, toolchain
list, supported platforms, install/test/contract/package entries and the shared
protocols it depends on. The classifier turns changed paths into an affected-plugin matrix carrying
each plugin's registered install/test/contract/package entries; toolchains are
selected per language and the commands come from the registry. The plugin job
unconditionally verifies that an executor exists for the selected language and
fails explicitly for anything other than Python, Rust and TypeScript today; a planned
language is opened only in the change that adds its executor and registry entry
in the same round. All plugins share the same
protocol acceptance: startup, I/O format, error handling and compatibility with
the pinned Core release identity in `docs/ownership.json`. Rust plugins also carry the checked-in
`clippy.toml` threshold (cognitive complexity 10) and enable the lint as a
warning. Plugins with `cargo_checks: true` additionally run `cargo fmt` and
`cargo clippy -D warnings`; the native plugin uses its dedicated `build.py`/
rustc path instead, so its declared lint settings are not a claim that the
directly compiled launcher ran Clippy. This round registers Linux acceptance
for the four non-native plugins. Native Rust has its own platform release
workflow; the other four plugins have published immutable independent releases
through their tag-only workflow. See [independent releases](docs/independent-releases.md)
for versions,
the fixed Core acceptance contract, installation and publication gates. A
workflow declaration alone does not establish release or platform acceptance.

## License

MIT. See [LICENSE](LICENSE).

Postgres service checks are described in the [plugin guide](plugins/postgres-service/README.md).
The verified [Core v0.5.0 pin](docs/core-0.5.0-verification.json) supports the
required-check protocol. Historical v0.4.9 remains immutable and incompatible.
Postgres 0.1.1 publication and public fixed-pair acceptance have passed; see the
[delivery receipt](docs/postgres-service-0.1.1-verification.md).

Native Rust plugin installation, upgrade and rollback use the [fixed public installer](docs/native-installation.md) ([中文](docs/native-installation.zh-CN.md)); GateHouse installs Core separately.
