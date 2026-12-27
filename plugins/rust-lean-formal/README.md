# `gateprobes-rust-lean` (`plugins/rust-lean-formal`)

Pure-Rust GateProbes plugin that integrates **Rust -> Lean 4** formal verification
(`cargo-hax` + `lean`) into the Harness-Gate Schema v2 closed loop with **zero Python
runtime dependency**.

## Authority & Fail-Closed Guarantees

Following Harness-Gate Engineering Policy §7 and §10:

- `gateprobes-rust-lean` measures formal proof facts and emits structured JSON
  (`schema = "gateprobes-rust-lean/v1"`) with `summary.verified_theorems` for
  Harness-Gate's built-in `json` parser.
- It never bundles Rust, `cargo-hax`, or Lean binaries. External tools are discovered
  explicitly and checked via `doctor` and preflight before extraction.
- Verification fails closed (non-zero exit and `summary.verified_theorems = 0`) on:
  - missing or unhealthy `cargo`, `rustc`, `cargo-hax`, or `lean`,
  - `cargo hax into lean` extraction failure or timeout,
  - zero configured/discovered required theorems,
  - any Lean non-zero exit code,
  - any missing `#print axioms <theorem>` output,
  - any axiom outside the pure Lean kernel allowlist (`propext`, `Classical.choice`,
    `Quot.sound` by default), unconditionally forbidding `sorryAx`, custom axioms,
    `Lean.ofReduceBool`, `Lean.ofReduceNat`, `Lean.trustCompiler`, and `*_native`
    reduction axioms even if `lean` itself exits `0`.
- Extraction always runs inside an isolated temporary directory so your repository
  checkout is never polluted with generated `proofs/lean/` or `target/` artifacts.

## Subcommands

### `doctor`

Checks `cargo`, `rustc`, `cargo-hax`, and `lean` availability and versions:

```sh
gateprobes-rust-lean doctor --format json
gateprobes-rust-lean doctor --format text
```

### `verify`

Extracts a Rust crate via `cargo hax into lean` in an isolated temporary workspace,
assembles the Lean 4 verification unit (`Prelude` + extracted declarations + `Spec`),
runs `lean`, parses single-line and multiline `#print axioms`, extracts tactic
counterexamples (`bv_decide`, `omega`), and prints deterministic JSON on stdout:

```sh
# Using .harness-gate/lean-formal.toml
gateprobes-rust-lean verify --config .harness-gate/lean-formal.toml

# Or directly via CLI flags (including workspace crates)
gateprobes-rust-lean verify \
  --manifest Cargo.toml \
  --package my_kernel \
  --prelude proofs/Prelude.lean \
  --spec proofs/Spec.lean
```

### `scaffold`

Initializes starter files for a new Rust project (`proofs/Prelude.lean`,
`proofs/Spec.lean`, `.harness-gate/lean-formal.toml`, and Lean+Rust hard rules in
`.harness-gate/audit.toml` when missing or still the default empty template):

```sh
gateprobes-rust-lean scaffold --project-root .
```

## Toolchain Discovery

By default `gateprobes-rust-lean` discovers `cargo`, `rustc`, `cargo-hax`, and `lean`
from `PATH`. For isolated or cached toolchains, use any of:

- `--tools-dir <PATH>` or `RUST_LEAN_TOOLS_DIR=<PATH>` (prepends `<PATH>`, `<PATH>/bin`,
  and `<PATH>/lean*/bin` to `PATH`, and uses `<PATH>/cache` as `XDG_CACHE_HOME` if present)
- `--hax-cache-dir <PATH>` or `HAX_CACHE_DIR=<PATH>`
- explicit `--cargo-hax`, `--lean`, `--cargo`, `--rustc` flags

## Onboarding Preset (`rust-verified`)

Initialize a Rust project with the bundled `rust-verified` preset:

```sh
harness-gate init --presets-dir presets --preset rust-verified
gateprobes-rust-lean scaffold --project-root .
harness-gate config check
harness-gate doctor --strict
harness-gate verify --all
```

See [rust-verified.flow.toml](../../presets/rust-verified.flow.toml) and
[rust-verified.audit.toml](../../presets/rust-verified.audit.toml).
