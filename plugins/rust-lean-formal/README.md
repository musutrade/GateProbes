# `gateprobes-rust-lean` (`plugins/rust-lean-formal`)

Pure-Rust GateProbes plugin that integrates **Rust -> Lean 4** formal verification
into Harness-Gate Schema v2 workflows (`#![forbid(unsafe_code)]`, zero Python
runtime dependency).

## Verification modes

| Mode | Engine | Guarantees |
| --- | --- | --- |
| `lightweight` | `cargo-hax` + `lean` (`#print axioms`) | Onboarding & fast kernel axiom check (`{propext, Classical.choice, Quot.sound}`). |
| `strict` | `cargo-hax` + `lake comparator` (`bwrap` sandbox) + `syn`/`.llbc` coverage | Exact theorem statement matching against sorry-free protected contract, shared `Prelude`/`helpers` protection, `starter_identity` ban, function obligation coverage + structured `pending_obligations`. |
| `critical` | Everything in `strict` + `nanoda_bin` external kernel | Independent dual-kernel acceptance (`Lean default kernel` + `nanoda_bin`) inside `bwrap`. |

## Commands

```sh
# Check toolchain & runtime profile readiness (`minimal_prelude` or `aeneas_core`)
gateprobes-rust-lean doctor --mode critical --runtime-profile minimal_prelude --format json
gateprobes-rust-lean doctor --mode critical --runtime-profile aeneas_core --runtime-bundle /path/to/frozen-bundle --format json

# Initialize starter files (lightweight onboarding template)
gateprobes-rust-lean scaffold --project-root /path/to/rust-project

# Verify in strict/critical mode against a host-pinned baseline contract
gateprobes-rust-lean verify \
  --contract proofs/formal-contract.toml \
  --baseline-contract /trusted/base/proofs/formal-contract.toml \
  --require-baseline
```

## Runtime Profiles & Staged Diagnostics (G0–G1)

- **Explicit runtime profile (`minimal_prelude` | `aeneas_core`)**: Defaults to
  `minimal_prelude` (100% compatible with existing contracts) and binds a
  deterministic SHA-256 digest even for the built-in prelude. `aeneas_core`
  supports the frozen `gateprobes-lean-runtime/v1` offline bundle format
  (`runtime-manifest.json` + byte-sorted `files.sha256` covering `lib/lean` and
  `manifests` with `bundle_sha256 == sha256(files.sha256)`, symlink/extra-file/tamper
  rejection, host Lean/Lake version checks, read-only staging inside `bwrap`),
  active `lean --stdin` module/symbol probing in both `doctor` and `verify`, and
  Fail-Closed rejection without silent fallback when packages or symbols are missing.
- **Independent stage breakdown (`stages` & `structured_diagnostics`)**: Splits
  `extract`, `assemble`, `lean`, `lean_kernel`, `nanoda_kernel`, and `unmapped`
  statuses/counts (never counting `not_run`/`not_applicable` as passed, never
  conflating comparator exit code with dual-kernel verdicts, and zeroing
  `verified_theorems` on overall failure). Preserves Rust source spans and
  root-cause categories (`unsupported_float_expr`, `aeneas_extract_error`,
  `missing_external_def`, `missing_runtime_symbol`, `runtime_bundle_incomplete`,
  `forbidden_construct`, etc.).
- **Static & external-template red lines**: Rejects `FunsExternal*` /
  `TypesExternal*` template `axiom`/`opaque` stubs during `assemble` and rejects
  `sorry`/`admit`/`axiom`/`opaque`/`native_decide` in candidate `Model.lean`,
  `Solution.lean`, and unbaselined helpers (distinct from comparator's
  ephemeral TempDir `Challenge.lean`).

## Trust boundaries & anti-downgrade policy

- **Zero-`sorry` committed files**: `formal-contract.toml` stores theorem signatures
  without `:= by sorry`; `Challenge.lean` is synthesized exclusively inside an
  ephemeral `TempDir` for `lake comparator`, preserving `audit.toml`'s blanket ban
  on `sorry`, `admit`, `axiom`, and `native_decide` in `proofs/**/*.lean`.
- **Host-pinned baseline**: Passing `--baseline-contract` (pointing into a
  complete host-controlled read-only base-SHA tree containing the baseline
  contract together with its sibling `Prelude` and `helpers`, never copying only
  a single TOML) with `--require-baseline` rejects mode downgrades
  (`critical -> strict -> lightweight` or deleted config), `Prelude`/helper
  tampering, extraction or coverage scope narrowing, axiom widening, theorem
  deletion/modification, obligation removal, and PR self-approved new waivers.
- **Function obligation coverage (`syn` + Charon `.llbc` + Lean-elaborated types)**:
  Cross-checks module-qualified Rust functions from `syn` (excluding
  `#[cfg(test)]`) against Charon `.llbc` local `fun_decls` (with span-based
  disambiguation of same-name inherent `impl` methods such as `ByDay::ready` vs
  `ByMonth::ready`). Rejects `has_errors = true`, mismatched `crate_name`,
  missing/malformed `.llbc`, `syn`-only unextracted functions (`#[cfg(not(hax))]`),
  and new/unbaselined mappings lacking exact Lean-elaborated theorem-type
  constant references (`info.type.getUsedConstants`, immune to comments,
  strings, and local binder names) or transitive `.llbc` call-graph reachability.
  Obligation coverage checks **structural contract registration & linkage only**;
  Lean/`nanoda_bin` kernels verify the **declared theorem statements** (not
  unstated business semantics).
