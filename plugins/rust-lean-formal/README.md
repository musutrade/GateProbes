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
# Check toolchain readiness (`lightweight`, `strict`, or `critical`)
gateprobes-rust-lean doctor --mode critical --format json

# Initialize starter files (lightweight onboarding template)
gateprobes-rust-lean scaffold --project-root /path/to/rust-project

# Verify in strict/critical mode against a host-pinned baseline contract
gateprobes-rust-lean verify \
  --contract proofs/formal-contract.toml \
  --baseline-contract /trusted/base/proofs/formal-contract.toml \
  --require-baseline
```

## Trust boundaries & anti-downgrade policy

- **Zero-`sorry` committed files**: `formal-contract.toml` stores theorem signatures
  without `:= by sorry`; `Challenge.lean` is synthesized exclusively inside an
  ephemeral `TempDir` for `lake comparator`, preserving `audit.toml`'s blanket ban
  on `sorry`, `admit`, `axiom`, and `native_decide` in `proofs/**/*.lean`.
- **Host-pinned baseline**: Passing `--baseline-contract` (from an immutable base
  SHA) with `--require-baseline` rejects mode downgrades (`critical -> strict ->
  lightweight` or deleted config), `Prelude`/helper tampering, extraction or
  coverage scope narrowing, axiom widening, theorem deletion/modification,
  obligation removal, and PR self-approved new waivers.
- **Function obligation coverage (`syn` + Charon `.llbc`)**: Cross-checks
  module-qualified Rust functions from `syn` (excluding `#[cfg(test)]`) against
  Charon `.llbc` local `fun_decls`. Missing/malformed `.llbc` or `syn`-only
  unextracted functions (`#[cfg(not(hax))]` or namespace-filtered items) fail
  closed and emit structured `pending_obligations` for downstream arbitration.
