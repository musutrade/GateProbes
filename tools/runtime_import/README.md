# Offline runtime import preflight (v0.7.0)

`preflight.validate(pin_bytes, archive, sbom, inventory, checksums)` validates
in-memory release bytes against a separately reviewed operator pin. It returns
member bytes only: no paths, extraction to disk, install, subprocess, network,
Core invocation or daemon operation occurs. It is the byte-validation layer of the candidate importer.

The required pin schema is `gateprobes-runtime-release-pin/v1`, with repository
`https://github.com/musutrade/GateProbes`, an explicitly supported profile tag and version,
40-hex source_commit, and 64-hex archive_sha256, sbom_sha256, inventory_sha256,
checksums_sha256 and executable_sha256. All fields are required; unknown and
duplicate pin fields are refused. Pin authority must come from independent
review of the release, not from the supplied archive, descriptor, or checksum
list. This module does not verify signatures or confer authority on a pin.

Validation binds all four asset hashes, the exact checksum subjects, inventory
source/tag/member sizes, binary identity and SBOM file hashes. Runtime/readiness
profiles require exactly nine flat members; Docker lifecycle requires exactly thirteen; Podman capture and Podman lifecycle each require exactly twelve.
All profiles enforce their exact member sets and modes,
without links, aliases, duplicate members or extensions. Compressed input is
limited to 16 MiB, decompressed tar to 32 MiB, and JSON documents to 1 MiB. Content
is never executed. Errors are static and do not echo input fields.

## Explicit installation (Linux candidate)

Run `python3 tools/runtime_import/install.py --pin /protected/reviewed-pin.json
--assets /absolute/downloaded-assets --destination /protected/new-installation`.
The pin must be a current-euid-owned 0400/0600 single-link regular file under
canonical root/euid-owned ancestors with no group/world write. The existing
destination parent must additionally be euid-owned. The importer never derives
pin authority from downloaded assets; the operator must review signatures and
release evidence separately before supplying the pin.

All input files are opened no-follow, bounded and revalidated before publication.
Validated members are written into a private sibling staging directory, executable
0500 and data0400; files and staging directory are synced. The installation
contains `installation.json` (0400). Runtime/readiness use
`gate-runtime-installation/v1`, independently supplied provenance and exact
installed executable path/hash/version. Lifecycle uses canonical seven-field
`gate-runtime/lifecycle-installation-v1` metadata as described below, without
provenance extras or an inferred engine config/host. Linux `renameat2(RENAME_NOREPLACE)`
publishes the directory without overwriting any existing destination, then the
parent directory is synced. No missing parent is created and no imported script
or binary is executed. No subprocess, network, Core or daemon is invoked.

A failure after directory publication retains the installed directory and returns
failure; inspect it before retrying. There is no rollback, overwrite or repair
command. The trust model is cooperative local storage with protected ancestors,
not hostile same-uid/root isolation, guaranteed power-loss recovery or arbitrary
filesystem durability. Metadata checks do not hold every ancestor directory fd.
The descriptor records local operator assertions, not publisher authentication.
Core main has the installed entry; released Core0.7.1 does not.

## Validation scope

The lightweight gate discovers 38 tests in `tools/runtime_import/tests/` and
runs 37 offline tests with zero failures, skips or expected failures; only
`test_published_assets_smoke_if_supplied` remains local-only. Active CI
acceptance runs `runtime-import-lifecycle` (Core 0.10.0 + `docker-lifecycle-v0.1.0`)
and `runtime-import-podman` (Core 0.14.1 + `podman-lifecycle-v0.3.0`), plus the
offline `plugins/runtime-importer/tests_package` suite. Historical `0.1.0`
(`docker-runtime-v0.1.1`) and `0.2.0` (`docker-readiness-v0.2.0`) pin files and
source-built joint jobs have been retired from this repository; `preflight.py`
retains its profile validation logic covered by the synthetic offline tests.

### Lifecycle profile (importer 0.3)

The exact externally trusted tag `docker-lifecycle-v0.1.0` selects its distinct
13-member archive and lifecycle protocol. Installation creates only protected
artifact files and canonical `gate-runtime/lifecycle-installation-v1` metadata
(product, version, protocol, executable path/hash, config schema and schema).
It does not generate a config or host: operators must supply explicit protected
`gate-runtime/lifecycle-config-v1` engine binding and `gate-runtime/lifecycle-host-v1`
references with exact digests. Core 0.10 consumes these through a service-bound
`verify` invocation. Runtime/readiness descriptors retain their historical formats.

### Podman profiles (importer 0.5/0.6/0.7)

The historical importer 0.4 (`podman-lifecycle-v0.1.0`) artifact remains immutable
historical evidence and is not accepted by current `preflight.py`. The tag
`podman-lifecycle-v0.2.0` selects importer 0.5 for Core 0.12.0 and the capture-only
`podman-installation-v1` format. The tag `podman-lifecycle-v0.3.0` selects importer
0.6 (Core 0.13.0) and published importer 0.7.0 (Core 0.13.0 and Core 0.14.1; see
`docs/releases/runtime-importer-0.7.0-acceptance.md`): the separate
twelve-member Podman archive contains `accept_lifecycle.py` rather than the
historical `accept.py`, and uses `gate-runtime/lifecycle-v1` with
`container-lifecycle/mutate` authority. Installation creates canonical
`gate-runtime/lifecycle-installation-v1` metadata in sorted field order, mode 0400,
with an executable at mode 0500. The installation has no host or context. The
operator supplies those separately; the installer neither executes binaries nor
contacts a daemon. Docker profiles and the released 0.4/0.5 packages retain their
historical formats and pins.
