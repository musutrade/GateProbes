# Docker readiness `0.2.0` (archived historical release; superseded)

> **Status: archived / superseded.** `docker-readiness` `0.2.0`
> (`docker-readiness-v0.2.0`) is an immutable historical release for the
> read-only `gate-runtime/v3` readiness protocol and is superseded by
> `podman-lifecycle` and `docker-lifecycle`. Do not adopt this adapter for new
> deployments.

This product carries the `gate-runtime/v3` readiness binary built from the
shared `plugins/docker-runtime/native` crate, pinned against published Core
`0.9.0` via `core-pin.json`. Historical `docker-readiness-v0.2.0` and
`runtime-importer-v0.2.0` artifacts remain immutable and unchanged.

`accept.py --core /absolute/core --binary /absolute/adapter --version 0.2.0
--report /absolute/report.json` runs six fake Unix-socket cases: present, missing,
unavailable, identity change, timeout and injected fixed expected input. It uses
Core doctor with the protected installed-v2 host and verifies no CLI fallback.
Use a protected HOME/.cache. The report identifies the exact supplied binaries;
source-built results are not downloaded-release evidence.

No real Docker daemon, Podman, rootless, restart detection, daemon authentication,
OS containment, mutation, Remove, container Absent, or lease migration is proved
for this archived product. Historical `docker-runtime` `0.1.1` artifacts and
their v2 compatibility declarations remain unchanged.

The release and `runtime-wire` CI path verifies the dedicated Core `0.9.0` digest
and version, builds the native binary twice, and runs the bundled acceptance
script from the extracted archive. CI compares archive/SBOM bytes across
Ubuntu 22/24 and runs downloaded-Core acceptance on Ubuntu 24. The retained
report identifies both binary digests.
