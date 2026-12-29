# Docker runtime adapter (archived historical `0.1.1`; superseded)

> **Status: archived / superseded.** `docker-runtime` `0.1.1` (`docker-runtime-v0.1.1`)
> is an immutable historical release for the read-only `gate-runtime/v2` inspect
> protocol and is superseded by `podman-lifecycle` and `docker-lifecycle`.
> Current-source packaging of `docker-runtime` is retired; do not adopt this
> adapter for new deployments.

This directory retains the historical Python config/wire test modules alongside
the shared `native/` Rust crate (which now also builds the `0.2.0` readiness
binary). The Python modules below implement a protected local configuration
reader, a bounded read-only Unix HTTP transport, and a fixture-only v2 wire
acceptance harness using disposable fake Unix sockets. No real daemon acceptance
or command execution is provided here.

`config.load(path, expected_sha256)` requires an independent SHA-256 pin for the
exact configuration bytes. The private regular single-link config is owned by
the current uid. Config and Unix socket paths must be canonical absolute paths,
with no symlink components; ancestors must belong to root/current uid and have
no group/world write bits. Socket ownership and client principal are separate.
The config reader checks that the socket exists and is a Unix socket without
connecting; the separate HTTP transport performs connections. A frozen
Config records file/socket identities and revalidates by rereading the pins.
Tests must provision private roots under a protected parent, not shared /tmp.

The exact config fields are schema (`gate-runtime-engine-config/v2`), engine
(`docker`), transport (`unix-http`), socket_path, socket_uid, principal_uid,
rootless, api_version, server_version, daemon_id and scope. Missing/extra/duplicate
fields reject. Rootless is an expectation, not proof. No environment or context
fallback is supported. The digest must later match the v2 binding's
adapter_config_sha256; this reader alone does not validate request bindings.

This is a cooperative protected-filesystem boundary, not hostile same-account
isolation or authenticated daemon evidence. Path checks do not eliminate all
races with privileged actors. The bounded HTTP framing subset is described below.
Full v2 request/response handling, correct-route absence, packaging and
real-engine acceptance remain unfinished. Podman, TCP/TLS and CLI transport are unsupported.

Direct `Config(...)` construction is disabled. Only successful `load` creates a
validated frozen instance; revalidation is still required before/after future
I/O. This guards normal API use, not hostile Python code in the same process
(which can bypass language-level object protections). Root-owned socket positive
acceptance has not been exercised by the unprivileged test account; this must not
be claimed from the current-user fixtures or foreign-owned config rejection.

## Staged read-only HTTP transport

`unix_http.get` accepts a loaded config and only `/version`, the selected
`/v{api}/info`, or `/v{api}/containers/{full-64-hex-id}/json`. It uses AF_UNIX
with no proxy, environment, context, redirect or CLI fallback. Config/socket pins
are revalidated before and after I/O. A monotonic total socket budget (at most
30 seconds) and short socket waits check cancellation; filesystem revalidation
has no hard time bound. Headers are bounded to 16 KiB/64 fields, body to at most
1 MiB. Duplicate headers, invalid status/header syntax, compression, transfer
encoding, missing length, truncation and oversized payloads reject.

This first framing subset requires Content-Length. Chunked and EOF-delimited
responses are unsupported and fail closed; real Docker compatibility is not yet
established. Reply status/body are transport data only: even HTTP 404 does not
establish absence here. Identity and Present normalization is described below;
JSON error-envelope normalization and full v2 response handling remain future
work. No mutation requests are supported, and tests must use only disposable
fake Unix sockets, never a daemon socket.

## Staged identity and Present normalization

`observation.inspect` performs `/version` and versioned `/info` before and after
an exact-ID container inspection, sharing one socket time budget. It checks the
selected API against `MinAPIVersion`/`ApiVersion`, exact `Version`, and `/info` ID.
Successful Present requires the exact `Id` and nonempty string ownership labels
from `Config.Labels`. UTF-8 JSON rejects duplicate keys and non-JSON constants;
unknown engine fields are ignored rather than copied into results.

All errors, mismatches, cancellations and non-200 statuses (including 404) yield
Unavailable. This stage does not yet emit Absent: route-specific absence proof
still needs implementation and acceptance. Results are normalized local facts,
not full v2 response envelopes or authentication. Request binding, rootless proof,
real-daemon compatibility, restart detection and mutation remain unimplemented.
Ownership labels are facts; Core must compare its independent required labels.

## Linux fixture-only v2 descriptor entry

`fixture_wire.py` is an acceptance entry, not an installed plugin executable.
The independent launching harness authenticates the candidate executable/source
and version, constructs the full expected request and supplies sealed memfds:
fd3 contains exact config bytes; fd4 contains the expected v2 Request; stdin
contains the actual request. The two requests must pass strict typed validation
and compare equal. Config digest and every config-derived pin must match before
any connection. There is no environment, argument, cwd or pathname bootstrap.

Only Linux sealed memfds are currently supported: regular anonymous files owned
by euid, mode0600, all WRITE/GROW/SHRINK/SEAL seals, at most65536 bytes, read by
pread without reopening paths. Ordinary regular files are intentionally refused.
Unexpected live descriptors are rejected. The harness must clear environment,
pass no arguments, use inert cwd, and close stdin after its bounded message.
The Core v1 host is unchanged; this entry does not authenticate a self-declared
stdin digest, and cannot establish launch authority without the trusted harness.

Capabilities returns Inspect only with null observations and no connection.
Remove fails with static stderr and empty stdout. Inspect wraps Present or
Unavailable (including404) in the full expected v2 binding/operation envelope.
A complete output is buffered and bounded before writing; oversized results fail
without partial protocol output. Real Rust v2 parser acceptance is required.
The entry relies on the harness for process/stdin deadlines; installed-artifact
bootstrap, production host integration, Absent and mutation remain unsupported.

## Current-source CI

The immutable docker-runtime 0.1.1 package belongs to its released source. The
shared native crate now builds 0.2.0, so its registry package entry explicitly
refuses current-source packaging of that historical identity. Changes route to
`runtime-wire`, which retains v2 wire/native/installed-host regressions and builds
the separate docker-readiness product. Historical archives and declarations are
unchanged; the generic plugin matrix does not rebuild docker-runtime 0.1.1.
