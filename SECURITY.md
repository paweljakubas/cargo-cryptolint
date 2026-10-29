# Security Policy

`cargo-cryptolint` is a security tool, so its own behavior must be conservative.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainer
(`jakubas.pawel@gmail.com`) before opening a public issue. Include:

- affected version or commit,
- a minimal reproduction,
- impact assessment.

## Threat model (intended)

- The scanner never executes analyzed code, `build.rs`, or compiled artifacts.
- The scanner performs no network access.
- The scanner follows no symlinks and bounds file sizes.
- Parser and rule panics are treated as bugs; scanning is panic-guarded.
- Terminal output escapes control and bidirectional characters.

## Current status

Sprint 0 skeleton only. These guarantees are not implemented yet.
