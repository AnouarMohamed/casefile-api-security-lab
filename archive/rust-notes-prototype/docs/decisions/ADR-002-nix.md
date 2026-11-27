# ADR-002: Nix Flakes for Reproducible Dev Environment

## Status

Accepted

## Context

Security testing requires exact tool versions. Differences in Postgres, Python,
or Rust versions across contributors' machines lead to "works on my machine"
issues — unacceptable for a lab where exploit behaviour must be deterministic.

## Decision

Use **Nix Flakes** with a single `flake.nix` that provides a `devShell`
containing the full toolchain.

### Rationale

- **Reproducibility** — `flake.lock` pins every dependency; every contributor
  gets bit-identical tools.
- **Zero-install** — `nix develop` is the only prerequisite (beyond Nix
  itself). No manual Postgres/Rust/Python installation.
- **CI parity** — The same flake drives local dev and CI (via `nix flake check`).

## Consequences

- Contributors must install Nix (the package manager). Documented in README.
- First `nix develop` downloads the closure (~1–2 GB), cached thereafter.
