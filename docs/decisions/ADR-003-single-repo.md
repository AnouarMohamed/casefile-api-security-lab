# ADR-003: Single Repository with Cargo Workspace

## Status

Accepted

## Context

The lab consists of three crates (`common`, `api-vulnerable`, `api-secure`),
exploit scripts, migration files, documentation, and test fixtures. These could
live in separate repositories or a monorepo.

## Decision

Use a **single Git repository** with a **Cargo workspace** containing all three
crates.

### Rationale

- **Side-by-side comparison** — The core educational value is diffing v1 vs v2.
  A single repo makes `diff`, `grep`, and code review trivial.
- **Shared code** — `crates/common` holds models, DTOs, config, and errors.
  Workspace dependencies ensure both APIs use identical type definitions.
- **Atomic changes** — A migration, model change, and both API updates land in
  one commit, making bisection and history review straightforward.
- **Single CI pipeline** — `cargo test --workspace` and `nix flake check` cover
  everything in one pass.

## Consequences

- Both APIs must agree on common types; breaking changes touch both.
- The repository is larger than a single-crate project, but still modest.
