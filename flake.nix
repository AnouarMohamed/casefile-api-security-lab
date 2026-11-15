{
  description = "Notes API Security Lab — Rust + Axum + PostgreSQL";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        devShells.default = pkgs.mkShell {
          name = "notes-api-security-lab";

          buildInputs = with pkgs; [
            # ── Rust toolchain ───────────────────────────
            rustc
            cargo
            clippy
            rustfmt
            rust-analyzer

            # ── Database ─────────────────────────────────
            postgresql_16

            # ── Python (exploit scripts) ─────────────────
            python3
            python3Packages.requests
            python3Packages.rich

            # ── Security / attack tools ──────────────────
            sqlmap
            semgrep
            jq
            curl
            httpie

            # ── Dev utilities ────────────────────────────
            just
            watchexec
          ];

          shellHook = ''
            echo "🔐 Notes API Security Lab"
            echo "   Run ./scripts/reset-db.sh to set up the database."
            export DATABASE_URL="postgres://localhost/noteslab"
            export JWT_SECRET="lab-insecure-secret-do-not-use-in-prod"
          '';
        };

        checks = pkgs.lib.optionalAttrs pkgs.stdenv.isLinux {
          vm-test = import ./nix/tests/vm-test.nix { inherit pkgs; };
        };
      }
    );
}
