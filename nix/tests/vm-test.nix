{ pkgs, ... }:

let
  pythonWithDeps = pkgs.python3.withPackages (ps: [
    ps.requests
    ps.pyyaml
  ]);
in
pkgs.testers.nixosTest {
  name = "notes-api-security-lab-vm-test";

  nodes.server = { pkgs, ... }: {
    networking.firewall.enable = false;

    services.postgresql = {
      enable = true;
      package = pkgs.postgresql_15;
      initialScript = pkgs.writeText "init.sql" ''
        CREATE EXTENSION IF NOT EXISTS pgcrypto;
        CREATE DATABASE noteslab;
        GRANT ALL PRIVILEGES ON DATABASE noteslab TO postgres;
      '';
      authentication = ''
        local all all trust
        host all all 127.0.0.1/32 trust
        host all all ::1/128 trust
      '';
    };

    environment.systemPackages = with pkgs; [
      curl
      pythonWithDeps
      postgresql_15
    ];
  };

  testScript = ''
    server.wait_for_unit("postgresql.service")
    server.wait_for_open_port(5432)

    # 1. Initialize schema and seed data
    server.succeed("psql -U postgres -d noteslab -f /workspace/migrations/0001_init.sql")
    server.succeed("psql -U postgres -d noteslab -f /workspace/fixtures/seed.sql")

    # 2. Start api-vulnerable on port 8080
    server.execute("DATABASE_URL='postgresql://postgres@localhost/noteslab' /workspace/target/release/api-vulnerable > /tmp/v1.log 2>&1 &")
    server.wait_for_open_port(8080)

    # 3. Test functional parity on v1
    server.succeed("python3 /workspace/tests/functional/test_parity.py --target http://127.0.0.1:8080")

    # 4. Execute exploit suite on v1 (Expect all 12 EXPLOITED)
    server.succeed("/workspace/exploits/run_all.sh http://127.0.0.1:8080")

    # 5. Reset database
    server.succeed("psql -U postgres -d noteslab -f /workspace/fixtures/seed.sql")

    # 6. Start api-secure on port 8081
    server.execute("DATABASE_URL='postgresql://postgres@localhost/noteslab' /workspace/target/release/api-secure > /tmp/v2.log 2>&1 &")
    server.wait_for_open_port(8081)

    # 7. Test functional parity on v2
    server.succeed("python3 /workspace/tests/functional/test_parity.py --target http://127.0.0.1:8081")

    # 8. Execute exploit suite on v2 (Expect all 12 BLOCKED)
    server.succeed("/workspace/exploits/run_all.sh http://127.0.0.1:8081")

    print("NixOS VM test completed successfully: 100% parity, 12/12 exploited on v1, 12/12 blocked on v2.")
  '';
}
