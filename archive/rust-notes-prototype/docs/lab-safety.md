# Lab Safety

> ⚠️ **WARNING**: The v1 (api-vulnerable) server is **intentionally insecure**. It contains 12 deliberate security vulnerabilities designed to demonstrate the OWASP API Security Top 10. Treat it as you would treat live malware samples — in an isolated environment only.

## Rules

### 1. Localhost Only — Never Expose to a Network

The vulnerable API **must never** be bound to a network-accessible interface.

- v1 binds to `127.0.0.1:8080` by default
- v2 binds to `127.0.0.1:8081` by default

Do not change the bind address to `0.0.0.0` or any routable IP. Do not put it behind a reverse proxy. Do not port-forward it. Do not deploy it to any cloud, container orchestrator, or CI runner with network access.

### 2. The `LAB_I_UNDERSTAND` Environment Variable

As a safeguard, the server **panics on startup** if:

- The bind address is not `127.0.0.1`, **and**
- The environment variable `LAB_I_UNDERSTAND=true` is not set

This is a speed bump, not a security control. You should never need to set it.

```bash
# This is the ONLY acceptable way to run the lab:
HOST=127.0.0.1 cargo run -p api-vulnerable

# This will panic (and it should):
HOST=0.0.0.0 cargo run -p api-vulnerable
# → panics: "Refusing to bind to non-localhost without LAB_I_UNDERSTAND=true"
```

### 3. Never Use Real Credentials

All seed data uses **known, weak passwords** for testing:

| User | Email | Password | Role |
|---|---|---|---|
| Alice | alice@example.com | `password123` | admin |
| Bob | bob@example.com | `password123` | user |
| Eve | eve@example.com | `password123` | user |

- Never reuse a real email address in the seed data
- Never use a real password
- Never connect the lab to a database containing real data
- The JWT secret in v1 is the string `"secret"` — this is intentional

### 4. Run Only in Isolated Environments

Approved environments:

| Environment | How |
|---|---|
| **NixOS VM test** | `nix flake check` — runs the full test suite inside an isolated NixOS VM with its own Postgres. This is the gold standard. |
| **Local dev shell** | `nix develop` + local Postgres on localhost. Acceptable for development. |
| **Disposable VM** | Any throwaway VM or container that will be destroyed after use. |

Prohibited environments:

- Shared development servers
- CI/CD runners with network egress (unless fully sandboxed)
- Cloud instances with public IPs
- Any machine where other services listen on ports that the SSRF vulnerability (V07) could reach

### 5. The SSRF Risk Is Real

The `/notes/import` endpoint in v1 makes outbound HTTP requests to **any URL the caller provides**, without restriction. In a real environment, this can:

- Reach cloud metadata services (`169.254.169.254`)
- Scan internal networks
- Hit internal services (databases, caches, admin panels)
- Exfiltrate data to attacker-controlled servers

On localhost, the risk is limited to other services running on your machine. On a networked machine, it is a real vulnerability. This is why localhost-only is non-negotiable.

### 6. Database Isolation

The lab uses a dedicated database named `noteslab`. The `scripts/reset-db.sh` script:

1. **Drops** the `noteslab` database if it exists
2. Creates it fresh
3. Runs the migration
4. Seeds test data

Never point the lab at an existing database. Never share a Postgres instance between the lab and real applications without understanding that the lab's SQL injection vulnerability (V10) can **execute arbitrary SQL**, including `DROP TABLE` and data exfiltration.

### 7. What the Vulnerabilities Can Do

| Vulnerability | Worst-Case Impact |
|---|---|
| V01 (BOLA) | Read, modify, or delete any user's notes |
| V02 (Broken Auth) | Brute-force any account; forge admin JWTs |
| V03 (Property Auth) | Escalate any user to admin role |
| V04 (Resource) | Denial of service via memory exhaustion |
| V05 (BFLA) | Any user can delete any other user |
| V06 (Sensitive Flows) | Steal write access to any note |
| V07 (SSRF) | Scan internal networks; access cloud metadata |
| V08 (Misconfiguration) | Leak database credentials and JWT secret |
| V09 (Inventory) | Dump all notes without authentication |
| V10 (Injection) | Execute arbitrary SQL (full database compromise) |

## Summary

```
✅  Run on localhost
✅  Use the Nix dev shell or VM test
✅  Use the seed data as-is
✅  Destroy the environment when done

❌  Expose to a network
❌  Use real credentials
❌  Connect to a real database
❌  Run on shared infrastructure
❌  Deploy to the cloud
```
