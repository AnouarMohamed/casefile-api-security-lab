# Database Design

## Overview

The Notes API uses a single PostgreSQL database (`noteslab`) with four tables. Both v1 and v2 share the same schema; the difference is in **how the application uses it**, not in the schema itself.

## Entity-Relationship Diagram

```mermaid
erDiagram
    USERS {
        uuid id PK
        varchar name
        varchar email UK
        varchar role
        text password_hash
        timestamptz created_at
        timestamptz updated_at
    }

    NOTES {
        uuid id PK
        uuid owner_id FK
        varchar title
        text content
        boolean is_public
        timestamptz created_at
        timestamptz updated_at
    }

    SHARES {
        uuid id PK
        uuid note_id FK
        uuid shared_with FK
        varchar permission
        timestamptz created_at
    }

    AUDIT_LOG {
        bigint id PK
        uuid user_id FK
        varchar action
        varchar resource_type
        uuid resource_id
        jsonb details
        inet ip_address
        timestamptz created_at
    }

    USERS ||--o{ NOTES : "owns"
    USERS ||--o{ SHARES : "receives"
    NOTES ||--o{ SHARES : "shared via"
    USERS ||--o{ AUDIT_LOG : "performs"
```

## Table Schemas

### `users`

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Unique user identifier |
| `name` | `VARCHAR(255)` | `NOT NULL` | Display name |
| `email` | `VARCHAR(255)` | `NOT NULL UNIQUE` | Login email (unique) |
| `role` | `VARCHAR(50)` | `NOT NULL DEFAULT 'user'` | Either `'user'` or `'admin'` |
| `password_hash` | `TEXT` | `NOT NULL` | Hashed password (format differs by version) |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Account creation time |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Last profile update |

**Indexes:**
- `users_pkey` — primary key on `id`
- `users_email_key` — unique index on `email`

### `notes`

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Unique note identifier |
| `owner_id` | `UUID` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | Note owner |
| `title` | `VARCHAR(500)` | `NOT NULL` | Note title |
| `content` | `TEXT` | `NOT NULL DEFAULT ''` | Note body (Markdown or plain text) |
| `is_public` | `BOOLEAN` | `NOT NULL DEFAULT false` | Whether the note is publicly readable |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Creation time |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | Last content update |

**Indexes:**
- `notes_pkey` — primary key on `id`
- `notes_owner_id_idx` — B-tree index on `owner_id` (for listing own notes)
- `notes_created_at_idx` — B-tree index on `created_at` (for pagination ordering)

### `shares`

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT gen_random_uuid()` | Unique share identifier |
| `note_id` | `UUID` | `NOT NULL REFERENCES notes(id) ON DELETE CASCADE` | The note being shared |
| `shared_with` | `UUID` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | The recipient user |
| `permission` | `VARCHAR(50)` | `NOT NULL DEFAULT 'read'` | Permission level: `'read'` or `'edit'` |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | When the share was created |

**Indexes:**
- `shares_pkey` — primary key on `id`
- `shares_note_id_shared_with_key` — unique index on `(note_id, shared_with)` (one share per user per note)
- `shares_shared_with_idx` — B-tree index on `shared_with` (for listing notes shared with a user)

### `audit_log`

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `BIGINT` | `PRIMARY KEY GENERATED ALWAYS AS IDENTITY` | Auto-incrementing log ID |
| `user_id` | `UUID` | `REFERENCES users(id) ON DELETE SET NULL` | The acting user (nullable for system events) |
| `action` | `VARCHAR(100)` | `NOT NULL` | Action name (e.g., `login`, `note.create`, `user.delete`) |
| `resource_type` | `VARCHAR(100)` | | Resource type (e.g., `note`, `user`, `share`) |
| `resource_id` | `UUID` | | ID of the affected resource |
| `details` | `JSONB` | `DEFAULT '{}'` | Additional context (e.g., old/new values, error messages) |
| `ip_address` | `INET` | | Client IP address |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` | When the action occurred |

**Indexes:**
- `audit_log_pkey` — primary key on `id`
- `audit_log_user_id_idx` — B-tree index on `user_id`
- `audit_log_created_at_idx` — B-tree index on `created_at`
- `audit_log_action_idx` — B-tree index on `action`

> **Note:** v1 does not write to the audit log. v2 logs all security-relevant actions. The table exists in both versions' schema for parity.

## Password Hash Formats

The `password_hash` column stores hashed passwords in different formats depending on the API version:

### v1 — SHA-256 (Deliberately Weak)

Format: `sha256$<hex-encoded hash>`

```
sha256$5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
```

- **No salt** — identical passwords produce identical hashes
- **No iteration** — single round of SHA-256
- **Vulnerable to**: rainbow tables, brute force, hash comparison attacks
- This is vulnerability **V02**

### v2 — Argon2id (Best Practice)

Format: PHC string (self-describing, includes algorithm, version, parameters, salt, and hash)

```
$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$hash...
```

- **Salted** — unique random salt per password
- **Memory-hard** — resistant to GPU/ASIC attacks
- **Parameterised** — tunable cost (memory, iterations, parallelism)
- **Self-describing** — the hash string contains everything needed to verify

### Compatibility

Both formats are stored in the same `password_hash` column. The application code determines which algorithm to use:

- v1 (`api-vulnerable`): always uses `sha2` crate, produces/verifies `sha256$...` strings
- v2 (`api-secure`): always uses `argon2` crate, produces/verifies `$argon2id$...` strings

The seed data in `fixtures/seed.sql` uses the SHA-256 format (since it's the common denominator for initial testing). When v2 starts, existing users must re-register or a migration script can rehash.

## Migration Strategy

### File Location

Migrations live in `migrations/` at the repository root:

```
migrations/
└── 0001_init.sql    # Creates all four tables + pgcrypto extension
```

### Running Migrations

The `scripts/reset-db.sh` script handles the full lifecycle:

```bash
#!/usr/bin/env bash
# 1. Drop and recreate the database
dropdb --if-exists noteslab
createdb noteslab

# 2. Run migrations
psql -d noteslab -f migrations/0001_init.sql

# 3. Seed test data
psql -d noteslab -f fixtures/seed.sql
```

### Initial Migration (`0001_init.sql`)

The migration:

1. Enables the `pgcrypto` extension (for `gen_random_uuid()`)
2. Creates the `users` table with unique email constraint
3. Creates the `notes` table with `owner_id` foreign key
4. Creates the `shares` table with composite unique constraint
5. Creates the `audit_log` table with identity column
6. Creates all secondary indexes

## Seed Data

The `fixtures/seed.sql` file populates the database with test data for the lab:

### Users

| Name | Email | Password | Role | Purpose |
|---|---|---|---|---|
| Alice | alice@example.com | `password123` | `admin` | Admin user; note owner; target for BOLA |
| Bob | bob@example.com | `password123` | `user` | Regular user; share recipient |
| Eve | eve@example.com | `password123` | `user` | Attacker persona; used in exploit scripts |

### Notes

| Owner | Title | Content | Purpose |
|---|---|---|---|
| Alice | "Meeting Notes" | Team meeting agenda text | Target for BOLA (V01) |
| Alice | "Project Roadmap" | Q4 milestones text | Target for BOLA (V01) |
| Alice | "Secret Credentials" | Fake API keys/passwords | High-value target for BOLA + search injection |
| Bob | "Bob's Journal" | Personal journal entry | Demonstrates multi-user data |

### Shares

| Note | Shared With | Permission | Purpose |
|---|---|---|---|
| Alice's "Meeting Notes" | Bob | `read` | Legitimate share; demonstrates share system works |

### Passwords

All seed passwords are `password123`, stored as:

```
sha256$ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f
```

This is the SHA-256 hash of `"password123"` — deliberately weak for the v1 vulnerability demonstration.
