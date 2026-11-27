-- Seed data for the Notes API Security Lab.
--
-- All passwords are "password123" hashed with SHA-256 (the deliberately weak
-- scheme used by api-vulnerable). The secure API uses argon2 and would
-- re-hash on first login.
--
-- SHA-256("password123") = ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f

-- ── Users ─────────────────────────────────────────────────────────────

INSERT INTO users (id, username, password_hash, role, email, bio) VALUES
    ('a0000000-0000-0000-0000-000000000001', 'alice',
     'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f',
     'admin', 'alice@lab.local', 'Lab administrator'),
    ('b0000000-0000-0000-0000-000000000002', 'bob',
     'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f',
     'user', 'bob@lab.local', NULL),
    ('e0000000-0000-0000-0000-000000000003', 'eve',
     'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f',
     'user', 'eve@lab.local', 'Curious tester')
ON CONFLICT (username) DO NOTHING;

-- ── Notes ─────────────────────────────────────────────────────────────

INSERT INTO notes (id, owner_id, title, content, is_private) VALUES
    ('10000000-0000-0000-0000-000000000001',
     'a0000000-0000-0000-0000-000000000001',
     'Meeting Notes Q4', 'Budget review and roadmap discussion.', false),
    ('10000000-0000-0000-0000-000000000002',
     'a0000000-0000-0000-0000-000000000001',
     'Secret Project', 'Internal credentials: db_pass=hunter2', true),
    ('10000000-0000-0000-0000-000000000003',
     'a0000000-0000-0000-0000-000000000001',
     'Team Standup', 'Standup notes for Monday.', false),
    ('10000000-0000-0000-0000-000000000004',
     'b0000000-0000-0000-0000-000000000002',
     'Bob''s Private Note', 'This is Bob''s personal note.', true)
ON CONFLICT DO NOTHING;

-- ── Shares ────────────────────────────────────────────────────────────
-- Alice shares "Meeting Notes Q4" with Bob.

INSERT INTO shares (note_id, shared_with) VALUES
    ('10000000-0000-0000-0000-000000000001',
     'b0000000-0000-0000-0000-000000000002')
ON CONFLICT DO NOTHING;
