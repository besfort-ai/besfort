-- Two roles, and people who were removed.

-- +goose Up

-- Without this the forced policy hides every row from the updates below.
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
ALTER TABLE users DROP CONSTRAINT users_role_check;
-- Owners keep everything they could do. Approvers could do no more than Viewers.
UPDATE users SET role = CASE role WHEN 'owner' THEN 'admin' ELSE 'viewer' END;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin', 'viewer'));
-- The row of a removed person stays, so that the next sign-in does not let them in again.
ALTER TABLE users ADD COLUMN removed_at timestamptz;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

-- The role before and after a change. Empty in every other record.
ALTER TABLE audit_records
    ADD COLUMN changed_from text NOT NULL DEFAULT '',
    ADD COLUMN changed_to   text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE audit_records
    DROP COLUMN changed_from,
    DROP COLUMN changed_to;
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
ALTER TABLE users DROP COLUMN removed_at;
ALTER TABLE users DROP CONSTRAINT users_role_check;
UPDATE users SET role = 'owner' WHERE role = 'admin';
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('owner', 'approver', 'viewer'));
ALTER TABLE users FORCE ROW LEVEL SECURITY;
