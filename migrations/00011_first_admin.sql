-- Who became an organization's admin by signing in first, and who is a guest in its directory.

-- +goose Up

-- Without this the forced policy hides every row from the statements below.
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
-- It is set once and stays, so nobody becomes an admin by signing in after that.
ALTER TABLE tenants ADD COLUMN first_admin uuid;
UPDATE tenants t SET first_admin = (SELECT id FROM users WHERE tenant_id = t.id ORDER BY created_at, id LIMIT 1);
-- What the directory said at the last sign-in. Empty when it did not say it.
ALTER TABLE users ADD COLUMN guest text NOT NULL DEFAULT '' CHECK (guest IN ('', 'yes', 'no'));
ALTER TABLE users FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE users DROP COLUMN guest;
ALTER TABLE tenants DROP COLUMN first_admin;
