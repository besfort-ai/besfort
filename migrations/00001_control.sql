-- Control data: tenants, their users, browser sessions and pending sign-ins.
--
-- Rule: every table that holds tenant data has Row-Level Security,
-- forced, so even the owning role sees only the tenant set in besfort.tenant_id.
-- internal/store/rls_test.go fails when a table lacks it. The only exceptions are listed
-- there with a reason.

-- +goose Up
CREATE TABLE tenants (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL,
    idp           text NOT NULL CHECK (idp IN ('entra', 'google', 'dev')),
    idp_tenant_id text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (idp, idp_tenant_id)
);

CREATE TABLE users (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    subject         text NOT NULL,
    email           text NOT NULL,
    display_name    text NOT NULL,
    role            text NOT NULL CHECK (role IN ('owner', 'approver', 'viewer')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_sign_in_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, subject)
);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY users_by_tenant ON users
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- Only a hash of the cookie value is stored, so a database leak gives no usable session.
CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX sessions_user ON sessions (user_id);

-- State, nonce and PKCE verifier of a sign-in that has started but not come back yet.
CREATE TABLE login_states (
    state_hash bytea PRIMARY KEY,
    provider   text NOT NULL,
    nonce      text NOT NULL,
    verifier   text NOT NULL,
    expires_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE login_states;
DROP TABLE sessions;
DROP TABLE users;
DROP TABLE tenants;
