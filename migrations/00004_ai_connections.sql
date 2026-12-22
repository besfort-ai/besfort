-- AI clients that people have connected, and the hashes of the tokens they use.

-- +goose Up

-- One row for each time a person let a client in. It counts as connected from the moment the
-- client has fetched its first token.
CREATE TABLE ai_connections (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id      uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         text NOT NULL,
    client_id    text NOT NULL,
    client_name  text NOT NULL,
    resource     text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    connected_at timestamptz,
    last_used_at timestamptz
);
CREATE INDEX ai_connections_user ON ai_connections (user_id);

-- Deleting a connection deletes its tokens, so its access ends with it. A used code or refresh
-- token stays until it expires, because using it again ends the connection.
CREATE TABLE ai_tokens (
    token_hash    bytea PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    connection_id uuid NOT NULL REFERENCES ai_connections (id) ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('code', 'access', 'refresh')),
    request       json NOT NULL,
    used          boolean NOT NULL DEFAULT false,
    expires_at    timestamptz NOT NULL
);
CREATE INDEX ai_tokens_connection ON ai_tokens (connection_id);

-- A client must make a new PKCE challenge for every request.
CREATE TABLE ai_challenges (
    tenant_id      uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    challenge_hash bytea NOT NULL,
    expires_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, challenge_hash)
);

ALTER TABLE ai_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_connections_by_tenant ON ai_connections
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

ALTER TABLE ai_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_tokens_by_tenant ON ai_tokens
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

ALTER TABLE ai_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_challenges_by_tenant ON ai_challenges
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- +goose Down
DROP TABLE ai_challenges;
DROP TABLE ai_tokens;
DROP TABLE ai_connections;
