-- The limits of an AI client for its next connection. A connection ends at the latest after 30 days,
-- or when its person removes it, and the limits in it end with it.

-- +goose Up

-- One row for each person and client that an admin set limits for. A column without a number is the
-- limit that every person has anyway.
CREATE TABLE ai_client_limits (
    tenant_id        uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id          uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id        text NOT NULL,
    calls_per_minute integer CHECK (calls_per_minute >= 1),
    calls_at_once    integer CHECK (calls_at_once >= 1),
    PRIMARY KEY (user_id, client_id)
);
ALTER TABLE ai_client_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_client_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_client_limits_by_tenant ON ai_client_limits
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- +goose Down
DROP TABLE ai_client_limits;
