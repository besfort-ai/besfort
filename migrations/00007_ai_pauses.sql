-- A row here means that all AI access of the organization is paused.
-- +goose Up
CREATE TABLE ai_pauses (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    user_name text NOT NULL,
    paused_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE ai_pauses ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_pauses FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_pauses_by_tenant ON ai_pauses
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- +goose Down
DROP TABLE ai_pauses;
