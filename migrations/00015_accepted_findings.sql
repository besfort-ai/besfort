-- Findings of a review that an admin accepted.

-- +goose Up

-- objects holds what the finding is about, such as the numbers of rules, each with a fingerprint of what the
-- check looked at. With another fingerprint the finding is open again, and with a higher severity. The finding's
-- text and the rule itself are not here. No until means until somebody takes it back.
CREATE TABLE accepted_findings (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    device      text NOT NULL,
    check_id    text NOT NULL,
    severity    text NOT NULL,
    objects     jsonb NOT NULL CHECK (jsonb_typeof(objects) = 'object' AND objects <> '{}'),
    reason      text NOT NULL CHECK (reason <> ''),
    until       date,
    user_name   text NOT NULL,
    accepted_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX accepted_findings_by_device ON accepted_findings (tenant_id, device);
ALTER TABLE accepted_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE accepted_findings FORCE ROW LEVEL SECURITY;
CREATE POLICY accepted_findings_by_tenant ON accepted_findings
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- +goose Down
DROP TABLE accepted_findings;
