-- The relay of an organization, and the one-time code that connects it.

-- +goose Up

-- An organization has one relay. Only its public key is here, so nobody can pretend to be a
-- relay with a copy of this table.
CREATE TABLE relays (
    tenant_id    uuid PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    public_key   bytea NOT NULL CHECK (octet_length(public_key) = 32),
    name         text NOT NULL,
    version      text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz,
    connection   uuid -- the open connection, NULL without one
);

ALTER TABLE relays ENABLE ROW LEVEL SECURITY;
ALTER TABLE relays FORCE ROW LEVEL SECURITY;
CREATE POLICY relays_by_tenant ON relays
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- One open code per organization: a new one takes the place of the one before. Only its hash
-- is stored.
CREATE TABLE relay_codes (
    tenant_id  uuid PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    code_hash  bytea NOT NULL,
    expires_at timestamptz NOT NULL
);

ALTER TABLE relay_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE relay_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY relay_codes_by_tenant ON relay_codes
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- +goose Down
DROP TABLE relay_codes;
DROP TABLE relays;
