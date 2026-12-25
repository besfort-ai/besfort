-- What people call a device.

-- +goose Up

-- device is the name on the relay, which stays the one that counts. An AI client gets nothing of this.
CREATE TABLE device_names (
    tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    device     text NOT NULL,
    name       text NOT NULL,
    note       text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device),
    CHECK (name <> '' OR note <> '')
);
ALTER TABLE device_names ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_names FORCE ROW LEVEL SECURITY;
CREATE POLICY device_names_by_tenant ON device_names
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- +goose Down
DROP TABLE device_names;
