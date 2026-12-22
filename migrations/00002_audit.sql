-- One record for every call an AI makes, chained per organization.
--
-- The triggers hold for the app's own role too: a record can be added at the end of the
-- chain, never changed, and deleted only by the clean-up after 7 days. The clean-up first
-- notes the number and hash of the last record it cuts, so the rest can still be checked.

-- +goose Up

-- Where each chain starts and ends. Appending locks this row, so there is one chain.
CREATE TABLE audit_chains (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    last_seq  bigint NOT NULL DEFAULT 0,
    last_hash text   NOT NULL DEFAULT repeat('0', 64),
    cut_seq   bigint NOT NULL DEFAULT 0,
    cut_hash  text   NOT NULL DEFAULT repeat('0', 64),
    CHECK (cut_seq BETWEEN 0 AND last_seq)
);

-- The hash covers every column, so internal/audit rebuilds it from them. A new column
-- must go into audit.Record as well.
CREATE TABLE audit_records (
    tenant_id     uuid        NOT NULL REFERENCES tenants (id),
    seq           bigint      NOT NULL,
    time          timestamptz NOT NULL,
    user_id       text        NOT NULL,
    user_name     text        NOT NULL,
    client        text        NOT NULL,
    relay         text        NOT NULL,
    device        text        NOT NULL,
    tool          text        NOT NULL,
    args          json, -- json, not jsonb: it keeps the text as it was hashed
    decision      text        NOT NULL CHECK (decision IN ('allowed', 'denied')),
    reason        text        NOT NULL,
    outcome       text        NOT NULL CHECK (outcome IN ('ok', 'error')),
    duration_ms   bigint      NOT NULL,
    result_bytes  bigint      NOT NULL,
    result_sha256 text        NOT NULL,
    prev_hash     text        NOT NULL,
    hash          text        NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);

ALTER TABLE audit_chains ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_chains FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_chains_by_tenant ON audit_chains
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

ALTER TABLE audit_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_records FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_records_by_tenant ON audit_records
    USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);

-- +goose StatementBegin
CREATE FUNCTION audit_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit: % on % is refused', lower(TG_OP), TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION audit_record_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE audit_chains SET last_seq = NEW.seq, last_hash = NEW.hash
     WHERE tenant_id = NEW.tenant_id AND last_seq = NEW.seq - 1 AND last_hash = NEW.prev_hash;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit: record % does not follow the end of the chain', NEW.seq
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION audit_record_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM audit_chains WHERE tenant_id = OLD.tenant_id AND cut_seq >= OLD.seq) THEN
        RAISE EXCEPTION 'audit: only the clean-up after 7 days deletes records'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION audit_chain_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.last_seq, NEW.last_hash, NEW.cut_seq, NEW.cut_hash) IS DISTINCT FROM (0::bigint, repeat('0', 64), 0::bigint, repeat('0', 64)) THEN
        RAISE EXCEPTION 'audit: a chain starts empty' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- A chain row changes in two ways: one record was added, or old records are cut.
-- +goose StatementBegin
CREATE FUNCTION audit_chain_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id = OLD.tenant_id
       AND (NEW.cut_seq, NEW.cut_hash) = (OLD.cut_seq, OLD.cut_hash)
       AND NEW.last_seq = OLD.last_seq + 1
       AND EXISTS (SELECT 1 FROM audit_records
                    WHERE tenant_id = NEW.tenant_id AND seq = NEW.last_seq
                      AND hash = NEW.last_hash AND prev_hash = OLD.last_hash) THEN
        RETURN NEW;
    END IF;
    IF NEW.tenant_id = OLD.tenant_id
       AND (NEW.last_seq, NEW.last_hash) = (OLD.last_seq, OLD.last_hash)
       AND NEW.cut_seq > OLD.cut_seq
       AND EXISTS (SELECT 1 FROM audit_records
                    WHERE tenant_id = NEW.tenant_id AND seq = NEW.cut_seq AND hash = NEW.cut_hash)
       AND NOT EXISTS (SELECT 1 FROM audit_records
                        WHERE tenant_id = NEW.tenant_id AND seq <= NEW.cut_seq
                          AND time >= now() - interval '7 days') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit: this change to a chain is refused' USING ERRCODE = 'insufficient_privilege';
END $$;
-- +goose StatementEnd

-- Without this a temporary table named like one of these tables would stand in for it
-- inside the triggers.
-- +goose StatementBegin
DO $$
DECLARE f text;
BEGIN
    FOREACH f IN ARRAY ARRAY['audit_refuse', 'audit_record_insert', 'audit_record_delete', 'audit_chain_insert', 'audit_chain_update'] LOOP
        EXECUTE format('ALTER FUNCTION %I() SET search_path = %I, pg_temp', f, current_schema());
    END LOOP;
END $$;
-- +goose StatementEnd

CREATE TRIGGER audit_insert AFTER INSERT ON audit_records FOR EACH ROW EXECUTE FUNCTION audit_record_insert();
CREATE TRIGGER audit_update BEFORE UPDATE ON audit_records FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_delete BEFORE DELETE ON audit_records FOR EACH ROW EXECUTE FUNCTION audit_record_delete();
CREATE TRIGGER audit_truncate BEFORE TRUNCATE ON audit_records FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();

CREATE TRIGGER audit_insert BEFORE INSERT ON audit_chains FOR EACH ROW EXECUTE FUNCTION audit_chain_insert();
CREATE TRIGGER audit_update BEFORE UPDATE ON audit_chains FOR EACH ROW EXECUTE FUNCTION audit_chain_update();
CREATE TRIGGER audit_delete BEFORE DELETE ON audit_chains FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_truncate BEFORE TRUNCATE ON audit_chains FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();

-- +goose Down
DROP TABLE audit_records;
DROP TABLE audit_chains;
DROP FUNCTION audit_refuse(), audit_record_insert(), audit_record_delete(), audit_chain_insert(), audit_chain_update();
