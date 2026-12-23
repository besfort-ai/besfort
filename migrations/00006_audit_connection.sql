-- More about a call: the connection of the AI client, the person's role at that moment, whether
-- the tool only reads, and the relay's version. A call can also be canceled.
--
-- Records from before have none of these. The hash leaves empty ones out, so they still check out.

-- +goose Up
ALTER TABLE audit_records
    ADD COLUMN connection_id text NOT NULL DEFAULT '',
    ADD COLUMN role          text NOT NULL DEFAULT '',
    ADD COLUMN access        text NOT NULL DEFAULT '',
    ADD COLUMN relay_version text NOT NULL DEFAULT '',
    DROP CONSTRAINT audit_records_outcome_check,
    ADD CONSTRAINT audit_records_outcome_check CHECK (outcome IN ('ok', 'error', 'canceled'));

-- +goose Down
ALTER TABLE audit_records
    DROP COLUMN connection_id,
    DROP COLUMN role,
    DROP COLUMN access,
    DROP COLUMN relay_version,
    DROP CONSTRAINT audit_records_outcome_check,
    ADD CONSTRAINT audit_records_outcome_check CHECK (outcome IN ('ok', 'error'));
