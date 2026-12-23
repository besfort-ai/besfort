-- Changes by people in the audit trail.

-- +goose Up

-- Who asked for the code of a relay, for the record when the relay connects.
ALTER TABLE relay_codes ADD COLUMN user_id uuid REFERENCES users (id) ON DELETE CASCADE;

-- What a person changed, and to what. A record of a call has none of these. The hash leaves
-- empty ones out, so older records still check out.
ALTER TABLE audit_records
    ADD COLUMN change    text NOT NULL DEFAULT '',
    ADD COLUMN target_id text NOT NULL DEFAULT '',
    ADD COLUMN target    text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE audit_records
    DROP COLUMN change,
    DROP COLUMN target_id,
    DROP COLUMN target;
ALTER TABLE relay_codes DROP COLUMN user_id;
