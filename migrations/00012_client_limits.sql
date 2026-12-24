-- Lower limits for the calls of one AI client.

-- +goose Up

-- What an admin allows this AI client at most. NULL is the limit that every person has anyway,
-- which nobody can raise.
ALTER TABLE ai_connections
    ADD COLUMN calls_per_minute integer CHECK (calls_per_minute >= 1),
    ADD COLUMN calls_at_once    integer CHECK (calls_at_once >= 1);

-- +goose Down
ALTER TABLE ai_connections DROP COLUMN calls_per_minute, DROP COLUMN calls_at_once;
