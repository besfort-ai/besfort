-- Which devices an AI client may read.

-- +goose Up

-- The names of the devices, as the relay reports them. NULL is every device, also one that is
-- added later. An empty list would be easy to mix up with that, so there is none.
ALTER TABLE ai_connections ADD COLUMN devices text[]
    CHECK (devices IS NULL OR cardinality(devices) BETWEEN 1 AND 500 AND array_position(devices, NULL) IS NULL);

-- What the person chose last for this client. The page shows it again when the client connects the next time.
ALTER TABLE ai_client_limits ADD COLUMN devices text[]
    CHECK (devices IS NULL OR cardinality(devices) BETWEEN 1 AND 500 AND array_position(devices, NULL) IS NULL);

-- +goose Down
ALTER TABLE ai_client_limits DROP COLUMN devices;
ALTER TABLE ai_connections DROP COLUMN devices;
