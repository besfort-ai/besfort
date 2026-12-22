-- The page a person wanted to open before signing in.

-- +goose Up
ALTER TABLE login_states ADD COLUMN next text NOT NULL DEFAULT '/';

-- +goose Down
ALTER TABLE login_states DROP COLUMN next;
