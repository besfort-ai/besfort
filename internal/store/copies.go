package store

import (
	"context"
	"time"
)

// SayReady writes down that this copy of the app is ready and still runs. A copy starts with the
// number 0 and gets its own. replaced says that a newer copy is ready and gave a sign of life
// within alive.
func (s *Store) SayReady(ctx context.Context, number int64, alive time.Duration) (own int64, replaced bool, err error) {
	if number == 0 {
		// A copy that crashed leaves its row behind.
		if err := s.pool.QueryRow(ctx, `
			WITH gone AS (DELETE FROM app_copies WHERE seen_at < now() - interval '1 day')
			INSERT INTO app_copies DEFAULT VALUES RETURNING number`).Scan(&number); err != nil {
			return 0, false, err
		}
	}
	err = s.pool.QueryRow(ctx, `
		WITH me AS (INSERT INTO app_copies (number) VALUES ($1) ON CONFLICT (number) DO UPDATE SET seen_at = now())
		SELECT EXISTS (SELECT 1 FROM app_copies WHERE number > $1 AND seen_at > now() - $2::interval)`,
		number, alive).Scan(&replaced)
	return number, replaced, err
}

// SayGone takes back what SayReady wrote. An older copy that still runs gets the relays again.
func (s *Store) SayGone(ctx context.Context, number int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM app_copies WHERE number = $1`, number)
	return err
}
