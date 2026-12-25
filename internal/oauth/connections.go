package oauth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/store"
)

// Listed is a connection as the page of connected AI clients shows it.
type Listed struct {
	ID         string
	Name       string // the person chose it
	ClientName string // as the client calls itself
	ClientHost string // the website that describes the client
	UserID     string
	UserName   string
	UserEmail  string
	Since      time.Time
	LastUsed   time.Time // zero if never, to the minute
	Limits     Limits
	Devices    []string // the only ones it may read, or nil for every device
}

// Limits are what an admin allows one connection at most. 0 is no limit of its own: then only those of
// its person count.
type Limits struct{ PerMinute, AtOnce int }

// ErrNoConnection means that there is no such connection, or that it is not the person's to change.
var ErrNoConnection = errors.New("oauth: no such connection")

// ErrNoName means that the new name of a connection is empty.
var ErrNoName = errors.New("oauth: no name")

// Connections returns the connections that work, the newest first: an admin sees all of the
// organization, everyone else their own.
func (s *Server) Connections(ctx context.Context, u store.User) (list []Listed, err error) {
	err = s.db.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, c.client_name, c.client_id, p.id, p.display_name, p.email, c.connected_at, c.last_used_at,
			       coalesce(c.calls_per_minute, 0), coalesce(c.calls_at_once, 0), c.devices
			  FROM ai_connections c JOIN users p ON p.id = c.user_id
			 WHERE c.connected_at IS NOT NULL AND c.resource = $4 AND ($1 OR c.user_id = $2)
			   AND EXISTS (SELECT 1 FROM ai_tokens t WHERE t.connection_id = c.id AND NOT t.used AND t.expires_at > $3)
			 ORDER BY c.connected_at DESC, c.id`, u.Role == store.Admin, u.ID, s.now(), s.resource)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (l Listed, err error) {
			var clientID string
			var lastUsed *time.Time
			err = row.Scan(&l.ID, &l.Name, &l.ClientName, &clientID, &l.UserID, &l.UserName, &l.UserEmail, &l.Since, &lastUsed, &l.Limits.PerMinute, &l.Limits.AtOnce, &l.Devices)
			if lastUsed != nil {
				l.LastUsed = *lastUsed
			}
			if id, err := url.Parse(clientID); err == nil {
				l.ClientHost = id.Host
			}
			return l, err
		})
		return err
	})
	return list, err
}

// Rename gives a connection of the person another name.
func (s *Server) Rename(ctx context.Context, u store.User, id, name string) error {
	if name = plain(name); name == "" {
		return ErrNoName
	}
	return s.change(ctx, u, id, `UPDATE ai_connections SET name = $3 WHERE id = $1 AND user_id = $2 RETURNING name, ''`, nil, u.ID, name)
}

// ErrNotAdmin means that only an admin can do this.
var ErrNotAdmin = errors.New("oauth: not an admin")

// SetLimits sets the limits of any connection of the organization, for an admin. They count from the
// next call on, and the next connection of the same person and client starts with the limits that were
// saved last. record writes a change down, with the name of the connection, the person it belongs to
// and the limits before. When only those for the next connection change, onlyNext is true, and before
// has the ones that were for the next connection. Without the record nothing changes.
func (s *Server) SetLimits(ctx context.Context, u store.User, id string, to Limits, record func(tx pgx.Tx, name, person string, before Limits, onlyNext bool) error) error {
	if u.Role != store.Admin {
		return ErrNotAdmin
	}
	if known, err := uuid.Parse(id); err != nil || known.String() != id {
		return ErrNoConnection
	}
	return s.db.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		var name, person string
		var before Limits
		err := tx.QueryRow(ctx, `
			SELECT c.name, p.display_name, coalesce(c.calls_per_minute, 0), coalesce(c.calls_at_once, 0)
			  FROM ai_connections c JOIN users p ON p.id = c.user_id WHERE c.id = $1 FOR UPDATE OF c`, id).
			Scan(&name, &person, &before.PerMinute, &before.AtOnce)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoConnection
		}
		if err != nil {
			return err
		}
		// Another connection of the same client can have been set later, so these can be others.
		var next Limits
		err = tx.QueryRow(ctx, `
			SELECT coalesce(l.calls_per_minute, 0), coalesce(l.calls_at_once, 0)
			  FROM ai_client_limits l JOIN ai_connections c ON c.user_id = l.user_id AND c.client_id = l.client_id
			 WHERE c.id = $1 FOR UPDATE OF l`, id).Scan(&next.PerMinute, &next.AtOnce)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		onlyNext := before == to
		if onlyNext {
			before = next
		}
		if before == to {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE ai_connections SET calls_per_minute = NULLIF($2, 0), calls_at_once = NULLIF($3, 0) WHERE id = $1`,
			id, to.PerMinute, to.AtOnce); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO ai_client_limits (tenant_id, user_id, client_id, calls_per_minute, calls_at_once)
			SELECT tenant_id, user_id, client_id, calls_per_minute, calls_at_once FROM ai_connections WHERE id = $1
			ON CONFLICT (user_id, client_id) DO UPDATE SET calls_per_minute = excluded.calls_per_minute, calls_at_once = excluded.calls_at_once`, id); err != nil {
			return err
		}
		return record(tx, name, person, before, onlyNext)
	})
}

// ErrDevices means that a choice of devices is empty or too long.
var ErrDevices = errors.New("oauth: no devices, or too many")

// SetDevices says which devices a connection of the person may read, by name. Nil means every device.
// It counts from the next call on. record writes it down, with the name of the connection and what it
// could read before. Without the record nothing changes.
func (s *Server) SetDevices(ctx context.Context, u store.User, id string, devices []string, record func(tx pgx.Tx, name string, before []string) error) error {
	if !fits(devices) {
		return ErrDevices
	}
	if known, err := uuid.Parse(id); err != nil || known.String() != id {
		return ErrNoConnection
	}
	return s.db.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		var name string
		var before []string
		err := tx.QueryRow(ctx, `SELECT name, devices FROM ai_connections WHERE id = $1 AND user_id = $2 FOR UPDATE`, id, u.ID).Scan(&name, &before)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoConnection
		}
		if err != nil || slices.Equal(before, devices) && (before == nil) == (devices == nil) {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ai_connections SET devices = $2 WHERE id = $1`, id, devices); err != nil {
			return err
		}
		if err := rememberDevices(ctx, tx, id); err != nil {
			return err
		}
		return record(tx, name, before)
	})
}

// rememberDevices keeps the choice of this connection for the next one of the same person and client.
func rememberDevices(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO ai_client_limits (tenant_id, user_id, client_id, calls_per_minute, calls_at_once, devices)
		SELECT tenant_id, user_id, client_id, calls_per_minute, calls_at_once, devices FROM ai_connections WHERE id = $1
		ON CONFLICT (user_id, client_id) DO UPDATE SET devices = excluded.devices`, id)
	return err
}

// LastDevices returns the devices that the person chose last for the client that asks, or nil for every
// device.
func (s *Server) LastDevices(ctx context.Context, u store.User, req *Request) (devices []string, err error) {
	err = s.db.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT devices FROM ai_client_limits WHERE user_id = $1 AND client_id = $2`, u.ID, req.library.GetClient().GetID()).Scan(&devices)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return devices, err
}

func fits(devices []string) bool {
	return devices == nil || len(devices) > 0 && len(devices) <= link.MaxDevices
}

// Remove ends a connection at once, with every token it has. An admin can remove any of the
// organization, everyone else their own. record writes it down, with the name of the connection and
// of the person it belonged to. Without the record the connection stays.
func (s *Server) Remove(ctx context.Context, u store.User, id string, record func(tx pgx.Tx, name, person string) error) error {
	err := s.change(ctx, u, id, `
		DELETE FROM ai_connections WHERE id = $1 AND (user_id = $2 OR $3)
		RETURNING name, (SELECT display_name FROM users WHERE users.id = user_id)`, record, u.ID, u.Role == store.Admin)
	if err == nil && s.onEnd != nil {
		s.onEnd(u.TenantID, id)
	}
	return err
}

func (s *Server) change(ctx context.Context, u store.User, id, sql string, record func(tx pgx.Tx, name, person string) error, args ...any) error {
	if known, err := uuid.Parse(id); err != nil || known.String() != id { // PostgreSQL knows fewer ways to write one
		return ErrNoConnection
	}
	return s.db.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		var name, person string
		err := tx.QueryRow(ctx, sql, append([]any{id}, args...)...).Scan(&name, &person)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoConnection
		}
		if err != nil || record == nil {
			return err
		}
		return record(tx, name, person)
	})
}

// Address is what people give their AI client.
func (s *Server) Address() string { return s.resource }
