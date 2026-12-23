package oauth

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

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
}

// ErrNoConnection means that there is no such connection, or that it is not the person's to change.
var ErrNoConnection = errors.New("oauth: no such connection")

// ErrNoName means that the new name of a connection is empty.
var ErrNoName = errors.New("oauth: no name")

const ownerRole = "owner"

// Connections returns the connections that work, the newest first: an owner sees all of the
// organization, everyone else their own.
func (s *Server) Connections(ctx context.Context, u store.User) (list []Listed, err error) {
	err = s.db.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, c.client_name, c.client_id, p.id, p.display_name, p.email, c.connected_at, c.last_used_at
			  FROM ai_connections c JOIN users p ON p.id = c.user_id
			 WHERE c.connected_at IS NOT NULL AND c.resource = $4 AND ($1 OR c.user_id = $2)
			   AND EXISTS (SELECT 1 FROM ai_tokens t WHERE t.connection_id = c.id AND NOT t.used AND t.expires_at > $3)
			 ORDER BY c.connected_at DESC, c.id`, u.Role == ownerRole, u.ID, s.now(), s.resource)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (l Listed, err error) {
			var clientID string
			var lastUsed *time.Time
			err = row.Scan(&l.ID, &l.Name, &l.ClientName, &clientID, &l.UserID, &l.UserName, &l.UserEmail, &l.Since, &lastUsed)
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

// Remove ends a connection at once, with every token it has. An owner can remove any of the
// organization, everyone else their own. record writes it down, with the name of the connection and
// of the person it belonged to. Without the record the connection stays.
func (s *Server) Remove(ctx context.Context, u store.User, id string, record func(tx pgx.Tx, name, person string) error) error {
	err := s.change(ctx, u, id, `
		DELETE FROM ai_connections WHERE id = $1 AND (user_id = $2 OR $3)
		RETURNING name, (SELECT display_name FROM users WHERE users.id = user_id)`, record, u.ID, u.Role == ownerRole)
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
