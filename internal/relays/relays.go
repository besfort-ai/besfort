// Package relays connects the relay of each organization.
//
// A code and the id of a relay both start with the id of their organization. So the server
// knows whose rows to look at before it knows who is there, and Row-Level Security holds for
// these lookups as well. The id is no secret: what counts is the rest of the code, or the
// signature of the relay.
package relays

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/store"
)

// CodeTTL is how long a code works.
const CodeTTL = 10 * time.Minute

const (
	seenEvery = 30 * time.Second // how often an open connection is written down
	seenFor   = 3 * seenEvery    // without news for this long, a relay is not connected
	wrongCode = time.Second      // how long the answer to a wrong code takes
	dbLimit   = 15 * time.Second
)

// Relay is what the pages show about an organization's relay.
type Relay struct {
	Name      string
	Version   string
	Connected bool
	LastSeen  time.Time // zero when it was never connected
}

// Status is what an organization has: a relay, an open code, both or nothing.
type Status struct {
	Relay     *Relay
	CodeUntil time.Time // zero without an open code
}

// Open is a relay that is connected to this server right now.
type Open struct {
	Name string
	*link.Conn
}

// Hub holds the open connections of this server.
type Hub struct {
	store *store.Store
	log   *slog.Logger
	done  context.Context
	link  http.Handler
	every time.Duration // seenEvery, shorter in a test

	mu      sync.Mutex
	open    map[string]*Open // by organization
	running sync.WaitGroup   // the calls of connected; grows only under mu and before done
}

// New returns a Hub for the server at address. Every connection ends with done.
func New(done context.Context, s *store.Store, address string, log *slog.Logger) (*Hub, error) {
	h := &Hub{store: s, log: log, done: done, every: seenEvery, open: map[string]*Open{}}
	var err error
	h.link, err = (&link.Server{Address: address, Directory: h, Connected: h.connected, Log: log}).Handler()
	return h, err
}

// Wait waits until the end of every connection is written down, or ctx ends. Call it after done
// ended and before the database is closed. Without it, the pages could call a relay connected
// that is not.
func (h *Hub) Wait(ctx context.Context) error {
	h.mu.Lock()   // a connection is either counted now or sees that done ended
	h.mu.Unlock() //nolint:staticcheck // nothing to do in between
	all := make(chan struct{})
	go func() { h.running.Wait(); close(all) }()
	select {
	case <-all:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ServeHTTP answers relays at link.EnrollPath and link.LinkPath.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.link.ServeHTTP(w, r) }

// NewCode returns a one-time code for an organization. The one before stops working.
func (h *Hub) NewCode(ctx context.Context, tenantID string) (string, error) {
	code := tenantID + "." + rand.Text()
	return code, h.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO relay_codes (tenant_id, code_hash, expires_at) VALUES ($1, $2, now() + $3)
			ON CONFLICT (tenant_id) DO UPDATE SET code_hash = EXCLUDED.code_hash, expires_at = EXCLUDED.expires_at`,
			tenantID, hash(code), CodeTTL)
		return err
	})
}

// Status returns what an organization has.
func (h *Hub) Status(ctx context.Context, tenantID string) (Status, error) {
	var s Status
	err := h.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var r Relay
		var seen *time.Time
		err := tx.QueryRow(ctx, `
			SELECT name, version, last_seen_at, connection IS NOT NULL AND last_seen_at > now() - $1::interval FROM relays`,
			seenFor).Scan(&r.Name, &r.Version, &seen, &r.Connected)
		if err == nil {
			s.Relay = &r
			if seen != nil {
				r.LastSeen = *seen
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT expires_at FROM relay_codes WHERE expires_at > now()`).Scan(&s.CodeUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return s, err
}

// Disconnect forgets the relay of an organization and its open code, and ends the connection.
func (h *Hub) Disconnect(ctx context.Context, tenantID string) error {
	err := h.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM relay_codes`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM relays`)
		return err
	})
	if err == nil {
		h.end(tenantID)
	}
	return err
}

// Enroll implements link.Directory. The new relay takes the place of the one before.
func (h *Hub) Enroll(ctx context.Context, code string, key ed25519.PublicKey, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dbLimit)
	defer cancel()
	tenantID, _, ok := split(code)
	var id string
	err := link.ErrBadCode
	if ok {
		err = h.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
			// Of two calls with the same code, the second waits here and then finds nothing.
			used, err := tx.Exec(ctx, `DELETE FROM relay_codes WHERE code_hash = $1 AND expires_at > now()`, hash(code))
			if err != nil {
				return err
			}
			if used.RowsAffected() == 0 {
				return link.ErrBadCode
			}
			return tx.QueryRow(ctx, `
				INSERT INTO relays (tenant_id, public_key, name) VALUES ($1, $2, $3)
				ON CONFLICT (tenant_id) DO UPDATE
				   SET id = EXCLUDED.id, public_key = EXCLUDED.public_key, name = EXCLUDED.name, version = '',
				       created_at = now(), last_seen_at = NULL, connection = NULL
				RETURNING id`, tenantID, []byte(key), name).Scan(&id)
		})
	}
	if errors.Is(err, link.ErrBadCode) {
		// A code has 130 random bits, so nobody guesses one. The pause slows down who tries one
		// after the other. It does not limit many tries at the same time.
		select {
		case <-time.After(wrongCode):
		case <-ctx.Done():
		}
	}
	if err != nil {
		return "", err
	}
	h.end(tenantID) // the relay before this one
	h.log.InfoContext(ctx, "a relay was added", "tenant", tenantID, "relay", id)
	return tenantID + "." + id, nil
}

// Key implements link.Directory.
func (h *Hub) Key(ctx context.Context, relay string) (ed25519.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, dbLimit)
	defer cancel()
	tenantID, id, ok := split(relay)
	if !ok {
		return nil, link.ErrUnknownRelay
	}
	var key []byte
	err := h.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT public_key FROM relays WHERE id::text = $1`, id).Scan(&key)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, link.ErrUnknownRelay
	}
	return key, err
}

// connected keeps a relay's connection until one side ends it.
func (h *Hub) connected(ctx context.Context, c *link.Conn) {
	tenantID, id, _ := split(c.Relay)
	var connection string // a relay that connects again must not be marked as gone by its old connection
	h.mu.Lock()
	if h.done.Err() != nil {
		h.mu.Unlock()
		return // the server stops
	}
	h.running.Add(1)
	defer h.running.Done()
	before := h.open[tenantID]
	h.open[tenantID] = &Open{Conn: c}
	h.mu.Unlock()
	if before != nil {
		before.Close()
	}
	defer func() {
		h.mu.Lock()
		if o := h.open[tenantID]; o != nil && o.Conn == c {
			delete(h.open, tenantID)
		}
		h.mu.Unlock()
		if connection == "" {
			return // it was never written down as connected
		}
		if err := h.write(tenantID, `UPDATE relays SET connection = NULL, last_seen_at = now()
			WHERE id = $1 AND connection = $2 RETURNING ''`, &connection, id, connection); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			h.log.WarnContext(ctx, "the end of a connection could not be written down", "tenant", tenantID, "err", err)
		}
		h.log.InfoContext(ctx, "a relay is gone", "tenant", tenantID, "relay", id)
	}()

	// It is in the list above before it is looked up here. So a relay that is disconnected on
	// the page right now is either closed there or not found here.
	if err := h.write(tenantID, `UPDATE relays SET connection = gen_random_uuid(), last_seen_at = now(), version = $2
		WHERE id = $1 RETURNING connection::text`, &connection, id, c.Version); err != nil {
		h.log.WarnContext(ctx, "a relay could not stay connected", "tenant", tenantID, "err", err)
		return
	}
	var name string
	if err := h.write(tenantID, `SELECT name FROM relays WHERE id = $1 AND connection = $2`, &name, id, connection); err != nil {
		h.log.WarnContext(ctx, "a relay could not stay connected", "tenant", tenantID, "err", err)
		return
	}
	h.mu.Lock()
	if o := h.open[tenantID]; o != nil && o.Conn == c {
		h.open[tenantID] = &Open{Name: name, Conn: c}
	}
	h.mu.Unlock()
	h.log.InfoContext(ctx, "a relay is connected", "tenant", tenantID, "relay", id, "version", c.Version, "tools", len(c.Tools))
	tick := time.NewTicker(h.every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.done.Done():
			return
		case <-tick.C:
		}
		err := h.write(tenantID, `UPDATE relays SET last_seen_at = now() WHERE id = $1 AND connection = $2
			RETURNING connection::text`, &connection, id, connection)
		if errors.Is(err, pgx.ErrNoRows) {
			return // disconnected or connected again through another copy of this server
		}
		if err != nil {
			h.log.WarnContext(ctx, "a connection could not be written down", "tenant", tenantID, "err", err)
		}
	}
}

// write runs one statement that returns one text.
func (h *Hub) write(tenantID, sql string, out *string, args ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), dbLimit)
	defer cancel()
	return h.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, sql, args...).Scan(out)
	})
}

// Open returns the relay of an organization, or nil when none is connected to this server.
func (h *Hub) Open(tenantID string) *Open {
	h.mu.Lock()
	defer h.mu.Unlock()
	if o := h.open[tenantID]; o != nil && o.Name != "" {
		return o
	}
	return nil // or it is still being looked up
}

// end closes the open connection of an organization, if there is one.
func (h *Hub) end(tenantID string) {
	h.mu.Lock()
	c := h.open[tenantID]
	h.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

var organization = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// split takes a code or the id of a relay apart.
func split(s string) (tenantID, rest string, ok bool) {
	tenantID, rest, ok = strings.Cut(s, ".")
	return tenantID, rest, ok && organization.MatchString(tenantID)
}

func hash(code string) []byte {
	h := sha256.Sum256([]byte(code))
	return h[:]
}
