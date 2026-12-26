// Package store reads and writes the control database.
//
// Tables with tenant data have forced Row-Level Security. Code reaches them only through
// InTenant, which sets besfort.tenant_id for one transaction.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound means no live row matched.
var ErrNotFound = errors.New("store: not found")

// Store wraps the pool.
type Store struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// New returns a Store on pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool, now: time.Now} }

// Connections is how many connections to the database there are at most.
func (s *Store) Connections() int { return int(s.pool.Config().MaxConns) }

// Ping checks the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// InTenant runs fn in a transaction that can see only one tenant's rows.
func (s *Store) InTenant(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('besfort.tenant_id', $1, true)", tenantID); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Tenant is one organization.
type Tenant struct {
	ID   string
	Name string
}

// Tenants returns every organization, oldest first.
func (s *Store) Tenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name FROM tenants ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Tenant])
}

// Identity is a person as their identity provider describes them.
type Identity struct {
	IdP         string // entra, google or dev
	IdPTenantID string // Entra directory id, Google hosted domain, or "dev"
	Subject     string // stable id inside that directory (Entra oid)
	Email       string
	Name        string
	TenantName  string // shown in the portal; the email domain until an admin renames it
	Guest       string // GuestYes or GuestNo, and empty when the provider does not say it
}

// Whether a person is a guest in the directory they sign in from.
const (
	GuestYes = "yes"
	GuestNo  = "no"
)

// NoName is what an organization is called until somebody signs in who can give it a name.
const NoName = "New organization"

// Roles. Admins connect the relay, pause AI access and decide about people. Viewers only look.
const (
	Admin  = "admin"
	Viewer = "viewer"
)

// ErrRemoved means that an admin took this person's access away.
var ErrRemoved = errors.New("store: this person was removed")

// ErrMaybeGuest means that this person would become the first admin, and Microsoft didn't say whether they are a guest.
var ErrMaybeGuest = errors.New("store: nobody knows whether the first person is a guest (the claim acct is missing)")

// User is a signed-in person.
type User struct {
	ID          string
	TenantID    string
	TenantName  string
	Email       string
	DisplayName string
	Role        string
	// What the organization signs in with. Only UserBySession fills these two.
	IdP, IdPTenantID string
	NoAdmin          bool // the organization never had an admin; also from UserBySession
}

// UpsertUser finds or creates the tenant and the user for a fresh sign-in.
// The first person from a directory who is not known to be a guest becomes its Admin, everybody
// else a Viewer. That happens once: when there is no admin any more, signing in makes nobody one.
// The organization gets the name that the first person brings who is not known to be a guest, because
// a guest brings the name of another one. Somebody who was removed gets ErrRemoved. When Microsoft doesn't say whether
// the first person is a guest, it is ErrMaybeGuest, and nothing is stored.
func (s *Store) UpsertUser(ctx context.Context, id Identity) (User, error) {
	var u User
	name := id.TenantName
	if id.Guest == GuestYes {
		name = NoName
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The update only returns the row. It must not touch a column of a key: that would lock out
		// everybody who writes a record for this organization, and one of them can have the lock below.
		err := tx.QueryRow(ctx, `
			INSERT INTO tenants (name, idp, idp_tenant_id) VALUES ($1, $2, $3)
			ON CONFLICT (idp, idp_tenant_id) DO UPDATE SET name = tenants.name
			RETURNING id, name`, name, id.IdP, id.IdPTenantID).Scan(&u.TenantID, &u.TenantName)
		if err != nil {
			return fmt.Errorf("tenant: %w", err)
		}
		if _, err := tx.Exec(ctx, "SELECT set_config('besfort.tenant_id', $1, true)", u.TenantID); err != nil {
			return err
		}
		// Queue first sign-ins of one tenant, so two people cannot both become Admin.
		if err := LockPeople(ctx, tx, u.TenantID); err != nil {
			return err
		}
		var first, onlyGuests bool
		if err := tx.QueryRow(ctx, "SELECT "+noAdmin+", NOT EXISTS (SELECT 1 FROM users WHERE guest <> 'yes') FROM tenants t WHERE t.id = $1", u.TenantID).Scan(&first, &onlyGuests); err != nil {
			return err
		}
		if first && id.IdP == "entra" && id.Guest == "" {
			return ErrMaybeGuest
		}
		first = first && id.Guest != GuestYes
		if onlyGuests && id.Guest != GuestYes && u.TenantName != name {
			u.TenantName = name
			if _, err := tx.Exec(ctx, "UPDATE tenants SET name = $2 WHERE id = $1", u.TenantID, name); err != nil {
				return err
			}
		}
		var removed bool
		err = tx.QueryRow(ctx, `
			INSERT INTO users (tenant_id, subject, email, display_name, guest, role)
			VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN 'admin' ELSE 'viewer' END)
			ON CONFLICT (tenant_id, subject) DO UPDATE
			   SET email = EXCLUDED.email, display_name = EXCLUDED.display_name, guest = EXCLUDED.guest, last_sign_in_at = now(),
			       role = CASE WHEN $6 THEN 'admin' ELSE users.role END
			RETURNING id, email, display_name, role, removed_at IS NOT NULL`,
			u.TenantID, id.Subject, id.Email, id.Name, id.Guest, first).Scan(&u.ID, &u.Email, &u.DisplayName, &u.Role, &removed)
		if err != nil {
			return err
		}
		if removed {
			return ErrRemoved
		}
		if first {
			_, err = tx.Exec(ctx, "UPDATE tenants SET first_admin = $2 WHERE id = $1", u.TenantID, u.ID)
		}
		return err
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// noAdmin says that the tenant t never had an admin. The second part is for an admin whom somebody
// made in the database itself.
const noAdmin = `(t.first_admin IS NULL AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin'))`

// LockPeople makes changes to the people of an organization wait for each other until tx ends.
func LockPeople(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantID)
	return err
}

// SessionTTL is how long a portal session lasts.
const SessionTTL = 8 * time.Hour

// CreateSession stores a new session and returns the cookie value. Only its hash is stored.
func (s *Store) CreateSession(ctx context.Context, u User) (string, time.Time, error) {
	token := randomToken()
	exp := s.now().Add(SessionTTL)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO sessions (token_hash, tenant_id, user_id, expires_at) VALUES ($1, $2, $3, $4)`,
		hash(token), u.TenantID, u.ID, exp)
	return token, exp, err
}

// UserBySession returns the user behind a live session cookie.
func (s *Store) UserBySession(ctx context.Context, token string) (User, error) {
	var tenantID, userID string
	err := s.pool.QueryRow(ctx, `
		SELECT tenant_id, user_id FROM sessions
		 WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2`,
		hash(token), s.now()).Scan(&tenantID, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	var u User
	err = s.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT u.id, u.tenant_id, t.name, u.email, u.display_name, u.role, t.idp, t.idp_tenant_id, `+noAdmin+`
			  FROM users u JOIN tenants t ON t.id = u.tenant_id
			 WHERE u.id = $1 AND u.removed_at IS NULL`, userID).Scan(&u.ID, &u.TenantID, &u.TenantName, &u.Email, &u.DisplayName, &u.Role, &u.IdP, &u.IdPTenantID, &u.NoAdmin)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// RevokeSession ends one session.
func (s *Store) RevokeSession(ctx context.Context, token string) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL`, hash(token))
	return err
}

// SignIn is one browser in which a person is signed in.
type SignIn struct {
	Since, Until time.Time
	This         bool // the one that asks
}

// SignIns returns where u is signed in now, the newest first. token is the cookie of the one that asks.
func (s *Store) SignIns(ctx context.Context, u User, token string) ([]SignIn, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT created_at, expires_at, token_hash = $3 FROM sessions
		 WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $4
		 ORDER BY created_at DESC, token_hash`, u.TenantID, u.ID, hash(token), s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SignIn])
}

// EndSignIns signs u out everywhere, except where the cookie is keep. Codes for a relay that u asked
// for end too, because nobody knows in which browser that was. It returns how many sign-ins ended.
func (s *Store) EndSignIns(ctx context.Context, u User, keep string) (ended int64, err error) {
	err = s.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		ended, _, err = EndSignIns(ctx, tx, u.TenantID, u.ID, keep)
		return err
	})
	return ended, err
}

// EndSignIns is the same in a transaction that InTenant began. An empty keep keeps none. It also returns
// how many codes ended. Neither number counts what had run out before.
func EndSignIns(ctx context.Context, tx pgx.Tx, tenantID, userID, keep string) (ended, codes int64, err error) {
	// First the sign-ins and then the codes: a code is only written while StillSignedIn holds the sign-in
	// that asked for it. So it is either there by now, or it is never written.
	err = tx.QueryRow(ctx, `
		WITH done AS (UPDATE sessions SET revoked_at = now()
		 WHERE tenant_id = $1 AND user_id = $2 AND token_hash <> $3 AND revoked_at IS NULL RETURNING expires_at)
		SELECT count(*) FILTER (WHERE expires_at > now()) FROM done`, tenantID, userID, hash(keep)).Scan(&ended)
	if err != nil {
		return 0, 0, err
	}
	err = tx.QueryRow(ctx, `
		WITH done AS (DELETE FROM relay_codes WHERE user_id = $1 RETURNING expires_at)
		SELECT count(*) FILTER (WHERE expires_at > now()) FROM done`, userID).Scan(&codes)
	return ended, codes, err
}

// StillSignedIn returns ErrNotFound when the sign-in of u with this cookie has ended. Otherwise nobody
// can end it until tx ends. Only one asks at a time: with a shared lock, a browser that asks all the time
// could keep the one who ends its sign-in waiting forever.
func StillSignedIn(ctx context.Context, tx pgx.Tx, u User, token string) error {
	var is bool
	err := tx.QueryRow(ctx, `
		SELECT true FROM sessions WHERE token_hash = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL AND expires_at > now()
		   FOR NO KEY UPDATE`, hash(token), u.TenantID, u.ID).Scan(&is)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// DeleteOldSessions deletes the sessions that sign nobody in any more, and returns how many.
func (s *Store) DeleteOldSessions(ctx context.Context) (int64, error) {
	done, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= $1 OR revoked_at IS NOT NULL`, s.now())
	return done.RowsAffected(), err
}

// LoginState is a sign-in that has started at the identity provider.
type LoginState struct {
	Provider string
	Nonce    string
	Verifier string
	Next     string // where to go after signing in
}

// LoginTTL is how long a person has to finish signing in at the identity provider.
const LoginTTL = 10 * time.Minute

// SaveLoginState stores state for the callback and returns the state value.
func (s *Store) SaveLoginState(ctx context.Context, ls LoginState) (string, error) {
	state := randomToken()
	_, err := s.pool.Exec(ctx, `
		WITH gone AS (DELETE FROM login_states WHERE expires_at < now())
		INSERT INTO login_states (state_hash, provider, nonce, verifier, next, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		hash(state), ls.Provider, ls.Nonce, ls.Verifier, ls.Next, s.now().Add(LoginTTL))
	return state, err
}

// TakeLoginState returns and deletes a pending sign-in. It works once.
func (s *Store) TakeLoginState(ctx context.Context, state string) (LoginState, error) {
	var ls LoginState
	err := s.pool.QueryRow(ctx, `
		DELETE FROM login_states WHERE state_hash = $1 AND expires_at > $2
		RETURNING provider, nonce, verifier, next`, hash(state), s.now()).Scan(&ls.Provider, &ls.Nonce, &ls.Verifier, &ls.Next)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginState{}, ErrNotFound
	}
	return ls, err
}

// randomToken returns 256 random bits as text.
func randomToken() string {
	return rand.Text() + rand.Text()
}

func hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}
