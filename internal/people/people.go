// Package people decides who may use Besfort in an organization, and in which role.
//
// Every change becomes a record in the audit trail, in the same transaction. Without the record
// there is no change.
package people

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

// Why a change was refused.
var (
	ErrNotAdmin  = errors.New("people: only an admin can do this")
	ErrLastAdmin = errors.New("people: an organization needs an admin")
	ErrNoPerson  = errors.New("people: no such person")
)

// Person is somebody who signed in at least once.
type Person struct {
	ID, Name, Email, Role string
	LastSignIn            time.Time
	Removed               bool
	Guest                 string // store.GuestYes, store.GuestNo or empty
	First                 bool   // became the admin by signing in first
}

// People reads and changes the people of organizations.
type People struct {
	store *store.Store
	trail *audit.Log
}

// New returns the people in s. Changes are recorded in trail.
func New(s *store.Store, trail *audit.Log) *People { return &People{s, trail} }

// List returns everybody of an organization, by name. Those who were removed come last.
func (p *People) List(ctx context.Context, tenantID string) (all []Person, err error) {
	err = p.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT u.id, display_name, email, role, last_sign_in_at, removed_at IS NOT NULL, guest, u.id IS NOT DISTINCT FROM t.first_admin
			  FROM users u JOIN tenants t ON t.id = u.tenant_id
			 ORDER BY removed_at IS NOT NULL, lower(display_name), u.id`)
		if err != nil {
			return err
		}
		all, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Person])
		return err
	})
	return all, err
}

// SetRole makes a person an admin or a viewer.
func (p *People) SetRole(ctx context.Context, by store.User, id, role string) error {
	if role != store.Admin && role != store.Viewer {
		return errors.New("people: no such role")
	}
	return p.change(ctx, by, id, setRole(ctx, role))
}

// MakeAdmin makes a person an admin for somebody who has access to the server itself, for example when
// the only admin is gone. No page may call it: nobody checks here who asks.
func (p *People) MakeAdmin(ctx context.Context, tenantID, id string) error {
	return p.apply(ctx, tenantID, id, func(pgx.Tx) (audit.Change, error) {
		return audit.Change{UserID: "server", User: "Command on the server"}, nil
	}, setRole(ctx, store.Admin))
}

func setRole(ctx context.Context, role string) func(tx pgx.Tx, who Person) (*audit.Change, error) {
	return func(tx pgx.Tx, who Person) (*audit.Change, error) {
		if who.Removed {
			return nil, ErrNoPerson
		}
		if who.Role == role {
			return nil, nil
		}
		_, err := tx.Exec(ctx, `UPDATE users SET role = $2 WHERE id = $1`, who.ID, role)
		if err == nil && role != store.Admin {
			_, err = tx.Exec(ctx, `DELETE FROM relay_codes WHERE user_id = $1`, who.ID)
		}
		return &audit.Change{What: audit.RoleChanged, From: who.Role, To: role}, err
	}
}

// Remove ends the access of a person, all their sessions and the access of their AI clients. They
// cannot sign in again until an admin lets them. Stop the calls of their AI clients after it.
func (p *People) Remove(ctx context.Context, by store.User, id string) error {
	return p.change(ctx, by, id, func(tx pgx.Tx, who Person) (*audit.Change, error) {
		if who.Removed {
			return nil, nil
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET removed_at = now() WHERE id = $1`, id); err != nil {
			return nil, err
		}
		return &audit.Change{What: audit.PersonRemoved}, endAccess(ctx, tx, id)
	})
}

// SignOut ends the sign-ins of a person in every browser. They can sign in again at once, and their AI
// clients stay connected.
func (p *People) SignOut(ctx context.Context, by store.User, id string) error {
	return p.change(ctx, by, id, func(tx pgx.Tx, who Person) (*audit.Change, error) {
		if who.Removed {
			return nil, ErrNoPerson
		}
		ended, codes, err := store.EndSignIns(ctx, tx, by.TenantID, id, "")
		if ended+codes == 0 || err != nil {
			return nil, err
		}
		return &audit.Change{What: audit.SignedOut}, nil
	})
}

func endAccess(ctx context.Context, tx pgx.Tx, id string) error {
	for _, table := range []string{"sessions", "ai_connections", "relay_codes"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE user_id = $1`, id); err != nil {
			return err
		}
	}
	return nil
}

// Restore lets a removed person sign in again, as a viewer.
func (p *People) Restore(ctx context.Context, by store.User, id string) error {
	return p.change(ctx, by, id, func(tx pgx.Tx, who Person) (*audit.Change, error) {
		if !who.Removed {
			return nil, nil
		}
		// What was written at the moment of the removal gave no access so far, and must not now.
		if err := endAccess(ctx, tx, id); err != nil {
			return nil, err
		}
		_, err := tx.Exec(ctx, `UPDATE users SET removed_at = NULL, role = $2 WHERE id = $1`, id, store.Viewer)
		return &audit.Change{What: audit.PersonRestored}, err
	})
}

// change runs do for the person id, when by is an admin. do returns nil when there is nothing to change.
func (p *People) change(ctx context.Context, by store.User, id string, do func(tx pgx.Tx, who Person) (*audit.Change, error)) error {
	return p.apply(ctx, by.TenantID, id, func(tx pgx.Tx) (audit.Change, error) {
		// What by says can be old. Another admin may have removed them a moment ago.
		var admin bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND role = $2 AND removed_at IS NULL)`,
			by.ID, store.Admin).Scan(&admin); err != nil {
			return audit.Change{}, err
		}
		if !admin {
			return audit.Change{}, ErrNotAdmin
		}
		return audit.Change{UserID: by.ID, User: by.DisplayName, Role: store.Admin}, nil
	}, do)
}

// apply runs do for the person id. by says who does it, or why they may not.
func (p *People) apply(ctx context.Context, tenantID, id string, by func(tx pgx.Tx) (audit.Change, error), do func(tx pgx.Tx, who Person) (*audit.Change, error)) error {
	return p.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// One change at a time, so that two admins cannot remove each other at the same moment.
		if err := store.LockPeople(ctx, tx, tenantID); err != nil {
			return err
		}
		did, err := by(tx)
		if err != nil {
			return err
		}
		who := Person{ID: id}
		err = tx.QueryRow(ctx, `SELECT display_name, email, role, removed_at IS NOT NULL FROM users WHERE id::text = $1`, id).
			Scan(&who.Name, &who.Email, &who.Role, &who.Removed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoPerson
		}
		if err != nil {
			return err
		}
		c, err := do(tx, who)
		if c == nil || err != nil {
			return err
		}
		var left bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE role = $1 AND removed_at IS NULL)`, store.Admin).Scan(&left); err != nil {
			return err
		}
		if !left {
			return ErrLastAdmin
		}
		c.UserID, c.User, c.Role = did.UserID, did.User, did.Role
		c.TargetID, c.Of = id, who.Name
		return p.trail.AppendChange(ctx, tx, tenantID, *c)
	})
}
