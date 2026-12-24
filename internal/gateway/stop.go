// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

// Store reaches the data of one organization. *store.Store implements it.
type Store interface {
	InTenant(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error
}

// Pause says who paused all AI access of an organization, and when.
type Pause struct {
	By string
	At time.Time
}

// running is a call on its way.
type running struct {
	who     Caller
	request string // the client's id for it, in JSON
	cancel  context.CancelCauseFunc
}

// stopped is why a call was stopped, for the people who ask.
type stopped string

func (s stopped) Error() string { return string(s) }

const (
	stoppedByClient     stopped = "the AI client stopped the call"
	stoppedByPause      stopped = "all AI access of your organization is paused: an admin can resume it in Besfort"
	stoppedByRelay      stopped = "the relay was disconnected in Besfort: an admin can connect one again on the page \"Relay\""
	stoppedByConnection stopped = "the access of this AI client has ended: connect it to Besfort again"
	stoppedByPerson     stopped = "this person was removed in Besfort: an admin can let them in again"
)

// Paused returns the pause of an organization, or nil.
func (g *Gateway) Paused(ctx context.Context, tenantID string) (*Pause, error) {
	var p Pause
	err := g.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT user_name, paused_at FROM ai_pauses`).Scan(&p.By, &p.At)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// Pause refuses all calls of an organization from now on and stops the running ones.
func (g *Gateway) Pause(ctx context.Context, by store.User) error {
	err := g.store.InTenant(ctx, by.TenantID, func(tx pgx.Tx) error {
		done, err := tx.Exec(ctx, `INSERT INTO ai_pauses (tenant_id, user_name) VALUES ($1, $2) ON CONFLICT DO NOTHING`, by.TenantID, by.DisplayName)
		return g.record(ctx, tx, by, audit.Paused, done, err)
	})
	if err != nil {
		return err
	}
	// A call is in the list of running ones before it looks for a pause. So it either saw this
	// one or is stopped here.
	g.stop(stoppedByPause, func(r *running) bool { return r.who.TenantID == by.TenantID })
	return nil
}

// record writes down that a pause began or ended, unless it had already.
func (g *Gateway) record(ctx context.Context, tx pgx.Tx, by store.User, what string, done pgconn.CommandTag, err error) error {
	if err != nil || done.RowsAffected() == 0 {
		return err
	}
	return g.trail.AppendChange(ctx, tx, by.TenantID, audit.Change{UserID: by.ID, User: by.DisplayName, Role: by.Role, What: what})
}

// Resume ends a pause.
func (g *Gateway) Resume(ctx context.Context, by store.User) error {
	return g.store.InTenant(ctx, by.TenantID, func(tx pgx.Tx) error {
		done, err := tx.Exec(ctx, `DELETE FROM ai_pauses`)
		return g.record(ctx, tx, by, audit.Resumed, done, err)
	})
}

// StopRelay stops the running calls of an organization. Call it before the relay is disconnected.
func (g *Gateway) StopRelay(tenantID string) {
	g.stop(stoppedByRelay, func(r *running) bool { return r.who.TenantID == tenantID })
}

// StopConnection stops the running calls of one AI client. Call it after its access is gone.
func (g *Gateway) StopConnection(tenantID, connectionID string) {
	g.stop(stoppedByConnection, func(r *running) bool {
		return r.who.TenantID == tenantID && r.who.ConnectionID == connectionID
	})
}

// StopPerson stops the running calls of one person. Call it after their access is gone.
func (g *Gateway) StopPerson(tenantID, personID string) {
	g.stop(stoppedByPerson, func(r *running) bool { return r.who.TenantID == tenantID && r.who.PersonID == personID })
}

func (g *Gateway) stop(why stopped, which func(*running) bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for r := range g.running {
		if which(r) {
			r.cancel(why)
		}
	}
}

// stopRequest stops the call that a client gave up with a message. Two windows of a client can
// use the same id at the same time. Then nobody can tell which one is meant, and both go on.
func (g *Gateway) stopRequest(who Caller, request string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var found *running
	for r := range g.running {
		if r.who.TenantID == who.TenantID && r.who.ConnectionID == who.ConnectionID && r.request == request {
			if found != nil {
				return
			}
			found = r
		}
	}
	if found != nil {
		found.cancel(stoppedByClient)
	}
}

// start puts a call into the list of running ones. Call end when it is over.
func (g *Gateway) start(ctx context.Context, who Caller, request string) (call context.Context, end func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	r := &running{who: who, request: request, cancel: cancel}
	g.mu.Lock()
	g.running[r] = struct{}{}
	g.mu.Unlock()
	return ctx, func() {
		g.mu.Lock()
		delete(g.running, r)
		g.mu.Unlock()
		cancel(nil)
	}
}

// message is the part of an MCP message that says which call it is about.
type message struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		RequestID json.RawMessage `json:"requestId"`
	} `json:"params"`
}
