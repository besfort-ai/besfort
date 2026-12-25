// Package findings keeps which findings of a review an admin accepted.
//
// A finding itself is never stored. It is known by its check and by the objects it is about, such as
// rules, each with a fingerprint of what the check looked at. So it is open again when a rule changes,
// when one is added or when it is more serious, and stays accepted when a rule goes away.
//
// The fingerprint alone decides, because the relay puts the check, the device and the object into it. The
// name beside it is for people.
//
// Every change becomes a record in the audit trail, in the same transaction.
package findings

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

// Limits of what is stored.
const (
	MaxReason  = 250 // characters, so that a record in the audit trail holds all of it
	MaxObjects = 1000
	MaxText    = 200 // characters of a name or an id

	// All organizations share the memory of the server, so none may store or load any number of them.
	MaxStored       = 1000 // for a device
	MaxStoredAbout  = 10_000
	MaxTogether     = 5000 // for an organization
	MaxTogetherWith = 50_000
	named           = 10 // objects by name in the list
)

// Why nothing was stored.
var (
	ErrNotAdmin = errors.New("findings: only an admin can do this")
	ErrNotFound = errors.New("findings: no such accepted finding")
	ErrInvalid  = errors.New("findings: not a finding, a reason or a day that can be stored")
	ErrFull     = errors.New("findings: too many are accepted for this device or this organization")
)

// Accepted is a finding that an admin accepted.
type Accepted struct {
	ID, Device, Check, Severity string
	Objects                     map[string]string // the fingerprint of each object
	Reason                      string
	Until                       *time.Time // the last day in UTC, nil without an end
	By                          string     // the name of the admin
	At                          time.Time

	prints map[string]bool // of the objects, see has
}

// Listed is an accepted finding with the names of its first objects only.
type Listed struct {
	ID, Check string
	About     []string
	More      int // objects that About leaves out
	Reason    string
	Until     *time.Time
	By        string
	At        time.Time
}

// severities begins with the most serious one.
var severities = []string{"high", "medium", "low", "info"}

// worse says whether a severity is higher than it was. An unknown one is, unless it is the same.
func worse(now, before string) bool {
	n, b := slices.Index(severities, now), slices.Index(severities, before)
	return now != before && (n < 0 || b < 0 || n < b)
}

var fingerprint = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Known says whether objects can be recognized the next time: every one has a fingerprint as a relay
// makes it. Another text in its place, such as a note that something was removed, could be the same for
// two states of a rule.
func Known(objects map[string]string) bool {
	for id, print := range objects {
		if !fits(id, MaxText) || !fingerprint.MatchString(print) {
			return false
		}
	}
	return len(objects) > 0 && len(objects) <= MaxObjects
}

// fits says whether s can be stored. The database knows no zero character.
func fits(s string, most int) bool {
	return s != "" && utf8.ValidString(s) && !strings.ContainsRune(s, 0) && utf8.RuneCountInString(s) <= most
}

// CanAccept says whether a finding can be stored with what the relay says about it.
func CanAccept(check, severity string, objects map[string]string) bool {
	return fits(check, MaxText) && fits(severity, MaxText) && Known(objects)
}

// Over says whether the last day has passed.
func Over(until *time.Time, now time.Time) bool {
	return until != nil && !now.Before(until.AddDate(0, 0, 1))
}

// has says whether one of the objects has this fingerprint. It is asked for every finding of a review, so the
// fingerprints are put together only once.
func (a *Accepted) has(print string) bool {
	if a.prints == nil {
		a.prints = make(map[string]bool, len(a.Objects))
		for _, p := range a.Objects {
			a.prints[p] = true
		}
	}
	return a.prints[print]
}

// Covers says whether a finding is the one that was accepted: every object it is about was there and
// looked the same, and it is not more serious.
func (a *Accepted) Covers(check, severity string, objects map[string]string) bool {
	return a.same(check, objects) && !worse(severity, a.Severity)
}

// Worse says whether a finding is the one that was accepted, but more serious now.
func (a *Accepted) Worse(check, severity string, objects map[string]string) bool {
	return a.same(check, objects) && worse(severity, a.Severity)
}

func (a *Accepted) same(check string, objects map[string]string) bool {
	if a.Check != check {
		return false
	}
	for _, print := range objects {
		if !a.has(print) {
			return false
		}
	}
	return len(objects) > 0
}

// About says whether a finding shares an object with the one that was accepted. An object that has changed
// has another fingerprint, so there the name says it.
func (a *Accepted) About(check string, objects map[string]string) bool {
	if a.Check != check {
		return false
	}
	for name, print := range objects {
		if a.Objects[name] != "" || a.has(print) {
			return true
		}
	}
	return false
}

// Findings reads and changes the accepted findings of organizations.
type Findings struct {
	store *store.Store
	trail *audit.Log
}

// New returns the accepted findings in s. Changes are recorded in trail.
func New(s *store.Store, trail *audit.Log) *Findings { return &Findings{s, trail} }

// List returns the accepted findings of a device, the newest first.
func (f *Findings) List(ctx context.Context, tenantID, device string) ([]Listed, error) {
	return read[Listed](ctx, f, tenantID, `
		SELECT id, check_id, ARRAY(SELECT o FROM jsonb_object_keys(objects) o ORDER BY length(o), o LIMIT $2),
		       greatest(0, (SELECT count(*) FROM jsonb_object_keys(objects)) - $2), reason, until, user_name, accepted_at
		  FROM accepted_findings WHERE device = $1 ORDER BY accepted_at DESC, id`, device, named)
}

// About returns those of some checks that have one of these objects, by its name or its fingerprint, the newest first.
func (f *Findings) About(ctx context.Context, tenantID, device string, checks, names, prints []string) ([]Accepted, error) {
	return read[Accepted](ctx, f, tenantID, `
		SELECT id, device, check_id, severity, objects, reason, until, user_name, accepted_at
		  FROM accepted_findings WHERE device = $1 AND check_id = ANY($2)
		   AND (objects ?| $3 OR EXISTS (SELECT FROM jsonb_each_text(objects) o WHERE o.value = ANY($4))) ORDER BY accepted_at DESC, id`, device, checks, names, prints)
}

// Kept is how many findings are accepted for a device.
type Kept struct {
	Device string
	Number int
}

// Without returns up to most of the devices with accepted findings that are not in known, by their names.
func (f *Findings) Without(ctx context.Context, tenantID string, known []string, most int) ([]Kept, error) {
	return read[Kept](ctx, f, tenantID, `
		SELECT device, count(*) FROM accepted_findings
		 WHERE device <> ALL(coalesce($1::text[], '{}')) GROUP BY device ORDER BY device LIMIT $2`, known, most)
}

func read[T any](ctx context.Context, f *Findings, tenantID, query string, args ...any) (all []T, err error) {
	err = f.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		all, err = pgx.CollectRows(rows, pgx.RowToStructByPos[T])
		return err
	})
	return all, err
}

func (a Accepted) valid(now time.Time) bool {
	return fits(a.Device, MaxText) && fits(a.Reason, MaxReason) && CanAccept(a.Check, a.Severity, a.Objects) && !Over(a.Until, now)
}

// target says in a record which finding it was: the check, the device, and as many of its objects as fit.
func (a Accepted) target() string {
	const most = 280 // of the 300 characters that a record holds, the rest is for the number of the others
	ids := slices.SortedFunc(maps.Keys(a.Objects), func(x, y string) int { return cmp.Or(cmp.Compare(len(x), len(y)), cmp.Compare(x, y)) })
	s, room := a.Check+" on "+a.Device, 0
	room = most - utf8.RuneCountInString(s)
	for i, id := range ids {
		if room -= utf8.RuneCountInString(id) + 2; room < 0 {
			return s + " and " + strconv.Itoa(len(ids)-i) + " more"
		}
		if i == 0 {
			s += ": " + id
		} else {
			s += ", " + id
		}
	}
	return s
}

// Accept stores a. It takes the place of what was accepted before for the same check and no other objects.
func (f *Findings) Accept(ctx context.Context, by store.User, a Accepted) error {
	if !a.valid(time.Now()) {
		return ErrInvalid
	}
	names, prints := slices.Collect(maps.Keys(a.Objects)), slices.Collect(maps.Values(a.Objects))
	return f.change(ctx, by, func(tx pgx.Tx) (*audit.Change, error) {
		if _, err := tx.Exec(ctx, `DELETE FROM accepted_findings WHERE device = $1 AND check_id = $2
			AND NOT EXISTS (SELECT FROM jsonb_each_text(objects) o WHERE o.key <> ALL($3) AND o.value <> ALL($4))`, a.Device, a.Check, names, prints); err != nil {
			return nil, err
		}
		var stored, about, together, with int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE device = $1), coalesce(sum(n) FILTER (WHERE device = $1), 0), count(*), coalesce(sum(n), 0)
			  FROM accepted_findings, LATERAL (SELECT count(*) n FROM jsonb_object_keys(objects)) o`, a.Device).Scan(&stored, &about, &together, &with); err != nil {
			return nil, err
		}
		if stored >= MaxStored || together >= MaxTogether || about+len(a.Objects) > MaxStoredAbout || with+len(a.Objects) > MaxTogetherWith {
			return nil, ErrFull
		}
		var id string
		err := tx.QueryRow(ctx, `
			INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, until, user_name)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`, by.TenantID, a.Device, a.Check, a.Severity, a.Objects, a.Reason, a.Until, by.DisplayName).Scan(&id)
		to := "accepted without an end"
		if a.Until != nil {
			to = "accepted until " + a.Until.Format("2 January 2006")
		}
		return &audit.Change{What: audit.FindingAccepted, TargetID: id, Target: a.target(), To: to + ". Reason: " + a.Reason}, err
	})
}

// TakeBack removes an accepted finding, so the next review shows it as open again.
func (f *Findings) TakeBack(ctx context.Context, by store.User, id string) error {
	if known, err := uuid.Parse(id); err != nil || known.String() != id {
		return ErrNotFound
	}
	return f.change(ctx, by, func(tx pgx.Tx) (*audit.Change, error) {
		var a Accepted
		err := tx.QueryRow(ctx, `DELETE FROM accepted_findings WHERE id = $1 RETURNING check_id, device, objects`, id).Scan(&a.Check, &a.Device, &a.Objects)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return &audit.Change{What: audit.FindingOpen, TargetID: id, Target: a.target()}, err
	})
}

// TakeBackAll removes all accepted findings of a device in one step, and records it once with their number.
func (f *Findings) TakeBackAll(ctx context.Context, by store.User, device string) error {
	return f.change(ctx, by, func(tx pgx.Tx) (*audit.Change, error) {
		done, err := tx.Exec(ctx, `DELETE FROM accepted_findings WHERE device = $1`, device)
		if err == nil && done.RowsAffected() == 0 {
			err = ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		return &audit.Change{What: audit.FindingOpen, Target: "all accepted findings of " + device + ": " + strconv.FormatInt(done.RowsAffected(), 10)}, nil
	})
}

// change runs do when by is an admin at this moment, one change of an organization at a time.
func (f *Findings) change(ctx context.Context, by store.User, do func(tx pgx.Tx) (*audit.Change, error)) error {
	return f.store.InTenant(ctx, by.TenantID, func(tx pgx.Tx) error {
		if err := store.LockPeople(ctx, tx, by.TenantID); err != nil {
			return err
		}
		var admin bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND role = $2 AND removed_at IS NULL)`, by.ID, store.Admin).Scan(&admin); err != nil {
			return err
		}
		if !admin {
			return ErrNotAdmin
		}
		c, err := do(tx)
		if err != nil {
			return err
		}
		c.UserID, c.User, c.Role = by.ID, by.DisplayName, store.Admin
		return f.trail.AppendChange(ctx, tx, by.TenantID, *c)
	})
}
