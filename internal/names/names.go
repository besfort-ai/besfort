// Package names keeps what people call a device, beside its name on the relay.
package names

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

const (
	MaxName = 60  // characters
	MaxNote = 200 // characters
	// MaxStored is how many devices of an organization can have a name. It is more than a relay can have, so there is
	// always one without a device that can make room.
	MaxStored = 1000

	maxDevice = 200 // characters, as in the relay
)

// ErrInvalid means that a name or a note is too long or has characters that nobody can see.
var ErrInvalid = errors.New("names: not a valid name or note")

// Name is what people call a device. One of Name and Note can be empty.
type Name struct {
	Device string // its name on the relay
	Name   string
	Note   string
}

// Names reads and changes the names of devices.
type Names struct {
	store *store.Store
	trail *audit.Log
}

// New returns the names in s. Changes are recorded in trail.
func New(s *store.Store, trail *audit.Log) *Names { return &Names{s, trail} }

// All returns the names of an organization, by the name on the relay.
func (n *Names) All(ctx context.Context, tenantID string) (map[string]Name, error) {
	all := map[string]Name{}
	err := n.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT device, name, note FROM device_names`)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Name])
		for _, one := range list {
			all[one.Device] = one
		}
		return err
	})
	return all, err
}

// Set stores what a device is called now. With no name and no note, nothing is stored about it any more. known are
// the devices that the relay has. Those that it doesn't have make room when there are too many.
func (n *Names) Set(ctx context.Context, by store.User, to Name, known []string) error {
	to.Name, to.Note = Clean(to.Name), Clean(to.Note)
	if to.Device == "" || !fits(to.Device, maxDevice) || !fits(to.Name, MaxName) || !fits(to.Note, MaxNote) {
		return ErrInvalid
	}
	return n.trail.ByAdmin(ctx, n.store, by, func(tx pgx.Tx) (*audit.Change, error) {
		was := Name{Device: to.Device}
		err := tx.QueryRow(ctx, `SELECT name, note FROM device_names WHERE device = $1`, to.Device).Scan(&was.Name, &was.Note)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if was == to {
			return nil, nil
		}
		if to.Name == "" && to.Note == "" {
			_, err = tx.Exec(ctx, `DELETE FROM device_names WHERE device = $1`, to.Device)
		} else {
			if _, err := tx.Exec(ctx, `
				DELETE FROM device_names WHERE device IN (
					SELECT device FROM device_names WHERE device <> $1 AND device <> ALL(coalesce($2::text[], '{}'))
					 ORDER BY changed_at, device
					 LIMIT greatest(0, (SELECT count(*) FROM device_names WHERE device <> $1) + 1 - $3))`, to.Device, known, MaxStored); err != nil {
				return nil, err
			}
			_, err = tx.Exec(ctx, `
				INSERT INTO device_names (tenant_id, device, name, note) VALUES ($1, $2, $3, $4)
				ON CONFLICT (tenant_id, device) DO UPDATE SET name = excluded.name, note = excluded.note, changed_at = now()`, by.TenantID, to.Device, to.Name, to.Note)
		}
		return &audit.Change{What: audit.DeviceNamed, Target: to.Device, From: was.words(""), To: to.words(was.Note)}, err
	})
}

// words says for a record what a device is called. A note can hold anything, so the record only says that there is one.
func (n Name) words(before string) string {
	s := "no name"
	if n.Name != "" {
		s = `"` + n.Name + `"`
	}
	switch {
	case n.Note == "":
	case before != "" && n.Note != before:
		s += ", with another note"
	default:
		s += ", with a note"
	}
	return s
}

// Clean is a name or a note as it is stored. Many emoji end with a character that only asks for their colors. It goes
// without a word, because nobody sees it.
func Clean(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\ufe0f", "")), " ")
}

func fits(s string, most int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= most && !strings.ContainsFunc(s, unseen)
}

// unseen reports whether a character is one that nobody sees or that turns the text around, as the relay does for the
// names of its devices. With it, one device could look like another one.
func unseen(r rune) bool {
	return !unicode.IsPrint(r) || r == utf8.RuneError || r == '\u2800' || // the last one is an empty Braille pattern
		unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}
