package audit

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/store"
)

// PageSize is how many records List returns at most.
const PageSize = 50

// maxChoices limits each list of Choices, so a page stays small.
const maxChoices = 200

// Filter says which records List returns. An empty field does not filter.
type Filter struct {
	UserID   string
	Client   string // the name of an AI client
	Device   string
	Tool     string
	Decision string    // of a call, so changes are left out
	Kind     string    // "calls" or "changes"
	Search   string    // part of a tool or device name, or of what people call the device today. Upper and lower case are the same
	Day      time.Time // any time of a day, in the time zone that the person means
	Before   int64     // only records with a smaller number, for the next page
}

// Choice is one value to filter by.
type Choice struct{ Value, Label string }

// Choices are the values that occur in the records.
type Choices struct {
	Users, Clients, Devices, Tools []Choice
	Cut                            bool // there are more values than fit
}

// recent is true for the records people can see. The clean-up runs every hour, so older ones
// can still be there for a while.
const recent = `tenant_id = $1 AND time >= now() - interval '7 days'`

// A time without end only gets there past the triggers. The check of the chain reports it.
const readColumns = `tenant_id::text, seq, CASE WHEN isfinite(time) THEN time ELSE 'epoch' END, user_id, user_name,
	client, relay, device, tool, args, decision, reason, outcome, duration_ms, result_bytes, result_sha256, prev_hash, hash,
	connection_id, role, access, relay_version, change, target_id, target, changed_from, changed_to`

func scanRecord(row pgx.CollectableRow) (r Record, err error) {
	err = row.Scan(&r.Organization, &r.Seq, &r.Time, &r.UserID, &r.User, &r.Client, &r.Relay, &r.Device, &r.Tool, &r.Args,
		&r.Decision, &r.Reason, &r.Outcome, &r.DurationMS, &r.ResultBytes, &r.ResultSHA256, &r.PrevHash, &r.Hash,
		&r.ConnectionID, &r.Role, &r.Access, &r.RelayVersion, &r.Change, &r.TargetID, &r.Target, &r.From, &r.To)
	r.Time = r.Time.UTC()
	return r, err
}

// begins returns the first moment of the day that is some days after t, in the time zone of t. Where the clock changes at
// midnight, a day can begin at 01:00, or have 00:30 twice.
func begins(t time.Time, days int) time.Time {
	at := time.Date(t.Year(), t.Month(), t.Day()+days, 0, 0, 0, 0, t.Location())
	want := time.Date(t.Year(), t.Month(), t.Day()+days, 12, 0, 0, 0, t.Location()).Day()
	from, to := at.ZoneBounds()
	if at.Day() != want { // there is no midnight, and this is the hour before
		return to
	}
	if !from.IsZero() { // with the clock of before the last change, midnight can have been there already
		_, now := at.Zone()
		_, before := from.Add(-time.Nanosecond).Zone()
		if first := at.Add(time.Duration(now-before) * time.Second); first.Before(from) {
			return first
		}
	}
	return at
}

// List returns the newest records of the last 7 days that match f, and whether there are more.
func (l *Log) List(ctx context.Context, tenantID string, f Filter) (records []Record, more bool, err error) {
	var from, to *time.Time
	if !f.Day.IsZero() {
		first, next := begins(f.Day, 0), begins(f.Day, 1)
		from, to = &first, &next
	}
	err = l.readMany(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+readColumns+` FROM audit_records
			 WHERE `+recent+`
			   AND ($2 = '' OR user_id = $2) AND ($12 = '' OR client = $12) AND ($3 = '' OR device = $3) AND ($4 = '' OR tool = $4)
			   AND ($5 = '' OR decision = $5 AND change = '')
			   AND ($6 = '' OR strpos(lower(tool), lower($6)) > 0 OR strpos(lower(device), lower($6)) > 0
			        OR device IN (SELECT device FROM device_names WHERE tenant_id = $1 AND strpos(lower(name), lower($6)) > 0))
			   AND ($11 = '' OR (change = '') = ($11 = 'calls'))
			   AND ($7::timestamptz IS NULL OR time >= $7 AND time < $8)
			   AND ($9::bigint = 0 OR seq < $9)
			 ORDER BY seq DESC LIMIT $10`,
			tenantID, f.UserID, f.Device, f.Tool, f.Decision, f.Search, from, to, f.Before, PageSize+1, f.Kind, f.Client)
		if err != nil {
			return err
		}
		records, err = pgx.CollectRows(rows, scanRecord)
		return err
	})
	if len(records) > PageSize {
		return records[:PageSize], true, err
	}
	return records, false, err
}

// newest is how many records Refused and Busiest look at, so that the first page stays fast.
const newest = 10_000

// Refused counts the refused calls since a time, among the newest records. all is false when there are
// more records since then than it looked at.
func (l *Log) Refused(ctx context.Context, tenantID string, since time.Time) (n int, all bool, err error) {
	err = l.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE decision = $3 AND time >= $4), count(*) FILTER (WHERE time >= $4) <= $2
			  FROM (SELECT time, decision FROM audit_records WHERE tenant_id = $1 ORDER BY seq DESC LIMIT $2 + 1) r`, tenantID, newest, Denied, since).Scan(&n, &all)
	})
	return n, all, err
}

// Busy is how many records one AI client of one person has. Client is its ClientName.
type Busy struct {
	UserID, Client string
	Records        int
}

// ClientName is the name of an AI client as the records have it.
func ClientName(name string) string { return clean(hideSecrets(name)) }

// Busiest returns the AI clients with at least so many records since a time, among the newest records, the
// busiest one first. Many refused calls share a record, so a client can have asked more often.
func (l *Log) Busiest(ctx context.Context, tenantID string, since time.Time, least int) (all []Busy, err error) {
	err = l.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT user_id, client, count(*)
			  FROM (SELECT time, user_id, client FROM audit_records WHERE tenant_id = $1 ORDER BY seq DESC LIMIT $2) r
			 WHERE time >= $3 AND client <> ''
			 GROUP BY user_id, client HAVING count(*) >= $4 ORDER BY count(*) DESC, user_id, client`, tenantID, newest, since, least)
		if err != nil {
			return err
		}
		all, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Busy])
		return err
	})
	return all, err
}

// Get returns one record of the last 7 days, or store.ErrNotFound.
func (l *Log) Get(ctx context.Context, tenantID string, seq int64) (r Record, err error) {
	err = l.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+readColumns+` FROM audit_records WHERE `+recent+` AND seq = $2`, tenantID, seq)
		if err != nil {
			return err
		}
		r, err = pgx.CollectExactlyOneRow(rows, scanRecord)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = store.ErrNotFound
	}
	return r, err
}

// Choices returns the people, AI clients, devices and tools in the records of the last 7 days.
func (l *Log) Choices(ctx context.Context, tenantID string) (c Choices, err error) {
	err = l.readMany(ctx, tenantID, func(tx pgx.Tx) error {
		// One pass over the records for all four.
		rows, err := tx.Query(ctx, `
			SELECT kind, value, label FROM (
				SELECT CASE WHEN grouping(user_id) = 0 THEN 0 WHEN grouping(client) = 0 THEN 1 WHEN grouping(device) = 0 THEN 2 ELSE 3 END AS kind,
				       coalesce(user_id, client, device, tool) AS value,
				       CASE WHEN grouping(user_id) = 0 THEN coalesce(nullif(max(user_name), ''), user_id) ELSE coalesce(client, device, tool) END AS label
				  FROM audit_records WHERE `+recent+`
				 GROUP BY GROUPING SETS ((user_id), (client), (device), (tool))) c
			 ORDER BY kind, lower(label), value`, tenantID)
		if err != nil {
			return err
		}
		var kind int
		var choice Choice
		lists := []*[]Choice{&c.Users, &c.Clients, &c.Devices, &c.Tools}
		_, err = pgx.ForEachRow(rows, []any{&kind, &choice.Value, &choice.Label}, func() error {
			if list := lists[kind]; len(*list) == maxChoices {
				c.Cut = true
			} else if choice.Value != "" {
				*list = append(*list, choice)
			}
			return nil
		})
		return err
	})
	return c, err
}
