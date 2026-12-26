// Package audit keeps one record for every call an AI makes, and checks that nobody
// changed or removed one.
//
// The records of one organization form a chain: each holds the hash of the one before.
// The hash is the SHA-256 of the record's canonical JSON (RFC 8785) without its "hash"
// member, the same as in the relay's audit file, so Hash works for both.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/store"
)

// Genesis is the hash before the first record of a chain.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Decisions and outcomes.
const (
	Allowed  = "allowed"
	Denied   = "denied"
	OK       = "ok"
	Failed   = "error"
	Canceled = "canceled" // stopped before it was done
)

// writeTimeout limits one write. It also runs when the caller is gone, see Append.
const writeTimeout = 10 * time.Second

// Call is what happened. Append turns it into a record.
type Call struct {
	UserID string
	User   string // name or email, as shown to people
	Role   string // the person's role at that moment
	Client string // the AI client
	// ConnectionID stays the same for one sign-in of an AI client. Client is its name.
	ConnectionID string
	Relay        string
	RelayVersion string
	Device       string
	Tool         string
	Access       string          // "read" when the tool only reads
	Args         json.RawMessage // secrets are taken out before it is stored
	Decision     string          // Allowed or Denied
	Reason       string          // why it was denied
	Outcome      string          // OK, Failed or Canceled
	Duration     time.Duration
	Result       []byte // only its size and SHA-256 are stored; nil when there is none
}

// Change is what a person changed in Besfort. AppendChange turns it into a record.
type Change struct {
	UserID, User, Role string // who did it
	What               string // one of the changes below
	TargetID, Target   string // the thing it was done to
	Of                 string // the person that thing belongs to, or the person it was done to
	From, To           string // for a role, or in words for the limits of an AI client and for a finding

	DevicesBefore, DevicesAfter []string // for ClientDevices, in place of From and To. Nil means every device
}

// Changes by people.
const (
	RoleChanged       = "role_changed"
	PersonRemoved     = "person_removed"
	PersonRestored    = "person_restored"
	SignedOut         = "person_signed_out"
	ClientRemoved     = "client_removed"
	ClientDevices     = "client_devices_changed" // the record says in words what the client may read
	ClientLimits      = "client_limits_changed"
	FindingAccepted   = "finding_accepted" // To says until when and why
	FindingOpen       = "finding_open_again"
	DeviceNamed       = "device_named"
	RelayConnected    = "relay_connected"
	RelayDisconnected = "relay_disconnected"
	Paused            = "ai_paused"
	Resumed           = "ai_resumed"
)

// Record is one stored call or change. The relay's own audit file has other names for some of these.
type Record struct {
	Organization string          `json:"organization"`
	Seq          int64           `json:"seq"`
	Time         time.Time       `json:"time"`
	UserID       string          `json:"user_id"`
	User         string          `json:"user"`
	Role         string          `json:"role,omitempty"`
	Client       string          `json:"client,omitempty"`
	ConnectionID string          `json:"connection_id,omitempty"`
	Relay        string          `json:"relay,omitempty"`
	RelayVersion string          `json:"relay_version,omitempty"`
	Device       string          `json:"device,omitempty"`
	Tool         string          `json:"tool"`
	Access       string          `json:"access,omitempty"`
	Change       string          `json:"change,omitempty"` // empty for a call
	TargetID     string          `json:"target_id,omitempty"`
	Target       string          `json:"target,omitempty"`
	From         string          `json:"from,omitempty"`
	To           string          `json:"to,omitempty"`
	Args         json.RawMessage `json:"args,omitempty"`
	Decision     string          `json:"decision"`
	Reason       string          `json:"reason,omitempty"`
	Outcome      string          `json:"outcome"`
	DurationMS   int64           `json:"duration_ms"`
	ResultBytes  int64           `json:"result_bytes"`
	ResultSHA256 string          `json:"result_sha256,omitempty"`
	PrevHash     string          `json:"prev_hash"`
	Hash         string          `json:"hash"`
}

// columns are in the order that fields returns.
const columns = `tenant_id, seq, time, user_id, user_name, client, relay, device, tool, args,
	decision, reason, outcome, duration_ms, result_bytes, result_sha256, prev_hash, hash,
	connection_id, role, access, relay_version, change, target_id, target, changed_from, changed_to`

// Log writes and checks records.
type Log struct {
	store *store.Store
	age   time.Duration // tests write records that are this old
	part  int           // how many records one statement of a check reads
	batch int           // how many records one transaction of Cut deletes, so calls never wait long
	turns *turns
	wait  time.Duration // for a turn
}

// New returns a Log on s.
func New(s *store.Store) *Log {
	return &Log{store: s, part: 5000, batch: 5000, turns: newTurns(s.Connections()), wait: longestWait}
}

// Append stores one call at the end of the organization's chain. On an error the
// record may be missing, so the caller must hold back the result. It writes the record even when ctx has
// ended: the call happened, whether or not the client is still there to hear about it.
func (l *Log) Append(ctx context.Context, tenantID string, c Call) (Record, error) {
	if c.UserID == "" || c.Tool == "" {
		return Record{}, errors.New("audit: a record needs a person and a tool")
	}
	r := Record{
		UserID:      clean(c.UserID),
		User:        clean(c.User),
		Client:      ClientName(c.Client),
		Relay:       clean(c.Relay),
		Device:      clean(c.Device),
		Tool:        clean(c.Tool),
		Args:        cleanArgs(c.Args),
		Decision:    c.Decision,
		Reason:      clean(hideSecrets(c.Reason)),
		Outcome:     c.Outcome,
		DurationMS:  c.Duration.Milliseconds(),
		ResultBytes: int64(len(c.Result)),

		ConnectionID: clean(c.ConnectionID),
		Role:         clean(c.Role),
		Access:       clean(c.Access),
		RelayVersion: clean(c.RelayVersion),
	}
	if c.Result != nil {
		sum := sha256.Sum256(c.Result)
		r.ResultSHA256 = hex.EncodeToString(sum[:])
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	err := l.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error { return l.append(ctx, tx, tenantID, &r) })
	if err != nil {
		return Record{}, fmt.Errorf("audit: record not written: %w", err)
	}
	return r, nil
}

// AppendChange stores one change by a person. tx is the transaction that makes the change and
// comes from Store.InTenant, so there is never one without the other. Call it last: other
// writers of this organization wait until tx ends.
func (l *Log) AppendChange(ctx context.Context, tx pgx.Tx, tenantID string, c Change) error {
	if c.UserID == "" || c.What == "" {
		return errors.New("audit: a record needs a person and a change")
	}
	target := hideSecrets(c.Target)
	if target != "" && c.Of != "" {
		target += " of "
	}
	target += c.Of
	from, to := hideSecrets(c.From), hideSecrets(c.To)
	if c.What == ClientDevices {
		from, to = deviceWords(c.DevicesBefore, c.DevicesAfter)
	}
	r := Record{
		UserID: clean(c.UserID), User: clean(c.User), Role: clean(c.Role), Change: c.What, TargetID: clean(c.TargetID),
		Target: clean(target), From: clean(from), To: clean(to), Decision: Allowed, Outcome: OK,
	}
	if err := l.append(ctx, tx, tenantID, &r); err != nil {
		return fmt.Errorf("audit: record not written: %w", err)
	}
	return nil
}

// ErrNotAdmin means that somebody is not an admin, or not any more.
var ErrNotAdmin = errors.New("audit: only an admin can do this")

// ByAdmin runs do and records the change that it returns, when by is an admin at this moment. The changes of an
// organization wait for each other. Without a record nothing changes. A nil change means that there was nothing to do.
func (l *Log) ByAdmin(ctx context.Context, s *store.Store, by store.User, do func(tx pgx.Tx) (*Change, error)) error {
	return s.InTenant(ctx, by.TenantID, func(tx pgx.Tx) error {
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
		if err != nil || c == nil {
			return err
		}
		c.UserID, c.User, c.Role = by.ID, by.DisplayName, store.Admin
		return l.AppendChange(ctx, tx, by.TenantID, *c)
	})
}

// append puts r at the end of the chain.
func (l *Log) append(ctx context.Context, tx pgx.Tx, tenantID string, r *Record) error {
	if _, err := tx.Exec(ctx, `INSERT INTO audit_chains (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`, tenantID); err != nil {
		return err
	}
	// The lock queues writers of one organization until this record is stored.
	// The id comes back as the database writes it, because the hash covers it.
	err := tx.QueryRow(ctx, `SELECT tenant_id, last_seq + 1, last_hash FROM audit_chains WHERE tenant_id = $1 FOR UPDATE`,
		tenantID).Scan(&r.Organization, &r.Seq, &r.PrevHash)
	if err != nil {
		return err
	}
	// The database's clock, because the clean-up goes by it too.
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&r.Time); err != nil {
		return err
	}
	r.Time = r.Time.Add(-l.age).UTC().Truncate(time.Millisecond)
	if r.Hash, err = r.sum(); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_records (`+columns+`)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27)`,
		r.Organization, r.Seq, r.Time, r.UserID, r.User, r.Client, r.Relay, r.Device, r.Tool, r.Args,
		r.Decision, r.Reason, r.Outcome, r.DurationMS, r.ResultBytes, r.ResultSHA256, r.PrevHash, r.Hash,
		r.ConnectionID, r.Role, r.Access, r.RelayVersion, r.Change, r.TargetID, r.Target, r.From, r.To)
	return err
}

func (r Record) sum() (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	return Hash(b)
}

// Hash returns the hash of one record in JSON, from here or from the relay's audit file.
func Hash(record []byte) (string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(record, &m); err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	delete(m, "hash")
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	v := jsontext.Value(b)
	if err := v.Canonicalize(); err != nil {
		return "", fmt.Errorf("audit: canonical json: %w", err)
	}
	sum := sha256.Sum256(v)
	return hex.EncodeToString(sum[:]), nil
}

// BrokenError says where a chain stops being intact.
type BrokenError struct {
	Seq    int64 // the first broken record
	Reason string
}

func (e *BrokenError) Error() string { return fmt.Sprintf("record %d: %s", e.Seq, e.Reason) }

// Check is how far the check of one organization's chain has come. The zero value begins at the first record.
type Check struct {
	Records int64 // intact so far
	Left    int64 // how many came after them when the last part was read
	Done    bool  // the end of the chain was reached. Another part then checks what came since
	Last    int64 // the number of the last record that is intact,

	begun bool
	hash  string // and its hash
}

// Verify checks the organization's whole chain and returns how many records are intact. The error is a *BrokenError
// when a record was changed, is missing or is out of place.
func (l *Log) Verify(ctx context.Context, tenantID string) (int64, error) {
	var c Check
	for !c.Done {
		if err := l.VerifyPart(ctx, tenantID, &c); err != nil {
			return c.Records, err
		}
	}
	return c.Records, nil
}

// VerifyPart goes on with c by a few thousand records, so that a long chain does not keep the database for itself.
// On an error c stays where it was.
func (l *Log) VerifyPart(ctx context.Context, tenantID string, c *Check) error {
	return l.readAll(ctx, tenantID, func(tx pgx.Tx) error {
		from := int64(math.MinInt64) // a forged record can have any number
		if c.begun {
			from = c.Last + 1
		}
		// One statement sees one moment, so calls and clean-ups that go on meanwhile cannot
		// look like a break.
		rows, err := tx.Query(ctx, `
			SELECT c.tenant_id IS NOT NULL, coalesce(c.last_seq, 0), coalesce(c.last_hash, ''),
			       coalesce(c.cut_seq, 0), coalesce(c.cut_hash, ''), r.tenant_id IS NOT NULL,
			       coalesce(r.tenant_id::text, ''), coalesce(r.seq, 0),
			       CASE WHEN isfinite(r.time) THEN r.time ELSE 'epoch' END, -- Go has no endless time
			       coalesce(r.user_id, ''), coalesce(r.user_name, ''), coalesce(r.client, ''),
			       coalesce(r.relay, ''), coalesce(r.device, ''), coalesce(r.tool, ''), r.args,
			       coalesce(r.decision, ''), coalesce(r.reason, ''), coalesce(r.outcome, ''),
			       coalesce(r.duration_ms, 0), coalesce(r.result_bytes, 0),
			       coalesce(r.result_sha256, ''), coalesce(r.prev_hash, ''), coalesce(r.hash, ''),
			       coalesce(r.connection_id, ''), coalesce(r.role, ''), coalesce(r.access, ''), coalesce(r.relay_version, ''),
			       coalesce(r.change, ''), coalesce(r.target_id, ''), coalesce(r.target, ''),
			       coalesce(r.changed_from, ''), coalesce(r.changed_to, '')
			  FROM (SELECT * FROM audit_chains WHERE tenant_id = $1) c
			  FULL JOIN (SELECT * FROM audit_records WHERE tenant_id = $1 AND seq >= $2 ORDER BY seq LIMIT $3) r
			         ON r.tenant_id = c.tenant_id
			 ORDER BY r.seq`, tenantID, from, l.part)
		if err != nil {
			return err
		}
		defer rows.Close()
		seq, hash, n := c.Last, c.hash, 0
		var end int64
		var endHash string
		begun := c.begun // an organization without a record has no chain yet, and no place to go on from
		for first := true; rows.Next(); first = false {
			var entry, found bool
			var cutSeq int64
			var cutHash string
			var r Record
			if err := rows.Scan(&entry, &end, &endHash, &cutSeq, &cutHash, &found,
				&r.Organization, &r.Seq, &r.Time, &r.UserID, &r.User, &r.Client, &r.Relay, &r.Device,
				&r.Tool, &r.Args, &r.Decision, &r.Reason, &r.Outcome, &r.DurationMS, &r.ResultBytes,
				&r.ResultSHA256, &r.PrevHash, &r.Hash, &r.ConnectionID, &r.Role, &r.Access, &r.RelayVersion,
				&r.Change, &r.TargetID, &r.Target, &r.From, &r.To); err != nil {
				return err
			}
			if !entry {
				return &BrokenError{r.Seq, "the entry that says where the chain starts and ends is missing"}
			}
			begun = true
			// The clean-up can have come past the place where the part before ended.
			if first && (!c.begun || cutSeq > seq) {
				seq, hash = cutSeq, cutHash
			}
			if !found {
				break
			}
			if err := follows(r, seq, hash); err != nil {
				return err
			}
			seq, hash = r.Seq, r.Hash
			n++
		}
		if err := rows.Err(); err != nil {
			return err
		}
		done := n < l.part
		if done && seq < end {
			return &BrokenError{seq + 1, "it is missing, and so is everything after it"}
		}
		if done && (seq != end || hash != endHash) {
			return &BrokenError{seq, "it is not the record the chain ended with"}
		}
		*c = Check{Records: c.Records + int64(n), Left: max(end-seq, 0), Done: done, Last: seq, begun: begun, hash: hash}
		return nil
	})
}

// follows checks that r is intact and comes right after the record seq with hash prev.
func follows(r Record, seq int64, prev string) error {
	switch {
	case r.Seq <= seq:
		return &BrokenError{r.Seq, "it should have been cut by the clean-up"}
	case r.Seq != seq+1:
		return &BrokenError{seq + 1, "it is missing"}
	}
	r.Time = r.Time.UTC()
	h, err := r.sum()
	if err != nil {
		return &BrokenError{r.Seq, "its content is not valid"}
	}
	if h != r.Hash {
		return &BrokenError{r.Seq, "its content was changed"}
	}
	if r.PrevHash != prev {
		return &BrokenError{r.Seq, "it does not follow the record before it"}
	}
	return nil
}

// Cut deletes the organization's records that are older than 7 days, oldest first, and
// returns how many. It keeps the number and hash of the last one, so the rest still checks out.
func (l *Log) Cut(ctx context.Context, tenantID string) (int64, error) {
	var total int64
	for {
		var n int64
		err := l.store.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
			var from int64
			err := tx.QueryRow(ctx, `SELECT cut_seq FROM audit_chains WHERE tenant_id = $1 FOR UPDATE`, tenantID).Scan(&from)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			// The last record before the first one that is still young enough.
			var to int64
			err = tx.QueryRow(ctx, `
				WITH oldest AS (SELECT seq, time FROM audit_records WHERE tenant_id = $1 ORDER BY seq LIMIT $2)
				SELECT coalesce(max(seq), 0) FROM oldest
				 WHERE seq < ALL (SELECT min(seq) FROM oldest WHERE time >= now() - interval '7 days' HAVING count(*) > 0)`,
				tenantID, l.batch).Scan(&to)
			if err != nil || to <= from {
				return err
			}
			if _, err := tx.Exec(ctx, `
				UPDATE audit_chains c SET cut_seq = r.seq, cut_hash = r.hash FROM audit_records r
				 WHERE c.tenant_id = $1 AND r.tenant_id = $1 AND r.seq = $2`, tenantID, to); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `DELETE FROM audit_records WHERE tenant_id = $1 AND seq <= $2`, tenantID, to)
			n = tag.RowsAffected()
			return err
		})
		if err != nil {
			return total, fmt.Errorf("audit: clean-up: %w", err)
		}
		total += n
		if n < int64(l.batch) {
			return total, nil
		}
	}
}

// UnknownDevice stands in a record when the relay has no device with the name in the call.
const UnknownDevice = "(unknown device)"

// maxText is the longest name or reason a record holds.
const maxText = 300

// clean makes s safe to store: valid text, one kind of line break, and not too long. It leaves words alone, because
// a person called "secretary" must stay who they are.
func clean(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s)
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText-1]) + "…"
	}
	return s
}
