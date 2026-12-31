// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package audit writes the relay's local audit file: one JSON event per line,
// each holding the SHA-256 of the one before, so a deleted or edited line
// breaks the chain. Hashes are taken over canonical JSON (RFC 8785).
package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// Genesis is the prev_hash of the first event in a file.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Event is one audit line.
type Event struct {
	Seq          int64           `json:"seq"`
	Time         time.Time       `json:"time"`
	RelayVersion string          `json:"relay_version"`
	Client       string          `json:"client,omitempty"`
	Person       *Party          `json:"person,omitempty"`
	Connection   *Party          `json:"connection,omitempty"`
	Tool         string          `json:"tool"`
	Access       string          `json:"access"`
	Args         json.RawMessage `json:"args,omitempty"`
	Device       string          `json:"device,omitempty"` // the one the relay asked, also when args names none
	Decision     string          `json:"decision"`
	Reason       string          `json:"reason,omitempty"`
	Outcome      string          `json:"outcome"`
	Error        string          `json:"error,omitempty"`
	ResultBytes  int             `json:"result_bytes"`
	ResultSHA256 string          `json:"result_sha256,omitempty"`
	Removed      int             `json:"removed,omitempty"`
	Truncated    bool            `json:"truncated,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
	LeftOut      int             `json:"left_out,omitempty"` // denied calls that have no line of their own
	PrevHash     string          `json:"prev_hash"`
	Hash         string          `json:"hash"`
}

// Party is the person, or the connection of an AI client, a call from a Besfort server
// names. The server says so; the relay cannot check it.
type Party struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Decisions and outcomes.
const (
	Allowed  = "allowed"
	Denied   = "denied"
	OK       = "ok"
	Failed   = "error"
	Canceled = "canceled"
)

// Log appends events to one file. Several relay programs can write to the same file: each one
// locks it for a line, and first reads the lines the others wrote.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	size int64 // what this program has read or written of the file
	seq  int64
	prev string
	now  func() time.Time
	// unended means that the last line is whole, but nothing ends it: an editor saved the file so, or the
	// computer stopped at that moment.
	unended bool
}

func open(path string, flag int) (*os.File, error) {
	f, err := secrets.OpenFile(path, flag|os.O_RDWR|appendFlag, 0o600)
	if errors.Is(err, secrets.ErrForeign) {
		return nil, fmt.Errorf("audit: the relay does not write to %s: %w. In a terminal opened with \"Run as administrator\", rename the file and keep it, because it is a record. The relay then starts a new one", path, err)
	}
	if info, e := os.Stat(path); err != nil && e == nil && info.IsDir() {
		return nil, fmt.Errorf("audit: %w. This is a folder. Name the file in it with audit_file in the config, mostly audit.jsonl", err)
	}
	if err != nil {
		return nil, fmt.Errorf("audit: %w. %s", err, mayWrite)
	}
	return f, nil
}

const mayWrite = "The relay answers nothing that it can't write down. Give this user the right to write there, or name another file with audit_file in the config"

// ErrNoFolder means that the folder of the audit file is not there and this user cannot make it.
var ErrNoFolder = errors.New("audit: the folder of the audit file is not there, and this user cannot make it")

// ErrNoRoom means that this user can open the audit file, but nothing more can be written on its disk. Mostly the disk is full.
var ErrNoRoom = errors.New("audit: nothing can be written")

// ErrRoomUnknown means that this user can write to the audit file, and that nobody knows whether there is room for more.
var ErrRoomUnknown = errors.New("this user can't make a file beside the audit file, so the check couldn't see whether there is room for more calls")

// Writable says whether this user can write to the audit file at path, and whether there is room for
// more calls. It leaves nothing behind: a file that root makes here would later be closed to the user
// of a service. It doesn't write into the audit file itself, because a relay may be using it.
func Writable(path string) error {
	f, err := open(path, 0)
	if err == nil {
		if err := f.Close(); err != nil {
			return err
		}
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real // a link can lead to another disk
		}
		folder := filepath.Dir(path)
		probe, err := makeProbe(folder)
		if errors.Is(err, os.ErrPermission) {
			return ErrRoomUnknown
		}
		if err != nil { // some file systems refuse a new file when they are full
			return noRoom(folder, err)
		}
		return tryRoom(folder, probe)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	folder, missing := filepath.Dir(path), false
	for {
		// Windows says of a file in the place of a folder only that the folder is not there.
		if info, err := os.Stat(folder); err == nil && !info.IsDir() {
			return fmt.Errorf("audit: %s is a file and not a folder", folder)
		}
		probe, err := makeProbe(folder)
		switch {
		case err == nil:
			return tryRoom(folder, probe)
		case errors.Is(err, os.ErrNotExist) && filepath.Dir(folder) != folder:
			folder, missing = filepath.Dir(folder), true
		case missing:
			return ErrNoFolder
		default:
			return fmt.Errorf("audit: no file can be made in %s: %w", folder, withoutName(err))
		}
	}
}

// These two are variables, so that a test can have a full disk.
var (
	makeProbe = func(folder string) (*os.File, error) { return os.CreateTemp(folder, ".besfort-*") }
	fill      = func(f *os.File) error {
		some := make([]byte, 64<<10) // as much as some calls need
		_, _ = rand.Read(some)       // a disk that compresses has room for zeros when it is full
		if _, err := f.Write(some); err != nil {
			return err
		}
		return f.Sync()
	}
)

// tryRoom writes into the probe and removes it again.
func tryRoom(folder string, probe *os.File) error {
	// Without its name the file is gone when somebody ends the program now. Windows only removes it later.
	early := os.Remove(probe.Name())
	err, closed := fill(probe), probe.Close()
	if early != nil {
		early = os.Remove(probe.Name())
	}
	if err != nil {
		return noRoom(folder, err)
	}
	return errors.Join(closed, early)
}

func noRoom(folder string, err error) error {
	return fmt.Errorf("%w in %s: %w", ErrNoRoom, folder, withoutName(err))
}

// withoutName takes the made-up name of the probe out of an error.
func withoutName(err error) error {
	if why := (*os.PathError)(nil); errors.As(err, &why) {
		return why.Err
	}
	return err
}

// Open opens or creates the audit file at path and checks the whole chain.
// A broken chain is an error: the relay does not append to a file it cannot trust.
func Open(path string) (*Log, error) { return OpenContext(context.Background(), path) }

// ErrChanged means that the lines don't fit together: somebody changed the record, or it isn't one.
var ErrChanged = errors.New("the record was changed")

// changed is an error about a line, which says enough by itself.
type changed struct{ error }

func (changed) Is(target error) bool { return target == ErrChanged }

// PutAside says what to do with a record that was changed.
const PutAside = "Stop every relay on this computer and move the file to another folder. Keep it, because it is a record. The relay then starts a new one"

// OpenContext is Open, and ends with the error of ctx when that ends. A long file takes some seconds.
func OpenContext(ctx context.Context, path string) (*Log, error) {
	l, err := read(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := l.join(ctx); ctx.Err() != nil {
		return nil, errors.Join(ctx.Err(), l.f.Close())
	} else if err != nil {
		return nil, errors.Join(fmt.Errorf("audit: %s: %w. %s", path, err, PutAside), l.f.Close())
	}
	return l, nil
}

// join takes the lock for a moment and reads what came after read.
func (l *Log) join(ctx context.Context) error {
	if err := lock(l.f); err != nil {
		return err
	}
	defer unlock(l.f)
	early := l.size > 0
	err := l.catchUp(ctx)
	if err != nil && early { // somebody may have changed the file since read
		l.size, l.seq, l.prev = 0, 0, Genesis
		err = l.catchUp(ctx)
	}
	return err
}

// read opens or creates the file and checks all lines but the last, without the lock. That can take a while
// with a long file, and other relays go on writing meanwhile.
func read(ctx context.Context, path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w. %s", err, mayWrite)
	}
	f, err := open(path, os.O_CREATE)
	if err != nil {
		return nil, err
	}
	l := &Log{f: f, prev: Genesis, now: func() time.Time { return time.Now().UTC() }}
	if info, err := f.Stat(); err == nil {
		if size := beforeLastLine(f, info.Size()); size > 0 {
			_ = l.readTo(ctx, size) // a mistake in the file shows again under the lock
		}
	}
	return l, nil
}

// beforeLastLine returns where the last line of the first size bytes begins. The relay that writes the
// last line can still take it back, and then another line stands there. All others stay. When the file has
// become shorter than size, that has just happened, and the answer is 0.
func beforeLastLine(f io.ReaderAt, size int64) int64 {
	part := make([]byte, 64<<10)
	for end := size; end > 0; {
		b := part[:min(end, int64(len(part)))]
		start := end - int64(len(b))
		if _, err := f.ReadAt(b, start); err != nil {
			return 0
		}
		if end == size {
			b = b[:len(b)-1] // the line end of the last line doesn't count
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			return start + int64(i) + 1
		}
		end = start
	}
	return 0
}

// catchUp reads and checks the lines that are new in the file. The caller holds the lock.
func (l *Log) catchUp(ctx context.Context) error {
	info, err := l.f.Stat()
	if err != nil || info.Size() == l.size {
		return err
	}
	if info.Size() < l.size {
		return errors.New("lines are missing at the end")
	}
	return l.readTo(ctx, info.Size())
}

// untilStopped reads until its context ends.
type untilStopped struct {
	ctx context.Context
	r   io.Reader
}

func (u untilStopped) Read(b []byte) (int, error) {
	if err := u.ctx.Err(); err != nil {
		return 0, err
	}
	return u.r.Read(b)
}

// readTo reads and checks the file from where it was read last up to size.
func (l *Log) readTo(ctx context.Context, size int64) error {
	seq, prev, err := verify(untilStopped{ctx, io.NewSectionReader(l.f, l.size, size-l.size)}, l.seq, l.prev, func(Event) {})
	if err != nil {
		return err
	}
	last := make([]byte, 1)
	if _, err := l.f.ReadAt(last, size-1); err != nil {
		return err
	}
	l.size, l.seq, l.prev, l.unended = size, seq, prev, last[0] != '\n'
	return nil
}

// Append fills in seq, time and hashes, then writes and syncs the event.
func (l *Log) Append(e Event) (Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return e, errors.New("audit: log is closed")
	}
	if err := lock(l.f); err != nil {
		return e, fmt.Errorf("audit: %w", err)
	}
	defer unlock(l.f)
	if err := l.catchUp(context.Background()); err != nil { // a call is not stopped in the middle of its line
		return e, fmt.Errorf("audit: %w", err)
	}
	e.Seq = l.seq + 1
	if e.Time.IsZero() {
		e.Time = l.now()
	}
	e.Time = e.Time.UTC().Truncate(time.Millisecond)
	e.PrevHash = l.prev
	h, err := Hash(e)
	if err != nil {
		return e, err
	}
	e.Hash = h
	var line bytes.Buffer
	if l.unended { // or both events would stand on one line, which nobody accepts
		line.WriteByte('\n')
	}
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false) // or each "<" takes six bytes. The hash is the same either way.
	if err := enc.Encode(e); err != nil {
		return e, fmt.Errorf("audit: %w", err)
	}
	size := int64(line.Len())
	err = write(l.f, line.Bytes(), l.size)
	if err == nil {
		err = l.f.Sync()
	}
	if err != nil {
		// No half line, or the next one would break the chain.
		return e, fmt.Errorf("audit: %w", errors.Join(err, l.f.Truncate(l.size)))
	}
	l.size, l.seq, l.prev, l.unended = l.size+size, e.Seq, e.Hash, false
	return e, nil
}

// Fits reports whether arguments are clean JSON, as every event has to be.
func Fits(args json.RawMessage) bool {
	_, err := Hash(Event{Args: args})
	return err == nil
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Hash returns the SHA-256 of the event's canonical JSON with the hash field empty.
func Hash(e Event) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	// Drop the empty hash member, which is the last one, so the hashed form never contains it.
	b, found := bytes.CutSuffix(b, []byte(`,"hash":""}`))
	if !found {
		return "", errors.New("audit: the hash is not the last part of an event")
	}
	b = append(b, '}')
	if err := exactNumbers(b); err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	c, err := jcs.Transform(b)
	if err != nil {
		return "", fmt.Errorf("audit: canonical json: %w", err)
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

var noSigns = strings.NewReplacer("-", "", ".", "")

// exactNumbers refuses a number with more digits than canonical JSON keeps. The hash would be the
// same for the numbers next to it.
func exactNumbers(b []byte) error {
	digits := func(number string) string {
		number, _, _ = strings.Cut(strings.ToLower(number), "e")
		return strings.Trim(noSigns.Replace(number), "0")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if n, ok := t.(json.Number); ok {
			f, err := n.Float64()
			if err != nil || digits(n.String()) != digits(strconv.FormatFloat(f, 'e', -1, 64)) {
				return errors.New("a number has too many digits")
			}
		}
	}
}

// VerifyFile checks every line of an audit file. It returns the number of
// events and the hash of the last one.
func VerifyFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	r, err := Whole(f)
	if err != nil {
		return 0, "", err
	}
	return Verify(r)
}

// Whole is what an audit file holds now. A relay may be writing a line at this moment, so it waits a
// little for the end of that line. It takes no lock, so nobody who reads can hold up a relay.
func Whole(f *os.File) (io.Reader, error) {
	size, err := whole(f)
	if err != nil || size < 0 {
		return f, err
	}
	return io.LimitReader(f, size), nil
}

// whole is the size of what Whole reads, or -1 for a pipe, which has none.
func whole(f *os.File) (int64, error) {
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		info, err := f.Stat()
		if err != nil {
			return 0, err
		}
		if info.IsDir() {
			return 0, errors.New("this is a folder. Name the file in it, mostly audit.jsonl")
		}
		if !info.Mode().IsRegular() {
			return -1, nil
		}
		last := []byte{'\n'}
		if info.Size() > 0 {
			if _, err := f.ReadAt(last, info.Size()-1); errors.Is(err, io.EOF) {
				last[0] = 0 // a relay has just taken back half a line
			} else if err != nil {
				return 0, err
			}
		}
		// Half a line that stays is for the reader to report.
		if last[0] == '\n' || time.Now().After(end) {
			return info.Size(), nil
		}
	}
}

// Read hands every event of a stream of audit lines to see, oldest first. It checks each line
// before, so see never gets one from behind a break in the chain.
func Read(r io.Reader, see func(Event)) error {
	_, _, err := verify(r, 0, Genesis, see)
	return err
}

// Verify checks a stream of audit lines.
func Verify(r io.Reader) (int64, string, error) {
	n, last, err := verify(r, 0, Genesis, func(Event) {})
	if err == nil && n == 0 {
		last = ""
	}
	return n, last, err
}

// holdsOnly reports whether a line says what its event says and nothing more. The hash covers the
// event, and reading an event skips names it doesn't know and all but the last of a double one.
func holdsOnly(line string, e Event) bool {
	again, err := json.Marshal(e)
	if err != nil {
		return false
	}
	if line == string(again) {
		return true
	}
	// The order of the names may differ, as it does for the hash.
	a, errA := jcs.Transform([]byte(line))
	b, errB := jcs.Transform(again)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// verify checks lines that follow event number n, which has the hash prev, and hands each good one to see.
// Reading a line and computing its hash takes nearly all the time and needs no other line, so with a long
// file all processors do that at once. Whether each line follows the one before is checked here, in order.
func verify(r io.Reader, n int64, prev string, see func(Event)) (int64, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	line := n
	follow := func(part []checked) error {
		for _, c := range part {
			line++
			switch {
			case c.empty:
				continue
			case c.unread != nil:
				return fmt.Errorf("line %d: not an audit event: %w", line, c.unread)
			case c.event.Seq != n+1:
				return fmt.Errorf("line %d: sequence %d, expected %d (a line is missing)", line, c.event.Seq, n+1)
			case c.event.PrevHash != prev:
				return fmt.Errorf("line %d: prev_hash does not match the line before", line)
			case c.wrong != nil:
				return fmt.Errorf("line %d: %w", line, c.wrong)
			}
			n, prev = c.event.Seq, c.event.Hash
			see(c.event)
		}
		return nil
	}
	var waiting []reading // the parts that are being read, oldest first
	held := 0             // the size of all of them
	for more := true; more; {
		var part []string
		size := 0
		for size < 256<<10 {
			if more = sc.Scan(); !more {
				break
			}
			part = append(part, sc.Text())
			size += len(part[len(part)-1]) + 100
		}
		if !more && len(waiting) == 0 { // a short file, or the few lines that others wrote since the last call
			if err := follow(checkLines(part)); err != nil {
				return n, prev, changed{err}
			}
			break
		}
		done := make(chan []checked, 1) // so that nobody waits when an earlier line is wrong
		go func() { done <- checkLines(part) }()
		waiting = append(waiting, reading{done, size})
		held += size
		// A line can have 4 MB. With many of them, fewer parts wait, or a computer with many processors needs a lot of memory.
		for len(waiting) > 0 && (!more || len(waiting) > runtime.GOMAXPROCS(0) || held > 16<<20) {
			if err := follow(<-waiting[0].done); err != nil {
				return n, prev, changed{err}
			}
			held -= waiting[0].size
			waiting = waiting[1:]
		}
	}
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) { // the relay writes no such line
		return n, prev, changed{fmt.Errorf("line %d: %w", line+1, err)}
	} else if err != nil {
		return n, prev, err
	}
	return n, prev, nil
}

// reading is a part of the file that a processor is just reading.
type reading struct {
	done chan []checked
	size int
}

// checked is what a line says by itself.
type checked struct {
	event  Event
	empty  bool
	unread error // it is no event
	wrong  error // the event isn't the one that was written
}

func checkLines(lines []string) []checked {
	all := make([]checked, len(lines))
	for i, text := range lines {
		c := &all[i]
		if text = strings.TrimSpace(text); text == "" {
			c.empty = true
			continue
		}
		if c.unread = json.Unmarshal([]byte(text), &c.event); c.unread != nil {
			continue
		}
		switch h, err := Hash(c.event); {
		case err != nil:
			c.wrong = err
		case h != c.event.Hash:
			c.wrong = errors.New("hash does not match its content (the line was changed)")
		case !holdsOnly(text, c.event):
			c.wrong = errors.New("holds something that is not part of the event (the line was changed)")
		}
	}
	return all
}
