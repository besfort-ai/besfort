// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mock "github.com/besfort-ai/besfort/mock/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

func agent() *mock.Agent { return &mock.Agent{Community: "readable"} }

// The limit is long enough for a computer that is busy for a moment. The tests that wait for silence run side by side.
func config() Config { return Config{Community: "readable", Timeout: 3 * time.Second} }

func start(t *testing.T, a *mock.Agent, h http.Handler, cfg Config) *Client {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go a.Serve(conn, h)
	cfg.Address = conn.LocalAddr().String()
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func open(t *testing.T, c *Client) *Session {
	t.Helper()
	s, err := c.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func walk(s *Session, table string) (names []string, err error) {
	err = s.Walk(MustOID(table), func(index OID, _ Value) error {
		names = append(names, index.String())
		return nil
	})
	return names, err
}

func values() mock.Values {
	v := mock.Values{}
	v.Set("1.3.6.1.2.1.1.5.0", "text", "switch-7")
	v.Set("1.3.6.1.2.1.1.2.0", "oid", "2.999.4294967295.0")
	v.Set("1.3.6.1.2.1.1.7.0", "int", -129)
	v.Set("1.3.6.1.2.1.1.3.0", "ticks", 4294967295)
	v.Set("1.3.6.1.2.1.1.4.0", "counter64", json.Number("18446744073709551615"))
	for i := range 300 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.2.%d", i+1), "gauge", i)
	}
	v.Set("1.3.6.1.2.1.3.1", "text", "the next table")
	return v
}

// readsEverything reads values of every kind, a table, and what the device doesn't have.
func readsEverything(t *testing.T, a *mock.Agent, cfg Config) {
	t.Helper()
	s := open(t, start(t, a, values().Handler(), cfg))
	rows, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0"), MustOID("1.3.6.1.2.1.1.2.0"), MustOID("1.3.6.1.2.1.1.7.0"),
		MustOID("1.3.6.1.2.1.1.3.0"), MustOID("1.3.6.1.2.1.1.4.0"), MustOID("1.3.6.1.2.1.9.0"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rows[0].Value.Bytes) != "switch-7" || rows[1].Value.OID.String() != "2.999.4294967295.0" || rows[2].Value.Int != -129 ||
		rows[3].Value.Uint != 1<<32-1 || rows[4].Value.Uint != 1<<64-1 || rows[5].Value.Exists() {
		t.Errorf("wrong values: %+v", rows)
	}
	names, err := walk(s, "1.3.6.1.2.1.2")
	if err != nil || len(names) != 300 || names[299] != "300" {
		t.Errorf("read %d of 300 rows, %v", len(names), err)
	}
	if names, err := walk(s, "1.3.6.1.2.1.8"); err != nil || len(names) != 0 {
		t.Errorf("a table that isn't there: %v, %v", names, err)
	}
	for _, kind := range a.Seen() {
		if kind != "get" && kind != "bulk" {
			t.Errorf("sent a request %q", kind)
		}
	}
}

func TestRead(t *testing.T) { readsEverything(t, agent(), config()) }

func TestNoAnswer(t *testing.T) {
	t.Parallel()
	name := MustOID("1.3.6.1.2.1.1.5.0")
	cfg := config()
	cfg.Community = "wrong"
	if _, err := open(t, start(t, agent(), values().Handler(), cfg)).Get(name); !errors.Is(err, ErrNoAnswer) || !strings.Contains(err.Error(), "wrong community") {
		t.Errorf("got %v, want ErrNoAnswer and the community", err)
	}
	c, err := NewClient(Config{Address: "127.0.0.1:9", Community: "x", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, c).Get(name); err == nil {
		t.Error("nobody is there, but an answer came")
	}
}

// The only place that writes a request refuses every kind but the three that read.
func TestOnlyRequestsThatRead(t *testing.T) {
	var allowed []int
	for kind := range 256 {
		if _, err := (request{kind: byte(kind)}).encode(); err == nil {
			allowed = append(allowed, kind)
		}
	}
	if want := []int{0xa0, 0xa1, 0xa5}; !slices.Equal(allowed, want) { // Get, GetNext, GetBulk of RFC 3416
		t.Errorf("writes the requests %x, want %x", allowed, want)
	}
}

func TestBrokenDevices(t *testing.T) {
	rows := func(names ...string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			var a mock.Answer
			for _, n := range names {
				a.Rows = append(a.Rows, mock.Row{OID: n, Type: "int", Value: 1})
			}
			_ = json.NewEncoder(w).Encode(a)
		})
	}
	for name, h := range map[string]http.Handler{
		"the same row again":  rows("1.3.6.1.2.1.2.1", "1.3.6.1.2.1.2.1"),
		"the same page again": rows("1.3.6.1.2.1.2.1", "1.3.6.1.2.1.2.2"),
		"backwards":           rows("1.3.6.1.2.1.2.2", "1.3.6.1.2.1.2.1"),
		"before the table":    rows("1.3.6.1.2.1.1.1"),
		"nothing":             rows(),
	} {
		t.Run(name, func(t *testing.T) {
			if names, err := walk(open(t, start(t, agent(), h, config())), "1.3.6.1.2.1.2"); !errors.Is(err, ErrIncomplete) || len(names) > 2 { // and at once
				t.Errorf("got %d rows and %v, want ErrIncomplete", len(names), err)
			}
		})
	}
	if _, err := open(t, start(t, agent(), rows("1.3.6.1.2.1.1.4.0"), config())).Get(MustOID("1.3.6.1.2.1.1.5.0")); !errors.Is(err, ErrIncomplete) {
		t.Errorf("took another value than the one it asked for: %v", err)
	}
	for name, limit := range map[string]func(*Client){"rows": func(c *Client) { c.maxRows = 299 }, "bytes": func(c *Client) { c.maxBytes = 5000 }} {
		c := start(t, agent(), values().Handler(), config())
		limit(c)
		if _, err := walk(open(t, c), "1.3.6.1.2.1.2"); !errors.Is(err, ErrIncomplete) {
			t.Errorf("more %s than allowed: %v", name, err)
		}
	}
}

// A row with a long name takes more memory, so it counts as several.
func TestRowsWithLongNames(t *testing.T) {
	v := mock.Values{}
	for i := range 100 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.2.%d%s", i+1, strings.Repeat(".1", 3*longName-8)), "gauge", i)
	}
	for most, want := range map[int]error{400: nil, 399: ErrIncomplete} {
		c := start(t, agent(), v.Handler(), config())
		c.maxRows = most
		if names, err := walk(open(t, c), "1.3.6.1.2.1.2"); !errors.Is(err, want) || want == nil && len(names) != 100 {
			t.Errorf("at most %d: %d rows, %v", most, len(names), err)
		}
	}
}

// Only a session with many rows waits for room, and it reads no more when there is none.
func TestRoomForManyRows(t *testing.T) {
	c := start(t, agent(), values().Handler(), config())
	for many, want := range map[int]error{300: nil, 299: context.DeadlineExceeded} {
		c.manyRows = many
		asked := 0
		s, err := c.Open(sdk.OnRoom(t.Context(), func() error { asked++; return context.DeadlineExceeded }))
		if err != nil {
			t.Fatal(err)
		}
		names, err := walk(s, "1.3.6.1.2.1.2")
		s.Close()
		if !errors.Is(err, want) || asked > 0 != (want != nil) || want == nil && len(names) != 300 {
			t.Errorf("many are more than %d: asked %d times, %d rows, %v", many, asked, len(names), err)
		}
	}
}

// When so many rows don't fit into one message, some devices answer that it is too big, and some
// with a general error.
func TestErrorInsteadOfFewerRows(t *testing.T) {
	all := values().Handler()
	read := func(most, status int) ([]string, error) {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n, _ := strconv.Atoi(r.URL.Query().Get("rows")); n > most {
				w.WriteHeader(status)
				return
			}
			all.ServeHTTP(w, r)
		})
		return walk(open(t, start(t, agent(), h, config())), "1.3.6.1.2.1.2")
	}
	for _, status := range []int{http.StatusRequestEntityTooLarge, http.StatusInternalServerError} {
		for _, most := range []int{6, 1} {
			if names, err := read(most, status); err != nil || len(names) != 300 {
				t.Errorf("%d: read %d of 300 rows, %v", status, len(names), err)
			}
		}
		if names, err := read(0, status); err == nil {
			t.Errorf("%d: the device only answers with errors, but that looks like a table with %d rows", status, len(names))
		}
	}
}

// Some devices give one error for all values when one of them isn't there, and an error at the end of all that they have.
func TestErrorForAMissingValue(t *testing.T) {
	const there, missing, last = "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.33.1.1.1.0", "1.3.6.1.9.1"
	var asked atomic.Int32
	s := open(t, start(t, agent(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		names := r.URL.Query()["oid"]
		switch {
		case slices.Contains(names, missing), names[0] == last && r.URL.Path == "/bulk":
			w.WriteHeader(http.StatusGone)
		case r.URL.Path == "/bulk":
			_ = json.NewEncoder(w).Encode(mock.Answer{Rows: []mock.Row{{OID: last, Type: "int", Value: 7}}})
		default:
			var rows []mock.Row
			for _, name := range names {
				rows = append(rows, mock.Row{OID: name, Type: "text", Value: "hall"})
			}
			_ = json.NewEncoder(w).Encode(mock.Answer{Rows: rows})
		}
	}), config()))
	rows, err := s.Get(MustOID(there), MustOID(missing), MustOID(there))
	if err != nil || len(rows) != 3 || string(rows[0].Value.Bytes) != "hall" || rows[1].Value.Exists() || string(rows[2].Value.Bytes) != "hall" || asked.Load() != 4 {
		t.Errorf("%+v %v after %d requests", rows, err, asked.Load())
	}
	if rows, err := s.Get(MustOID(missing)); err != nil || len(rows) != 1 || rows[0].Value.Exists() {
		t.Errorf("alone: %+v %v", rows, err)
	}
	if names, err := walk(s, "1.3.6.1.9"); err != nil || len(names) != 1 {
		t.Errorf("the last table: %v %v", names, err)
	}
	const left = 3
	s = open(t, start(t, agent(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // an error as soon as fewer rows are left
		from, _ := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(r.URL.Query().Get("oid"), "1.3.6.1.9"), "."))
		n, _ := strconv.Atoi(r.URL.Query().Get("rows"))
		if from+n > left {
			w.WriteHeader(http.StatusGone)
			return
		}
		var rows []mock.Row
		for i := range n {
			rows = append(rows, mock.Row{OID: "1.3.6.1.9." + strconv.Itoa(from+i+1), Type: "int", Value: 7})
		}
		_ = json.NewEncoder(w).Encode(mock.Answer{Rows: rows})
	}), config()))
	if names, err := walk(s, "1.3.6.1.9"); err != nil || len(names) != left {
		t.Errorf("a table at the end of all: %v %v", names, err)
	}
}

// Some devices give an error when they are asked for too many columns at once.
func TestErrorForManyColumns(t *testing.T) {
	all, asked := values().Handler(), 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if len(r.URL.Query()["oid"]) > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		all.ServeHTTP(w, r)
	})
	rows := map[int]int{}
	if err := open(t, start(t, agent(), h, config())).WalkAll([]OID{MustOID("1.3.6.1.2.1.2"), MustOID("1.3.6.1.2.1.1"), MustOID("1.3.6.1.2.1.2")}, func(table int, _ OID, _ Value) error {
		rows[table]++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rows[0] != 300 || rows[1] == 0 || rows[2] != 300 {
		t.Errorf("rows of each table: %v", rows)
	}
}

// Each request is for one table, because some devices say nothing when another one in it is missing. The relay asks for as
// many rows as the tables before had, so this costs little.
func TestTablesOneAfterTheOther(t *testing.T) {
	v, tables := mock.Values{}, []OID{}
	want := []int{0, 28, 28, 0, 28, 60, 3}
	for i, rows := range want {
		table := fmt.Sprintf("1.3.6.1.2.1.2.%d", i+1)
		tables = append(tables, MustOID(table))
		for row := range rows {
			v.Set(fmt.Sprint(table, ".", row+1), "int", row)
		}
	}
	v.Set("1.3.6.1.2.1.3.1", "int", 1)
	all, asked := v.Handler(), []string{}
	var mu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := len(r.URL.Query()["oid"]); n != 1 {
			t.Errorf("%d tables in one request", n)
		}
		mu.Lock()
		asked = append(asked, r.URL.Query().Get("rows"))
		mu.Unlock()
		all.ServeHTTP(w, r)
	})
	got := make([]int, len(want))
	if err := open(t, start(t, agent(), h, config())).WalkAll(tables, func(table int, _ OID, _ Value) error {
		got[table]++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows of each table: %v, want %v", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	// 28 rows and the one behind them are 25 and 4. The second table and the one with 60 rows have more than the others before.
	if s := strings.Join(asked, " "); s != "25 1 25 25 25 4 25 25 4 25 4 25 25 25" {
		t.Errorf("rows in each request: %s", s)
	}
}

// Rows with long texts don't fit into one message together, so the device sends fewer of them than
// it was asked for. And an answer can get lost.
func TestLongAndLostAnswers(t *testing.T) {
	t.Parallel()
	v := mock.Values{}
	for i := range 40 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.2.%d", i+1), "text", strings.Repeat("x", 1000))
	}
	a, n := agent(), 0
	a.SetChange(func(b []byte) []byte {
		if n++; n%4 == 1 {
			return nil
		}
		return b
	})
	if names, err := walk(open(t, start(t, a, v.Handler(), config())), "1.3.6.1.2.1.2"); err != nil || len(names) != 40 {
		t.Errorf("read %d of 40 rows, %v", len(names), err)
	}
}

// An answer to the first question comes again after the second one. Its rows are behind the second
// table, so that this table would look empty.
func TestOldAnswer(t *testing.T) {
	t.Parallel()
	a, n, old := agent(), 0, []byte(nil)
	a.SetChange(func(b []byte) []byte {
		if n++; n == 1 {
			old = slices.Clone(b)
		} else if n == 2 {
			return old
		}
		return b
	})
	s := open(t, start(t, a, values().Handler(), config()))
	if _, err := s.Get(MustOID("1.3.6.1.2.1.3.1")); err != nil {
		t.Fatal(err)
	}
	if names, err := walk(s, "1.3.6.1.2.1.2"); err != nil || len(names) != 300 {
		t.Errorf("read %d of 300 rows, %v", len(names), err)
	}
}

func TestAnswersThatDontCount(t *testing.T) {
	c, err := NewClient(Config{Address: "::1", Community: "readable"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{c: c}
	answer := func(version int64, community string, kind byte, id int64) []byte {
		// Some devices leave out the zero byte in front of a large counter.
		row := wrap(tagSequence, MustOID("1.3.6").encode(), wrap(byte(Counter32), []byte{0xff, 0xff, 0xff, 0xff}))
		return wrap(tagSequence, integer(version), octets([]byte(community)), wrap(kind, integer(id), integer(0), integer(0), wrap(tagSequence, row)))
	}
	good := answer(1, "readable", tagResponse, 7)
	if rows, err := s.readV2(good, 7); err != nil || len(rows) != 1 || rows[0].Value.Uint != 1<<32-1 {
		t.Fatalf("a good answer: %+v, %v", rows, err)
	}
	for name, b := range map[string][]byte{
		"another request":   answer(1, "readable", tagResponse, 6),
		"another version":   answer(0, "readable", tagResponse, 7),
		"another community": answer(1, "other", tagResponse, 7),
		"a report":          answer(1, "readable", tagReport, 7),
		"more behind it":    append(slices.Clone(good), 0),
	} {
		if rows, err := s.readV2(b, 7); err == nil {
			t.Errorf("%s: accepted as %+v", name, rows)
		}
	}
	for n := range good {
		if rows, err := s.readV2(good[:n], 7); err == nil {
			t.Errorf("cut off after %d bytes: accepted as %+v", n, rows)
		}
	}
}

// An answer to version 1 can come late, when the relay asks something else already. It doesn't count at all, so a request
// that gets no answer then still ends with [ErrNoAnswer].
func TestLateVersion1Answer(t *testing.T) {
	c, err := NewClient(Config{Address: "::1", Community: "readable"})
	if err != nil {
		t.Fatal(err)
	}
	late := wrap(tagSequence, integer(0), octets([]byte("readable")), wrap(tagResponse, integer(6), integer(0), integer(0), wrap(tagSequence)))
	if _, err := (&Session{c: c}).readV2(late, 7); !errors.Is(err, errNotMine) || errors.As(err, new(unproven)) {
		t.Errorf("%v", err)
	}
}

func TestAddress(t *testing.T) {
	for given, want := range map[string]string{"sw1": "sw1:161", "10.0.0.2:1161": "10.0.0.2:1161", "::1": "[::1]:161", "[::1]": "[::1]:161", "[::1]:1161": "[::1]:1161"} {
		if c, err := NewClient(Config{Address: given, Community: "x"}); err != nil || c.cfg.Address != want {
			t.Errorf("%s became %+v, %v", given, c, err)
		}
	}
}

func TestCanceled(t *testing.T) {
	cfg := config()
	cfg.Community, cfg.Timeout = "wrong", time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	s, err := start(t, agent(), values().Handler(), cfg).Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func FuzzReadPDU(f *testing.F) {
	f.Add(wrap(tagResponse, integer(1), integer(0), integer(0), wrap(tagSequence, wrap(tagSequence, MustOID("1.3.6").encode(), octets([]byte("x"))))))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, _ := readPDU(&reader{b})
		for _, r := range a.rows {
			name, err := (&reader{r.OID.encode()}).expect(tagOID)
			if again, bad := decodeOID(name); err != nil || bad != nil || !slices.Equal(again, r.OID) {
				t.Errorf("%v became %v, %v, %v", r.OID, again, err, bad)
			}
		}
	})
}

// A name that nobody knows is not a switch that says nothing.
func TestUnknownName(t *testing.T) {
	cfg := config()
	cfg.Address = "sw1.invalid" // no name server knows a name that ends like this
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(t.Context()); err == nil || !strings.Contains(err.Error(), "sw1.invalid") || !strings.Contains(err.Error(), "or use the IP address") {
		t.Error(err)
	}
}
