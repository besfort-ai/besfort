// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(Event{Tool: "list_firewall_rules", Access: "read", Args: json.RawMessage(`{"limit": 5, "device":"fw1"}`), Decision: Allowed, Outcome: OK}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	// Reopen and continue the chain.
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	signs := strings.Repeat("<&>", 1000)
	e, err := l.Append(Event{Tool: "x", Access: "read", Args: json.RawMessage(`{"name":"` + signs + `"}`), Decision: Denied, Outcome: Failed})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if e.Seq != 4 {
		t.Errorf("seq = %d, want 4", e.Seq)
	}
	n, last, err := VerifyFile(path)
	if err != nil || n != 4 || last != e.Hash {
		t.Fatalf("verify = %d %s %v", n, last, err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(b, []byte(signs)) {
		t.Errorf("the line is longer than what was asked, or %v", err)
	}
	// Older versions wrote these signs as \u003c and so on. Their files stay valid.
	older := strings.NewReplacer("<", `\u003c`, "&", `\u0026`, ">", `\u003e`).Replace(string(b))
	if err := os.WriteFile(path, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _, err := VerifyFile(path); err != nil || n != 4 {
		t.Errorf("a file of an older version: %d, %v", n, err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v", st.Mode().Perm())
		}
	}
}

// Two relay programs write to one file, for example besfort run and besfort review.
func TestTwoWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var both sync.WaitGroup
	for range 2 {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		both.Go(func() {
			for range 50 {
				if _, err := l.Append(Event{Tool: "x", Access: "read", Decision: Allowed, Outcome: OK}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	both.Wait()
	if n, _, err := VerifyFile(path); err != nil || n != 100 {
		t.Errorf("verify = %d %v", n, err)
	}
}

// When only half a line could be written, Append takes it back the way it is done here.
func TestHalfLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := Event{Tool: "x", Access: "read", Decision: Allowed, Outcome: OK}
	if _, err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	if err := write(l.f, []byte(`{"seq":2,"ti`), l.size); err != nil {
		t.Fatal(err)
	}
	if err := l.f.Truncate(l.size); err != nil {
		t.Errorf("the half line stays in the file: %v", err)
	}
	if _, err := l.Append(e); err != nil {
		t.Errorf("the next line: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, _, err := Verify(bytes.NewReader(b)); err != nil || n != 2 {
		t.Errorf("%d lines, %v", n, err)
	}
}

// Somebody reads while a relay writes. The half line of the moment is not a mistake in the file.
func TestReadWhileARelayWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := l.Append(Event{Tool: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	put := func(b []byte) {
		t.Helper()
		if _, err := f.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	put(lines[0])
	put(lines[1][:12])

	type answer struct {
		n   int64
		err error
	}
	read := make(chan answer, 1)
	go func() {
		n, _, err := VerifyFile(path)
		read <- answer{n, err}
	}()
	select {
	case a := <-read:
		t.Fatalf("it did not wait for the end of the line: %+v", a)
	case <-time.After(300 * time.Millisecond):
	}
	put(lines[1][12:])
	if a := <-read; a.err != nil || a.n != 2 {
		t.Errorf("after the end of the line: %+v, want 2 lines", a)
	}

	// What comes after the start is left out.
	again, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	start := time.Now()
	r, err := Whole(again)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took >= 2*time.Second {
		t.Errorf("it waited %v, although no line is half written", took)
	}
	put(lines[2][:12])
	if n, _, err := Verify(r); err != nil || n != 2 {
		t.Errorf("%d lines, %v, want 2", n, err)
	}
	// Without a relay that writes, a half line is a mistake in the file.
	if _, _, err := VerifyFile(path); err == nil {
		t.Error("a half line that stays is no mistake")
	}
}

// recordOf makes a file with some events and returns its lines.
func recordOf(t *testing.T, tools ...string) (path string, lines [][]byte) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) } // so tools of the same length give lines of the same length
	for _, tool := range tools {
		if _, err := l.Append(Event{Tool: tool}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, bytes.SplitAfter(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
}

// A last line that is whole but not ended doesn't break the chain, for any of the relays on the file.
func TestLastLineWithoutAnEnd(t *testing.T) {
	path, lines := recordOf(t, "a", "b")
	if err := os.WriteFile(path, bytes.Join(lines, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	var relays []*Log
	for range 2 {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		relays = append(relays, l)
	}
	for _, l := range relays {
		for range 2 {
			if _, err := l.Append(Event{Tool: "x"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, _, err := VerifyFile(path); err != nil || n != 6 {
		t.Errorf("%d events, %v, want 6", n, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("\n\n")) || !bytes.HasSuffix(b, []byte("}\n")) {
		t.Errorf("empty lines, or no end:\n%s", b)
	}
}

// A long file is checked before the lock, so a relay that starts doesn't hold up the others.
func TestStartReadsWithoutTheLock(t *testing.T) {
	path, _ := recordOf(t, "a", "b", "c")
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := lock(other.f); err != nil {
		t.Fatal(err)
	}
	defer unlock(other.f)
	l, err := read(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l.seq != 2 {
		t.Errorf("read %d events, want 2: all but the last one", l.seq)
	}
}

// stopsAfter is a context that ends after it was asked that many times.
type stopsAfter struct {
	context.Context
	left int
}

func (s *stopsAfter) Err() error {
	if s.left--; s.left < 0 {
		return context.Canceled
	}
	return nil
}

// A relay that is stopped while it starts doesn't read a long file to its end, and calls no file broken that
// it hasn't read.
func TestStopWhileALongFileIsRead(t *testing.T) {
	path, lines := recordOf(t, slices.Repeat([]string{strings.Repeat("a", 1000)}, 500)...)
	for _, reads := range []int{0, 1, 3} {
		ctx := &stopsAfter{t.Context(), reads}
		if _, err := OpenContext(ctx, path); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "move the file") {
			t.Errorf("stopped after %d reads: %v", reads, err)
		}
		if ctx.left < -10 {
			t.Errorf("stopped after %d reads, and it read on %d times", reads, -ctx.left)
		}
	}
	if n, _, err := VerifyFile(path); err != nil || n != int64(len(lines)) {
		t.Errorf("the file after it: %d events, %v", n, err)
	}
}

// While a relay starts, another one takes back the last line, and a third one writes there. Its line can
// have the same length.
func TestStartWhileALineIsTakenBack(t *testing.T) {
	for name, tools := range map[string][]string{
		"another line, as long":      {"a", "c"},
		"another line, longer":       {"a", strings.Repeat("b", 500)},
		"another line, as long, one": {"a", "c", "d"},
		"nothing":                    {"a"},
		"the first line too":         {"c", "d"},
	} {
		t.Run(name, func(t *testing.T) {
			path, before := recordOf(t, "a", "b")
			started, err := read(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer started.Close()
			if started.seq != 1 {
				t.Errorf("%d lines were read early, want all but the last one", started.seq)
			}
			_, lines := recordOf(t, tools...)
			if tools[len(tools)-1] == "c" && len(bytes.Join(lines, nil)) != len(bytes.Join(before, nil)) {
				t.Fatal("the line isn't as long as the one before, so this shows nothing")
			}
			if err := os.WriteFile(path, append(bytes.Join(lines, nil), '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := started.join(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := started.Append(Event{Tool: "x"}); err != nil {
				t.Fatal(err)
			}
			if n, _, err := VerifyFile(path); err != nil || int(n) != len(tools)+1 {
				t.Errorf("%d events, %v, want %d", n, err, len(tools)+1)
			}
		})
	}
}

// The last lines are read only when no other relay is writing.
func TestStartWaitsForTheWriter(t *testing.T) {
	path, _ := recordOf(t, "a", "b")
	started, err := read(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer started.Close()
	writer, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := lock(writer); err != nil {
		t.Fatal(err)
	}
	joined := make(chan error, 1)
	go func() { joined <- started.join(t.Context()) }()
	select {
	case err := <-joined:
		t.Errorf("it didn't wait: %v", err)
	case <-time.After(200 * time.Millisecond):
		unlock(writer)
		if err := <-joined; err != nil {
			t.Error(err)
		}
	}
}

func TestBeforeLastLine(t *testing.T) {
	long := strings.Repeat("x", 200<<10)
	for text, want := range map[string]int{
		"": 0, "\n": 0, "a": 0, "a\n": 0, "a\nb": 2, "a\nb\n": 2, "a\nb\n\n": 4, "a\r\nb\r\n": 3,
		long + "\n": 0, long + "\n" + long + "\n": len(long) + 1, "a\n" + long: 2,
	} {
		if got := beforeLastLine(strings.NewReader(text), int64(len(text))); got != int64(want) {
			t.Errorf("%.10q of %d: %d, want %d", text, len(text), got, want)
		}
		if got := beforeLastLine(strings.NewReader(text), int64(len(text)+1)); got != 0 {
			t.Errorf("%.10q, one byte shorter than before: %d, want 0", text, got)
		}
	}
}

func TestReadAPipe(t *testing.T) {
	path, _ := recordOf(t, "a", "b")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	from, to, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	if _, err := to.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := to.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Whole(from)
	if err != nil {
		t.Fatal(err)
	}
	if n, _, err := Verify(r); err != nil || n != 2 {
		t.Errorf("%d events, %v, want 2", n, err)
	}
}

func TestAFolderIsNoAuditFile(t *testing.T) {
	if _, _, err := VerifyFile(t.TempDir()); err == nil || !strings.Contains(err.Error(), "folder") {
		t.Errorf("the error: %v", err)
	}
}

// When the half line can't be taken back either, the error says so.
func TestHalfLineStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if l.f, err = os.Open(path); err != nil { // only for reading
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Append(Event{Tool: "x"}); err == nil || !strings.Contains(err.Error(), "truncate") {
		t.Errorf("the error: %v", err)
	}
}

func TestTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	for i := 0; i < 3; i++ {
		l.Append(Event{Tool: "t", Access: "read", Decision: Allowed, Outcome: OK, ResultBytes: 10, Args: json.RawMessage(`{"id":9007199254740992}`)})
	}
	l.Close()
	orig, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(orig), "\n")

	edited := strings.Replace(string(orig), `"result_bytes":10`, `"result_bytes":11`, 1)
	dropped := lines[0] + lines[2]
	next := strings.Replace(string(orig), "9007199254740992", "9007199254740993", 1) // the same as a float64
	cases := map[string]string{"edited": edited, "dropped": dropped, "next number": next}
	for name, more := range map[string]string{"new name": `{"note":"x",`, "double name": `{"tool":"x",`, "upper case": `{"TOOL":"x",`} {
		cases[name] = lines[0] + strings.Replace(lines[1], "{", more, 1) + lines[2]
	}
	for name, content := range cases {
		os.WriteFile(path, []byte(content), 0o600)
		if _, _, err := VerifyFile(path); err == nil {
			t.Errorf("%s file verified", name)
		}
		if _, err := Open(path); err == nil {
			t.Errorf("%s file opened for append", name)
		}
	}
}

// Only the order of the names and the spaces may differ, because the hash allows that too.
func TestOrderOfNamesDoesNotMatter(t *testing.T) {
	var line bytes.Buffer
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Append(Event{Tool: "t", Client: "a <b> & c", Args: json.RawMessage(`{"b":1.0,"a":[]}`), Outcome: OK})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	b, _ := json.Marshal(e)
	var names map[string]json.RawMessage
	if err := json.Unmarshal(b, &names); err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(names); err != nil { // sorted by name
		t.Fatal(err)
	}
	if n, _, err := Verify(&line); n != 1 || err != nil {
		t.Errorf("%d events, %v", n, err)
	}
	if n, _, err := VerifyFile(path); n != 1 || err != nil {
		t.Errorf("as written: %d events, %v", n, err)
	}
}

func TestNumbersInArguments(t *testing.T) {
	for number, want := range map[string]bool{
		"0": true, "-1.50": true, "0.1": true, "1e3": true, "1700000000000": true, "0.30000000000000004": true,
		"12345678901234567890": false, "0.12345678901234567890": false, "1e-400": false, "1e400": false,
	} {
		if got := Fits(json.RawMessage(`{"n":[` + number + `]}`)); got != want {
			t.Errorf("%s: fits = %v", number, got)
		}
	}
}

func TestHashIsCanonical(t *testing.T) {
	a := Event{Tool: "t", Args: json.RawMessage(`{"b":1,"a":2}`)}
	b := Event{Tool: "t", Args: json.RawMessage(`{ "a": 2, "b": 1 }`)}
	ha, _ := Hash(a)
	hb, _ := Hash(b)
	if ha != hb {
		t.Error("hash depends on JSON formatting")
	}
}

// Version v0.1.0 wrote this file, with every name it knows. Newer versions go on with such a record, and somebody
// may go back to v0.1.0 with a record of a newer one. It takes a line with a name it doesn't know for changed.
func TestRecordOfTheFirstRelease(t *testing.T) {
	newer := map[string]bool{} // names that came after v0.1.0, and that the guide speaks of
	old, err := os.ReadFile("testdata/v0.1.0.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Event{Tool: "t", Outcome: OK}); err != nil {
		t.Error(err)
	}
	l.Close()
	if n, _, err := VerifyFile(path); n != 3 || err != nil {
		t.Errorf("%d events, %v", n, err)
	}

	first, _, _ := bytes.Cut(old, []byte("\n"))
	var names func(reflect.Type, json.RawMessage)
	names = func(kind reflect.Type, line json.RawMessage) {
		var known map[string]json.RawMessage
		if err := json.Unmarshal(line, &known); err != nil {
			t.Fatal(err)
		}
		for f := range kind.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			value, ok := known[name]
			if !ok && !newer[name] {
				t.Errorf("v0.1.0 doesn't know %q in %s: say in docs/update.md what that means for somebody who goes back, and add it to newer", name, kind)
			}
			if inner := f.Type; ok && inner.Kind() == reflect.Pointer && inner.Elem().Kind() == reflect.Struct {
				names(inner.Elem(), value)
			}
		}
	}
	names(reflect.TypeFor[Event](), first)
}

// With a long file several processors read the lines. The answer is the same as line by line: the first
// wrong line is named, and nobody gets an event from behind it.
func TestLongFile(t *testing.T) {
	const events = 400 // each with 10 kB, so more parts than any computer reads at once with a few processors
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	running := runtime.NumGoroutine()
	filler := strings.Repeat("x", 10_000)
	event := func(line int, tool, prev string) (text, hash string) {
		e := Event{Seq: int64(line), Time: time.Unix(int64(line), 0).UTC(), Tool: tool, Args: json.RawMessage(`{"device":"` + filler + `"}`), PrevHash: prev}
		var err error
		if e.Hash, err = Hash(e); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return string(b), e.Hash
	}
	lines, prev, before := make([]string, events), Genesis, make([]string, events)
	for i := range lines {
		before[i] = prev
		lines[i], prev = event(i+1, "get_device_status", prev)
	}
	changed := func(line int) string { return strings.Replace(lines[line-1], "xx", "xy", 1) }
	try := func(what string, file []string, good int, want string) {
		t.Helper()
		seen := 0
		err := Read(strings.NewReader(strings.Join(file, "\n")), func(e Event) {
			if seen++; e.Seq != int64(seen) {
				t.Errorf("%s: event %d came at place %d", what, e.Seq, seen)
			}
		})
		if seen != good || want == "" && err != nil || want != "" && (err == nil || !strings.HasPrefix(err.Error(), want)) {
			t.Errorf("%s: %d events and %v, want %d and %q", what, seen, err, good, want)
		}
	}
	try("a good file", lines, events, "")
	try("empty lines", slices.Insert(slices.Clone(lines), 200, "", " "), events, "")
	for _, line := range []int{1, 27, 200, events} {
		file := slices.Clone(lines)
		file[line-1] = changed(line)
		if line < events {
			file[events-1] = "not an event" // only the first mistake counts
		}
		try("a changed line", file, line-1, fmt.Sprintf("line %d: hash does not match", line))
		file[line-1] = strings.Replace(lines[line-1], "{", `{"more":1,`, 1)
		try("a line with more in it", file, line-1, fmt.Sprintf("line %d: holds something", line))
		if line < events {
			file[line-1], _ = event(line, "list_interfaces", before[line-1]) // right by itself
			try("another event in its place", file, line, fmt.Sprintf("line %d: prev_hash does not match", line+1))
			try("a missing line", slices.Delete(slices.Clone(lines), line-1, line), line-1, fmt.Sprintf("line %d: sequence %d, expected %d", line, line+1, line))
		}
	}
	try("a mistake behind empty lines", slices.Insert(append(slices.Clone(lines[:299]), changed(300)), 200, "", ""), 299, "line 302: hash does not match")
	try("a line that is too long", append(slices.Clone(lines), strings.Repeat("x", 5<<20)), events, fmt.Sprintf("line %d: bufio.Scanner: token too long", events+1))
	try("a mistake before a line that is too long", append(append(slices.Clone(lines[:398]), changed(399)), strings.Repeat("x", 5<<20)), 398, "line 399: hash does not match")
	for end := time.Now().Add(time.Minute); runtime.NumGoroutine() > running; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines stay behind", runtime.NumGoroutine()-running)
		}
	}
}

// ahead counts what was read of a file.
type ahead struct {
	from io.Reader
	n    int
}

func (a *ahead) Read(p []byte) (int, error) {
	n, err := a.from.Read(p)
	a.n += n
	return n, err
}

// A record with very long lines doesn't fill the memory of a computer with many processors.
func TestLongLines(t *testing.T) {
	const events, size = 10, 3_500_000
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(12))
	var file strings.Builder
	prev, filler := Genesis, strings.Repeat("x", size)
	for i := range events {
		e := Event{Seq: int64(i + 1), Time: time.Unix(0, 0).UTC(), Tool: "get_device_status", Args: json.RawMessage(`{"device":"` + filler + `"}`), PrevHash: prev}
		var err error
		if e.Hash, err = Hash(e); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		file.Write(b)
		file.WriteByte('\n')
		prev = e.Hash
	}
	source, seen, most := &ahead{from: strings.NewReader(file.String())}, 0, 0
	if err := Read(source, func(Event) {
		most = max(most, source.n-seen*size)
		seen++
	}); err != nil || seen != events {
		t.Fatalf("%d events, %v", seen, err)
	}
	if most > 28<<20 {
		t.Errorf("%d MB were read ahead", most>>20)
	}
}
