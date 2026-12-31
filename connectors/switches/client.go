// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package switches is the read-only connector for network switches of any brand. It reads the
// standard tables over SNMP, so it knows what a switch tells everybody, and nothing that only
// its maker's own interface has.
package switches

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/snmp"
)

// DeviceConfig says how to reach one switch.
type DeviceConfig struct {
	Name string
	SNMP snmp.Config
}

// Client reads one switch.
type Client struct {
	name, address string
	readable      bool // SNMPv2c: others on the network can read along
	oldSignIn     bool // SNMPv3 with SHA-1
	any           bool // any device, and not a switch
	snmp          interface {
		Open(context.Context) (*snmp.Session, error)
		RowByRow()
	}
	limit    time.Duration // for one question
	wait     func(context.Context, time.Duration) error
	unusable error // why nothing can be asked
}

// NewClient checks the config. It does not contact the switch.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("a switch needs a name")
	}
	if !isAddress(cfg.SNMP.Address) {
		return nil, fmt.Errorf("switch %s: address must be just a name or an IP address, or host:port", cfg.Name)
	}
	c, err := snmp.NewClient(cfg.SNMP)
	if err != nil {
		return nil, fmt.Errorf("switch %s: %w", cfg.Name, err)
	}
	return &Client{name: cfg.Name, address: cfg.SNMP.Address, readable: cfg.SNMP.Community != "", oldSignIn: cfg.SNMP.Community == "" && cfg.SNMP.Auth == "sha1", limit: readTime, wait: pause, snmp: c}, nil
}

// GeneralSupport stands on every answer of a device that the relay has no reader of its own for.
const GeneralSupport = "General support. A value can be missing or wrong, so compare important ones with the device."

// SetGeneral says that this can be any device, and not only a switch.
func (c *Client) SetGeneral() {
	c.any = true
	if c.snmp != nil {
		c.snmp.RowByRow()
	}
}

func (c *Client) support() string {
	if c.any {
		return GeneralSupport
	}
	return ""
}

// what is how a text calls the device.
func (c *Client) what() string {
	if c.any {
		return "device"
	}
	return "switch"
}

// Name is the switch's name in the relay.
func (c *Client) Name() string { return c.name }

// Unusable is a switch that can't be asked, for example because its password is missing. It stays
// in the list of devices, and every question to it ends with this error.
func Unusable(name, address string, why error) *Client {
	if !isAddress(address) {
		address = "" // the list shows no address that is not a right one
	}
	return &Client{name: name, address: address, unusable: why}
}

// Unencrypted says that the config sets SNMPv2c for this switch. It is for an [Unusable] one, so that
// the list of devices says it there, too.
func (c *Client) Unencrypted() *Client {
	c.readable = true
	return c
}

// isAddress says whether this is an IP address or can be the name of a computer, with or without a port.
func isAddress(s string) bool {
	if host, port, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
		s = host
	}
	if ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		return ip.Zone() == "" || hostName.MatchString(ip.Zone())
	}
	return len(s) < 254 && hostName.MatchString(s)
}

var hostName = regexp.MustCompile(`^[\pL\pN_-]+(\.[\pL\pN_-]+)*\.?$`)

// reading is one tool call. It notes what the switch does not offer.
type reading struct {
	*snmp.Session
	ctx     context.Context
	missing []string
	size    int
	// The names of the interfaces, once read. They stay the same for one question, also when somebody
	// changes one meanwhile.
	interfaceNames []*Interface
}

// maxAnswer is how many bytes of names and numbers one answer holds. A few KB from a hostile switch
// could become GB otherwise. The AI client gets less than this anyway.
const maxAnswer = 1 << 20

// grows counts what goes into the answer.
func (r *reading) grows(bytes int) error {
	if r.size += bytes; r.size > maxAnswer {
		return fmt.Errorf("%w: the answer would be too long; ask for fewer items with limit", snmp.ErrIncomplete)
	}
	return r.ctx.Err()
}

// readTime ends a question to a switch that goes on answering, also when the caller has no limit.
const readTime = 2 * time.Minute

// tooLong is a switch that still answered when the time for the whole question was over.
type tooLong struct {
	error
	what string
}

func (t tooLong) Error() string {
	return "it did not give the whole answer in time. A large or busy " + t.what + " can need longer than the relay waits, which is 2 minutes at most. Ask again when it is less busy"
}

func (t tooLong) Unwrap() error { return t.error }

func (c *Client) read(ctx context.Context, run func(*reading) error) (missing []string, err error) {
	ctx, stop := context.WithTimeout(ctx, c.limit)
	defer stop()
	s, err := c.snmp.Open(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", c.what(), c.name, err)
	}
	defer s.Close()
	r := &reading{Session: s, ctx: ctx}
	if err := run(r); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = tooLong{err, c.what()}
		}
		return nil, fmt.Errorf("%s %s: %w", c.what(), c.name, err)
	}
	return r.missing, nil
}

// lacks notes something the switch does not offer.
func (r *reading) lacks(what string) {
	if !slices.Contains(r.missing, what) {
		r.missing = append(r.missing, what)
	}
}

// field is something that a switch may not offer for any of its rows.
type field[T any] struct {
	what string
	has  func(T) bool
}

// noted notes each field that no row has.
func noted[T any](r *reading, rows []T, fields []field[T]) {
	for _, f := range fields {
		if !slices.ContainsFunc(rows, f.has) {
			r.lacks(f.what)
		}
	}
}

// column is one column of a table. Exactly one of the functions gets its values.
type column struct {
	oid    snmp.OID
	number func(index snmp.OID, n uint64)
	octets func(index snmp.OID, b []byte)
	any    func(index snmp.OID, v snmp.Value)
	// timed is for names that start with a time. Some switches list the same rows again for
	// every point in time since their start, which would never end. So the first row that comes
	// back is the end, and the functions don't get to see the time.
	timed bool
}

// columns reads several columns together. The functions get the values of the first column
// first, then those of the second.
func (r *reading) columns(all ...column) error {
	type cell struct {
		index snmp.OID
		value snmp.Value
	}
	cells := make([][]cell, len(all))
	seen := make([]map[string]bool, len(all))
	var tables []snmp.OID
	for i, c := range all {
		tables, seen[i] = append(tables, c.oid), map[string]bool{}
	}
	if err := r.WalkAll(tables, func(n int, index snmp.OID, v snmp.Value) error {
		if all[n].timed {
			index = index[1:]
			if key := index.String(); seen[n][key] {
				return snmp.Stop
			} else {
				seen[n][key] = true
			}
		}
		cells[n] = append(cells[n], cell{index, v})
		return nil
	}); err != nil {
		return err
	}
	for i, c := range all {
		for _, cell := range cells[i] {
			n, isNumber := number(cell.value)
			switch {
			case c.number != nil && isNumber:
				c.number(cell.index, n)
			case c.any != nil:
				c.any(cell.index, cell.value)
			case c.octets != nil && cell.value.Kind == snmp.Octets:
				c.octets(cell.index, cell.value.Bytes)
			}
		}
	}
	return nil
}

func number(v snmp.Value) (uint64, bool) {
	switch v.Kind {
	case snmp.Integer:
		return uint64(max(v.Int, 0)), v.Int >= 0
	case snmp.Counter32, snmp.Gauge32, snmp.TimeTicks, snmp.Counter64:
		return v.Uint, true
	}
	return 0, false
}

// text makes a readable text of what a switch sends. Older ones don't send UTF-8.
func text(b []byte) string {
	if len(b) > maxText { // only a start could hold half of a secret, which nobody knows as one
		return fmt.Sprintf("(a text of %d bytes, more than SNMP allows)", len(b))
	}
	b = []byte(strings.TrimRight(string(b), "\x00"))
	if utf8.Valid(b) {
		return strings.TrimSpace(string(b))
	}
	var s strings.Builder
	for _, c := range b {
		s.WriteRune(rune(c))
	}
	return strings.TrimSpace(s.String())
}

func textOf(b []byte) *string {
	s := text(b)
	return &s
}

// maxText is the longest text that the standards allow for anything the relay reads.
const maxText = 255

// mac writes an address in the usual form, or nothing when it is none.
func mac[T byte | uint32](b []T) string {
	if len(b) != 6 {
		return ""
	}
	parts := make([]string, 6)
	for i, n := range b {
		if uint32(n) > 255 {
			return ""
		}
		parts[i] = fmt.Sprintf("%02x", n)
	}
	return strings.Join(parts, ":")
}

// ip reads an address with its family in front, as LLDP writes it.
func ip(family uint32, b []byte) string {
	a, ok := netip.AddrFromSlice(b)
	if !ok || (family == 1) != a.Is4() || family != 1 && family != 2 {
		return ""
	}
	return a.String()
}

// one returns the only number of an index, or 0.
func one(index snmp.OID) uint32 {
	if len(index) != 1 {
		return 0
	}
	return index[0]
}
