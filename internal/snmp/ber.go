// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// The tags of BER that SNMP uses (RFC 3416 and RFC 3417, section 8).
const (
	tagInteger  = 0x02
	tagOctets   = 0x04
	tagNull     = 0x05
	tagOID      = 0x06
	tagSequence = 0x30
)

var errMalformed = errors.New("the answer is not valid SNMP; check that the address and the port are those of the device's SNMP, and update the device. If it stays so, the relay can't read this device over SNMP")

// OID names one value or one table of a device.
type OID []uint32

// ParseOID reads the usual form, such as 1.3.6.1.2.1.1.1.0.
func ParseOID(s string) (OID, error) {
	var o OID
	for part := range strings.SplitSeq(s, ".") {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("snmp: %q is not an object identifier", s)
		}
		o = append(o, uint32(n))
	}
	if len(o) < 2 || len(o) > maxOIDParts || o[0] > 2 || o[0] < 2 && o[1] > 39 || o[1] > math.MaxUint32-80 {
		return nil, fmt.Errorf("snmp: %q is not an object identifier", s)
	}
	return o, nil
}

// MustOID is ParseOID for names that stand in the code.
func MustOID(s string) OID {
	o, err := ParseOID(s)
	if err != nil {
		panic(err)
	}
	return o
}

func (o OID) String() string {
	parts := make([]string, len(o))
	for i, n := range o {
		parts[i] = strconv.FormatUint(uint64(n), 10)
	}
	return strings.Join(parts, ".")
}

// In reports whether o lies below table.
func (o OID) In(table OID) bool {
	return len(o) > len(table) && slices.Equal(o[:len(table)], table)
}

const maxOIDParts = 128 // RFC 3416, section 4.1

func wrap(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	default: // a datagram holds at most 65535 bytes
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func integer(v int64) []byte {
	b := []byte{byte(v)} //nolint:gosec // the lowest eight bits are meant
	for v > 127 || v < -128 {
		v >>= 8
		b = append(b, byte(v)) //nolint:gosec // the same
	}
	slices.Reverse(b)
	return wrap(tagInteger, b)
}

func octets(b []byte) []byte { return wrap(tagOctets, b) }

func (o OID) encode() []byte {
	var b []byte
	for i, n := range o[1:] {
		v := uint64(n)
		if i == 0 {
			v += 40 * uint64(o[0])
		}
		part := []byte{byte(v & 0x7f)}
		for v >>= 7; v > 0; v >>= 7 {
			part = append(part, byte(v&0x7f)|0x80)
		}
		slices.Reverse(part)
		b = append(b, part...)
	}
	return wrap(tagOID, b)
}

// reader takes one element after the other. What it returns is a part of the message, not a copy.
type reader struct{ rest []byte }

func (r *reader) next() (tag byte, body []byte, err error) {
	if len(r.rest) < 2 {
		return 0, nil, errMalformed
	}
	tag, n, at := r.rest[0], int(r.rest[1]), 2
	if n >= 0x80 {
		size := n & 0x7f
		if size == 0 || size > 4 || len(r.rest) < 2+size {
			return 0, nil, errMalformed
		}
		n, at = 0, 2+size
		for _, b := range r.rest[2:at] {
			n = n<<8 | int(b)
		}
	}
	if n < 0 || n > len(r.rest)-at {
		return 0, nil, errMalformed
	}
	body, r.rest = r.rest[at:at+n], r.rest[at+n:]
	return tag, body, nil
}

func (r *reader) expect(want byte) ([]byte, error) {
	tag, body, err := r.next()
	if err == nil && tag != want {
		err = errMalformed
	}
	return body, err
}

// within reads an element that holds others.
func (r *reader) within(tag byte) (*reader, error) {
	body, err := r.expect(tag)
	return &reader{body}, err
}

// number reads an INTEGER between low and high.
func (r *reader) number(low, high int64) (int64, error) {
	body, err := r.expect(tagInteger)
	if err != nil {
		return 0, err
	}
	v, err := signed(body)
	if err != nil || v < low || v > high {
		return 0, errMalformed
	}
	return v, nil
}

func signed(b []byte) (int64, error) {
	if len(b) == 0 || len(b) > 8 {
		return 0, errMalformed
	}
	v := int64(int8(b[0])) //nolint:gosec // the first bit is the sign
	for _, c := range b[1:] {
		v = v<<8 | int64(c)
	}
	return v, nil
}

// unsigned reads a counter of at most this many bits. Some devices leave out the zero byte in
// front of a large number, so that it looks negative.
func unsigned(b []byte, bits int) (uint64, error) {
	if len(b) == bits/8+1 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 || len(b) > bits/8 {
		return 0, errMalformed
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v, nil
}

func decodeOID(b []byte) (OID, error) {
	if len(b) == 0 || b[len(b)-1]&0x80 != 0 {
		return nil, errMalformed
	}
	var o OID
	var v uint64
	for _, c := range b {
		v = v<<7 | uint64(c&0x7f)
		if v > math.MaxUint32 {
			return nil, errMalformed
		}
		if c&0x80 != 0 {
			continue
		}
		if len(o) == 0 {
			first := min(v/40, 2)
			o, v = append(o, uint32(first)), v-40*first
		}
		if len(o) == maxOIDParts {
			return nil, errMalformed
		}
		o, v = append(o, uint32(v)), 0
	}
	return o, nil
}
