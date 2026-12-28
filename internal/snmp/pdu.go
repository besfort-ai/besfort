// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"errors"
	"fmt"
	"math"
	"slices"
)

// The requests this package knows. All three only read. A request that changes a device is
// not among them, and nothing here can write one.
const (
	getRequest = 0xa0
	getNext    = 0xa1
	getBulk    = 0xa5
)

// What a device may answer.
const (
	tagResponse = 0xa2
	tagReport   = 0xa8
)

// Kind is the type of a value.
type Kind byte

// The types of values (RFC 2578, section 7.1), and the three ways to say that there is none.
const (
	Integer        Kind = tagInteger
	Octets         Kind = tagOctets
	ObjectID       Kind = tagOID
	IPAddress      Kind = 0x40
	Counter32      Kind = 0x41
	Gauge32        Kind = 0x42
	TimeTicks      Kind = 0x43
	Opaque         Kind = 0x44
	Counter64      Kind = 0x46
	noSuchObject   Kind = 0x80
	noSuchInstance Kind = 0x81
	endOfView      Kind = 0x82
)

// Value is what the device says about one name. The text of a device is untrusted.
type Value struct {
	Kind  Kind
	Int   int64  // Integer
	Uint  uint64 // Counter32, Gauge32, TimeTicks, Counter64
	Bytes []byte // Octets, IPAddress, Opaque
	OID   OID    // ObjectID
}

// Exists reports whether the device has this value. It also has none when the user or the
// community may not read it: SNMP doesn't tell these two apart.
func (v Value) Exists() bool {
	return v.Kind != 0 && v.Kind != noSuchObject && v.Kind != noSuchInstance && v.Kind != endOfView
}

// Row is a value with its name.
type Row struct {
	OID   OID
	Value Value
}

// statusError is an answer that says why there is none.
type statusError int64

const (
	tooBig     = 1
	noSuchName = 2 // from the first version of SNMP. Some devices still say it when one of the values isn't there
	general    = 5
)

func (e statusError) Error() string {
	switch e {
	case tooBig:
		return "the device says that the answer does not fit into one message"
	case 6, 16:
		return "the device does not let this user or community read here"
	}
	return fmt.Sprintf("the device answered with error %d", int64(e))
}

type request struct {
	kind        byte
	id          int64
	names       []OID
	repetitions int64 // for getBulk
}

func (r request) encode() ([]byte, error) {
	if r.kind != getRequest && r.kind != getNext && r.kind != getBulk {
		return nil, errors.New("snmp: this package only reads")
	}
	var rows [][]byte
	for _, o := range r.names {
		rows = append(rows, wrap(tagSequence, o.encode(), []byte{tagNull, 0}))
	}
	second := int64(0) // the place of an error, or the number of rows for getBulk
	if r.kind == getBulk {
		second = r.repetitions
	}
	return wrap(r.kind, integer(r.id), integer(0), integer(second), wrap(tagSequence, rows...)), nil
}

type answer struct {
	kind byte
	id   int64
	rows []Row
}

// readPDU reads an answer. An error of the type statusError comes with the answer's id.
func readPDU(r *reader) (answer, error) {
	kind, body, err := r.next()
	if err != nil || kind != tagResponse && kind != tagReport {
		return answer{}, errMalformed
	}
	a, in := answer{kind: kind}, &reader{body}
	if a.id, err = in.number(math.MinInt32, math.MaxInt32); err != nil {
		return a, err
	}
	status, err := in.number(0, math.MaxInt32)
	if err != nil {
		return a, err
	}
	if _, err := in.number(0, math.MaxInt32); err != nil {
		return a, err
	}
	if status != 0 {
		return a, statusError(status)
	}
	list, err := in.within(tagSequence)
	if err != nil {
		return a, err
	}
	for len(list.rest) > 0 {
		one, err := list.within(tagSequence)
		if err != nil {
			return a, err
		}
		name, err := one.expect(tagOID)
		if err != nil {
			return a, err
		}
		var row Row
		if row.OID, err = decodeOID(name); err != nil {
			return a, err
		}
		tag, body, err := one.next()
		if err != nil {
			return a, err
		}
		if row.Value, err = value(tag, body); err != nil {
			return a, err
		}
		a.rows = append(a.rows, row)
	}
	return a, nil
}

func value(tag byte, body []byte) (v Value, err error) {
	v.Kind = Kind(tag)
	switch v.Kind {
	case Integer:
		v.Int, err = signed(body)
	case Counter32, Gauge32, TimeTicks:
		v.Uint, err = unsigned(body, 32)
	case Counter64:
		v.Uint, err = unsigned(body, 64)
	case ObjectID:
		v.OID, err = decodeOID(body)
	case Octets, IPAddress, Opaque:
		v.Bytes = slices.Clone(body)
	case noSuchObject, noSuchInstance, endOfView, tagNull:
		if v.Kind == tagNull {
			v.Kind = 0
		}
	default:
		err = errMalformed
	}
	return v, err
}
