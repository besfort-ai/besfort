// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- only for a switch that has nothing better, see digests
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"slices"
	"time"
)

// Sign-in and encryption of SNMPv3 (RFC 3414): SHA-2 after RFC 7860, AES after RFC 3826. SHA-1 is
// there for a device that has nothing better, when somebody writes it into the config.

const (
	flagAuth       = 1
	flagPriv       = 2
	flagReportable = 4
	securityModel  = 3 // the user-based one

	// wantMessage is the largest answer to ask for. It fits into one packet on the network, because
	// many firewalls drop the parts of larger ones.
	wantMessage = 1400
	timeWindow  = 150 // seconds, RFC 3414, section 2.2.3
)

type digest struct {
	new  func() hash.Hash
	size int // bytes of the sum that go into a message
}

var digests = map[string]digest{
	"sha1":   {sha1.New, 12},
	"sha224": {sha256.New224, 16},
	"sha256": {sha256.New, 24},
	"sha384": {sha512.New384, 32},
	"sha512": {sha512.New, 48},
}

var keySizes = map[string]int{"aes128": 16, "aes256": 32}

// stretch makes a key from a password (RFC 3414, section 2.6).
func (d digest) stretch(password string) []byte {
	h := d.new()
	block := bytes.Repeat([]byte(password), 1+4096/len(password))
	for left := 1 << 20; left > 0; {
		n := min(left, len(block)/len(password)*len(password))
		h.Write(block[:n])
		left -= n
	}
	return h.Sum(nil)
}

// localize makes the key for one device, so that no device learns the key of another.
func (d digest) localize(key, engine []byte) []byte {
	h := d.new()
	h.Write(key)
	h.Write(engine)
	h.Write(key)
	return h.Sum(nil)
}

func (d digest) sum(key, message []byte) []byte {
	h := hmac.New(d.new, key)
	h.Write(message)
	return h.Sum(nil)[:d.size]
}

// engine is what the relay knows about the SNMP part of one device.
type engine struct {
	id        []byte
	auth      []byte // key
	priv      cipher.Block
	boots     int64
	time      int64 // the latest the device said
	heard     time.Time
	confirmed bool // boots and time came with a valid sum
}

func (e *engine) now() int64 {
	return min(e.time+int64(time.Since(e.heard)/time.Second), math.MaxInt32)
}

func newEngine(cfg *Config, id []byte, boots, at int64) (*engine, error) {
	d := digests[cfg.Auth]
	priv, err := aes.NewCipher(d.localize(d.stretch(cfg.PrivPassword), id)[:keySizes[cfg.Priv]])
	if err != nil {
		return nil, fmt.Errorf("snmp: %w", err)
	}
	return &engine{id: slices.Clone(id), auth: d.localize(d.stretch(cfg.AuthPassword), id), priv: priv, boots: boots, time: at, heard: time.Now()}, nil
}

// The parts of a message that say who sends it and how it is protected.
type security struct {
	engine      []byte
	boots, time int64
	user        []byte
	sum, salt   []byte
}

func (s security) encode() []byte {
	return octets(wrap(tagSequence, octets(s.engine), integer(s.boots), integer(s.time), octets(s.user), octets(s.sum), octets(s.salt)))
}

func v3Message(id int64, flags byte, s security, data []byte) []byte {
	header := wrap(tagSequence, integer(id), integer(wantMessage), octets([]byte{flags}), integer(securityModel))
	return wrap(tagSequence, integer(3), header, s.encode(), data)
}

func scoped(engine, pdu []byte) []byte {
	return wrap(tagSequence, octets(engine), octets(nil), pdu)
}

// question asks a device for its id, boots and time. It names no user and holds nothing else.
func question(id int64) ([]byte, error) {
	pdu, err := request{kind: getRequest, id: id}.encode()
	return v3Message(id, flagReportable, security{}, scoped(nil, pdu)), err
}

// seal encrypts and signs a request.
func (e *engine) seal(cfg *Config, id int64, pdu []byte) []byte {
	d, s := digests[cfg.Auth], security{engine: e.id, boots: e.boots, time: e.now(), user: []byte(cfg.User), salt: make([]byte, 8)}
	_, _ = rand.Read(s.salt) // never fails, and 64 random bits don't repeat in the life of a key
	data := scoped(e.id, pdu)
	cipher.NewCFBEncrypter(e.priv, e.iv(s)).XORKeyStream(data, data) //nolint:staticcheck // RFC 3826 asks for CFB, and the sum protects the message
	s.sum = make([]byte, d.size)
	s.sum = d.sum(e.auth, v3Message(id, flagAuth|flagPriv|flagReportable, s, octets(data)))
	return v3Message(id, flagAuth|flagPriv|flagReportable, s, octets(data))
}

func (e *engine) iv(s security) []byte {
	iv := binary.BigEndian.AppendUint32(nil, uint32(s.boots)) //nolint:gosec // between 0 and 2^31-1, as RFC 3414 asks
	iv = binary.BigEndian.AppendUint32(iv, uint32(s.time))    //nolint:gosec // the same
	return append(iv, s.salt...)
}

// sealed is an answer before its sum is checked.
type sealed struct {
	security
	id      int64
	flags   byte
	message []byte
	data    reader // starts at the data
}

func readV3(message []byte) (*sealed, error) {
	outer := &reader{message}
	all, err := outer.within(tagSequence)
	if err != nil || len(outer.rest) > 0 {
		return nil, errMalformed
	}
	if _, err := all.number(3, 3); err != nil {
		return nil, err
	}
	header, err := all.within(tagSequence)
	if err != nil {
		return nil, err
	}
	m := &sealed{message: message}
	if m.id, err = header.number(0, math.MaxInt32); err != nil {
		return nil, err
	}
	if _, err = header.number(484, math.MaxInt32); err != nil {
		return nil, err
	}
	flags, err := header.expect(tagOctets)
	if err != nil || len(flags) != 1 {
		return nil, errMalformed
	}
	m.flags = flags[0]
	if _, err = header.number(securityModel, securityModel); err != nil {
		return nil, err
	}
	params, err := all.expect(tagOctets)
	if err != nil {
		return nil, err
	}
	in, err := (&reader{params}).within(tagSequence)
	if err != nil {
		return nil, err
	}
	m.engine, err = in.expect(tagOctets)
	if err == nil {
		m.boots, err = in.number(0, math.MaxInt32)
	}
	if err == nil {
		m.time, err = in.number(0, math.MaxInt32)
	}
	if err == nil {
		m.user, err = in.expect(tagOctets)
	}
	if err == nil {
		m.sum, err = in.expect(tagOctets)
	}
	if err == nil {
		m.salt, err = in.expect(tagOctets)
	}
	m.data = *all
	return m, err
}

var (
	errForged = errors.New("the answer does not carry the right signature, so it is not used")
	errOld    = fmt.Errorf("%w: it is an old one", errForged)
)

// verify checks the sum and the time of an answer. No value from an answer counts before that. After
// errOld the sum was right.
func (e *engine) verify(cfg *Config, m *sealed) error {
	d := digests[cfg.Auth]
	if m.flags&flagAuth == 0 || len(m.sum) != d.size || !bytes.Equal(m.engine, e.id) || string(m.user) != cfg.User {
		return errForged
	}
	sum := slices.Clone(m.sum)
	clear(m.sum) // a part of m.message, where the sum counts as zeros
	if !hmac.Equal(sum, d.sum(e.auth, m.message)) {
		return errForged
	}
	switch {
	case m.boots == math.MaxInt32: // RFC 3414, section 3.2, step 7
		return errOld
	case !e.confirmed, m.boots > e.boots, m.boots == e.boots && m.time > e.time:
		e.boots, e.time, e.heard, e.confirmed = m.boots, m.time, time.Now(), true
	case m.boots < e.boots || m.time < e.now()-timeWindow:
		return errOld
	}
	return nil
}

// open decrypts a verified answer.
func (e *engine) open(m *sealed) (*reader, error) {
	if m.flags&flagPriv == 0 {
		return m.data.within(tagSequence)
	}
	data, err := m.data.expect(tagOctets)
	if err != nil || len(m.salt) != 8 {
		return nil, errMalformed
	}
	plain := make([]byte, len(data))
	cipher.NewCFBDecrypter(e.priv, e.iv(m.security)).XORKeyStream(plain, data) //nolint:staticcheck // as in seal
	return (&reader{plain}).within(tagSequence)
}

// inner skips what stands in front of the PDU.
func inner(r *reader) (*reader, error) {
	for range 2 { // the engine and the context
		if _, err := r.expect(tagOctets); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// reports are the reasons a device gives when it does not accept a message (RFC 3414, section 5).
var reports = OID{1, 3, 6, 1, 6, 3, 15, 1, 1}

const (
	reportLevel = iota + 1
	reportTime
	reportUser
	reportEngine
	reportSum
	reportDecryption
)

func reported(a answer) uint32 {
	if a.kind != tagReport || len(a.rows) != 1 || !a.rows[0].OID.In(reports) {
		return 0
	}
	return a.rows[0].OID[len(reports)]
}
