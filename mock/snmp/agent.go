// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package snmp simulates the SNMP part of a device. It shares no code with the relay's own SNMP
// package, so a mistake there is not made here a second time.
package snmp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Agent answers over SNMPv2c when it has a community, and over SNMPv3 when it has a user.
type Agent struct {
	Community                              string
	User, Auth, AuthPassword, PrivPassword string // Auth is sha1, sha224, sha256, sha384 or sha512
	Priv                                   string // aes128 or aes256
	Engine                                 string
	Quiet                                  bool // says nothing when it can't decrypt a request, as Net-SNMP does
	Twice                                  bool // every answer arrives two times
	OnlyV1                                 bool // knows only SNMPv1, with the community
	V1                                     bool // answers SNMPv1 too

	mu          sync.Mutex
	change      func(answer []byte) []byte
	boots, time int64
	keys        map[string][]byte
	seen        []string
	forge       bool
	forged      string
}

// SetChange lets f see every answer before it goes out. What f returns is sent, nothing for nil.
func (a *Agent) SetChange(f func(answer []byte) []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.change = f
}

// Seen returns the kinds of all requests so far that the device accepted.
func (a *Agent) Seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seen...)
}

// Answer is what a handler sends, as JSON.
type Answer struct {
	Rows []Row `json:"rows"`
}

// Row is one value. Type is int, text, hex, oid, ip, counter, gauge, ticks, counter64,
// nothing or end.
type Row struct {
	OID   any `json:"oid"`
	Type  any `json:"type"`
	Value any `json:"value"`
}

var requests = map[ber.Tag]string{0: "get", 1: "next", 3: "set", 5: "bulk"}

// maxMessage is the most the agent sends at once. macOS refuses more than 9,216 bytes in one UDP
// message unless a program asks for more.
const maxMessage = 8000

// Serve answers what arrives on conn until it is closed. A request that reads becomes
// GET /get?oid=..., /next?oid=... or /bulk?oid=...&rows=..., everything else a POST. h answers
// with JSON (see Answer). Any code but 200 becomes an SNMP error.
func (a *Agent) Serve(conn net.PacketConn, h http.Handler) {
	in := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(in)
		if err != nil {
			return
		}
		if out := a.answer(bytes.Clone(in[:n]), h); out != nil {
			a.mu.Lock()
			change := a.change
			a.mu.Unlock()
			if change != nil {
				out = change(out)
			}
			if out != nil {
				_, _ = conn.WriteTo(out, from)
				if a.Twice {
					_, _ = conn.WriteTo(out, from)
				}
			}
		}
	}
}

func (a *Agent) answer(in []byte, h http.Handler) (out []byte) {
	defer func() {
		if recover() != nil { // a message that is not SNMP
			out = []byte{0x30, 0x20, 0x02}
		}
	}()
	m, err := ber.DecodePacketErr(in)
	if err != nil {
		return nil
	}
	version := m.Children[0].Value.(int64)
	if a.OnlyV1 && version != 0 {
		return nil // as real devices do
	}
	switch version {
	case 0, 1:
		if version == 0 && !a.OnlyV1 && !a.V1 || a.Community == "" || text(m.Children[1]) != a.Community {
			return nil // as real devices do
		}
		return sequence(number(version), octets(a.Community), a.run(m.Children[2], h, maxMessage)).Bytes()
	case 3:
		if a.User != "" {
			return a.answerV3(in, m, h)
		}
	}
	return nil
}

// run asks the handler and builds the answer, with as many rows as fit into limit bytes.
func (a *Agent) run(request *ber.Packet, h http.Handler, limit int) (answer *ber.Packet) {
	defer func() {
		if recover() != nil { // a handler that breaks off. With SNMPv3 the device signs even this
			answer = octets("broken")
		}
	}()
	kind, known := requests[request.Tag]
	if !known {
		kind = fmt.Sprint("request", request.Tag)
	}
	a.mu.Lock()
	a.seen = append(a.seen, kind)
	a.mu.Unlock()
	q, method := url.Values{}, http.MethodGet
	for _, row := range request.Children[3].Children {
		q.Add("oid", fmt.Sprint(row.Children[0].Value))
	}
	switch kind {
	case "get", "next":
	case "bulk":
		q.Set("rows", fmt.Sprint(request.Children[2].Value))
	default:
		method = http.MethodPost
	}
	address := "/" + kind + "?" + q.Encode()
	r, err := http.NewRequest(method, address, http.NoBody)
	if err != nil {
		panic(err)
	}
	r.RequestURI = address
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var got Answer
	body := json.NewDecoder(rec.Body)
	body.UseNumber() // a large counter must stay exact
	if rec.Code == http.StatusRequestEntityTooLarge {
		return pdu(2, request.Children[0], 1)
	}
	if rec.Code == http.StatusGone {
		return pdu(2, request.Children[0], 2)
	}
	if err := body.Decode(&got); err != nil || rec.Code != http.StatusOK {
		return pdu(2, request.Children[0], 5)
	}
	var rows []*ber.Packet
	size := 0
	for _, row := range got.Rows {
		p := sequence(oid(fmt.Sprint(row.OID)), row.value())
		if size += len(p.Bytes()); size > limit {
			if len(rows) == 0 || kind != "bulk" {
				return pdu(2, request.Children[0], 1)
			}
			break
		}
		rows = append(rows, p)
	}
	return pdu(2, request.Children[0], 0, rows...)
}

func (r Row) value() *ber.Packet {
	v := fmt.Sprint(r.Value)
	unsigned := func(tag ber.Tag) *ber.Packet {
		n, ok := new(big.Int).SetString(v, 10)
		if !ok {
			return octets(v)
		}
		return application(tag, append([]byte{0}, n.Bytes()...))
	}
	switch r.Type {
	case "int":
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return number(n)
		}
	case "hex":
		if b, err := hex.DecodeString(v); err == nil {
			return octets(string(b))
		}
	case "oid":
		return oid(v)
	case "ip":
		if ip := net.ParseIP(v).To4(); ip != nil {
			return application(0, ip)
		}
	case "counter":
		return unsigned(1)
	case "gauge":
		return unsigned(2)
	case "ticks":
		return unsigned(3)
	case "counter64":
		return unsigned(6)
	case "nothing":
		return ber.Encode(ber.ClassContext, ber.TypePrimitive, 0, nil, "")
	case "end":
		return ber.Encode(ber.ClassContext, ber.TypePrimitive, 2, nil, "")
	}
	return octets(v)
}

func pdu(tag ber.Tag, id *ber.Packet, status int64, rows ...*ber.Packet) *ber.Packet {
	p := ber.Encode(ber.ClassContext, ber.TypeConstructed, tag, nil, "")
	for _, c := range []*ber.Packet{id, number(status), number(0), sequence(rows...)} {
		p.AppendChild(c)
	}
	return p
}

func sequence(parts ...*ber.Packet) *ber.Packet {
	p := ber.NewSequence("")
	for _, c := range parts {
		p.AppendChild(c)
	}
	return p
}

func number(v int64) *ber.Packet {
	return ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, v, "")
}

func octets(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

// oid also takes a text that is no name, and sends it as it is.
func oid(s string) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypePrimitive, ber.TagObjectIdentifier, nil, "")
	if name := encoded(s); name != nil {
		p.Data.Write(name)
	} else {
		p.Data.WriteString(s)
	}
	return p
}

// encoded is a name as it goes over the network, and nil when s is none. The tests send millions of them, and the
// function of the library is slow.
func encoded(s string) []byte {
	if len(s) >= 1000 {
		return nil
	}
	out, first, at := make([]byte, 0, len(s)), uint64(0), 0
	for part := range strings.SplitSeq(s, ".") {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil
		}
		if at++; at == 1 {
			first = n
			continue
		} else if at == 2 { // the first two share one number
			n += 40 * first
		}
		for shift := 28; shift > 0; shift -= 7 {
			if n>>shift > 0 {
				out = append(out, byte(n>>shift)|0x80)
			}
		}
		out = append(out, byte(n&0x7f))
	}
	if at < 2 {
		return nil
	}
	return out
}

func application(tag ber.Tag, value []byte) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypePrimitive, tag, nil, "")
	p.Data.Write(value)
	return p
}

func text(p *ber.Packet) string { return p.Data.String() }
