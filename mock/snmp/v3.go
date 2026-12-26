// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"net/http"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// SetClock says how often the device has started, and for how many seconds it has run.
func (a *Agent) SetClock(boots, time int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.boots, a.time = boots, time
}

// SignWith signs all further answers with this password, or not at all when it is empty.
func (a *Agent) SignWith(password string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.forge, a.forged = true, password
}

// Replace puts another device with the same passwords in the place of this one.
func (a *Agent) Replace(engine string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Engine, a.keys = engine, nil
}

func (a *Agent) answerV3(in []byte, m *ber.Packet, h http.Handler) []byte {
	header := m.Children[1]
	flags := text(header.Children[2])[0]
	security, err := ber.DecodePacketErr([]byte(text(m.Children[2])))
	if err != nil {
		return nil
	}
	a.mu.Lock()
	boots, now := a.boots, a.time
	a.mu.Unlock()
	reply := func(level byte, pdu *ber.Packet) []byte { return a.sealV3(header.Children[0], level, boots, now, pdu) }
	report := func(level byte, reason int) []byte {
		row := sequence(oid(fmt.Sprintf("1.3.6.1.6.3.15.1.1.%d.0", reason)), application(1, []byte{1}))
		return reply(level, pdu(8, number(0), 0, row))
	}
	switch {
	case text(security.Children[0]) != a.Engine:
		return report(0, 4)
	case text(security.Children[3]) != a.User:
		return report(0, 3)
	case flags&3 != 3:
		return report(0, 1)
	}
	sum := text(security.Children[4])
	at := bytes.Index(in, []byte(sum))
	unsigned := bytes.Clone(in)
	clear(unsigned[at : at+len(sum)])
	if !hmac.Equal([]byte(sum), a.sum(unsigned)) {
		return report(0, 5)
	}
	if theirs := security.Children[2].Value.(int64); security.Children[1].Value.(int64) != boots || theirs < now-150 || theirs > now+150 {
		return report(1, 2)
	}
	plain := []byte(text(m.Children[3]))
	a.stream([]byte(text(security.Children[5])), security.Children[1].Value.(int64), security.Children[2].Value.(int64), false).XORKeyStream(plain, plain)
	scoped, err := ber.DecodePacketErr(plain)
	if err != nil || len(scoped.Children) != 3 {
		if a.Quiet {
			return nil
		}
		return report(0, 6)
	}
	a.mu.Lock()
	forge, forged := a.forge, a.forged
	a.mu.Unlock()
	answer := a.run(scoped.Children[2], h, min(int(header.Children[1].Value.(int64)), maxMessage)-200)
	switch {
	case forge && forged == "":
		return reply(0, answer)
	case forge:
		other := &Agent{User: a.User, Auth: a.Auth, AuthPassword: forged, Priv: a.Priv, PrivPassword: a.PrivPassword, Engine: a.Engine}
		return other.sealV3(header.Children[0], 3, boots, now, answer)
	}
	return reply(3, answer)
}

func (a *Agent) sealV3(id *ber.Packet, level byte, boots, now int64, pdu *ber.Packet) []byte {
	data, salt, user, zeros := sequence(octets(a.Engine), octets(""), pdu), "", "", ""
	if level > 0 {
		user, zeros = a.User, strings.Repeat("\x00", a.size())
	}
	if level&2 != 0 {
		s := make([]byte, 8)
		_, _ = rand.Read(s)
		b := data.Bytes()
		a.stream(s, boots, now, true).XORKeyStream(b, b)
		data, salt = octets(string(b)), string(s)
	}
	build := func(sum string) []byte {
		return sequence(number(3), sequence(id, number(65507), octets(string(level)), number(3)),
			octets(string(sequence(octets(a.Engine), number(boots), number(now), octets(user), octets(sum), octets(salt)).Bytes())), data).Bytes()
	}
	out := build(zeros)
	if level > 0 {
		out = build(string(a.sum(out)))
	}
	return out
}

func (a *Agent) hash() func() hash.Hash {
	return map[string]func() hash.Hash{"sha1": sha1.New, "sha224": sha256.New224, "sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New}[a.Auth]
}

func (a *Agent) size() int {
	return map[string]int{"sha1": 12, "sha224": 16, "sha256": 24, "sha384": 32, "sha512": 48}[a.Auth]
}

// key follows the steps of RFC 3414, appendix A.2.
func (a *Agent) key(password string) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if k := a.keys[password]; k != nil {
		return k
	}
	h := a.hash()()
	h.Write([]byte(strings.Repeat(password, 1<<20/len(password)+1)[:1<<20]))
	ku := string(h.Sum(nil))
	h.Reset()
	h.Write([]byte(ku + a.Engine + ku))
	if a.keys == nil {
		a.keys = map[string][]byte{}
	}
	a.keys[password] = h.Sum(nil)
	return a.keys[password]
}

func (a *Agent) sum(message []byte) []byte {
	h := hmac.New(a.hash(), a.key(a.AuthPassword))
	h.Write(message)
	return h.Sum(nil)[:a.size()]
}

func (a *Agent) stream(salt []byte, boots, now int64, encrypt bool) cipher.Stream {
	block, err := aes.NewCipher(a.key(a.PrivPassword)[:map[string]int{"aes128": 16, "aes256": 32}[a.Priv]])
	if err != nil {
		panic(err)
	}
	iv := make([]byte, 8, 16)
	binary.BigEndian.PutUint32(iv, uint32(boots))
	binary.BigEndian.PutUint32(iv[4:], uint32(now))
	iv = append(iv, salt...)
	if encrypt {
		return cipher.NewCFBEncrypter(block, iv) //nolint:staticcheck // RFC 3826 asks for it
	}
	return cipher.NewCFBDecrypter(block, iv) //nolint:staticcheck // RFC 3826 asks for it
}
