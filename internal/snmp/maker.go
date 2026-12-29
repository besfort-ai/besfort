// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"time"
)

// AskMaker asks whatever is at this address for its SNMPv3 id, and returns the number of the maker in it, as the IANA gives
// them out. The question is the first one of SNMPv3: it names no user and holds no password. ok says whether something
// answered. Somebody can set the id by hand, so the number is a hint, and it is 0 when the id has none.
func AskMaker(ctx context.Context, address string, wait time.Duration) (maker uint32, ok bool) {
	s, err := newClient(Config{Address: address, Timeout: wait}).Open(ctx)
	if err != nil {
		return 0, false
	}
	defer s.Close()
	id := int64(rand.Int32()) //nolint:gosec // it only tells answers apart
	message, err := question(id)
	if err != nil {
		return 0, false
	}
	m, err := exchange(s, message, nil, func(in []byte) (*sealed, error) {
		m, err := readV3(slices.Clone(in))
		if err != nil || m.id != id {
			return nil, errNotMine
		}
		return m, nil
	})
	if err != nil {
		return 0, false
	}
	if len(m.engine) < 5 || m.engine[0]&0x80 == 0 { // RFC 3411, section 5: without this bit it has another form
		return 0, true
	}
	return binary.BigEndian.Uint32(m.engine) &^ (1 << 31), true
}
