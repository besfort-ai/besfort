// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package devicejson reads the JSON that a device sends, with the same limits for every device. It counts what is in
// an answer before anything is made of it. Each connector for a device that speaks HTTP needs this. The check
// "large" in internal/connectortest looks for it.
package devicejson

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// TheMost ends each error about an answer with too much in it.
const TheMost = "the most the relay reads"

var (
	// ErrBusy means that the call ended while it waited for its turn. The device is not the reason.
	ErrBusy = errors.New("the relay was busy with other large answers")
	// ErrForm means that the answer is no JSON or not in the form that into has. Go's own error can quote the
	// device, so it is left out.
	ErrForm = errors.New("the answer is not in the form the relay expects")
)

// Read puts a whole answer into the value that into points to. It counts first, and a large answer waits for its turn.
// When the call was stopped or took too long, an answer in another form gives the error for that.
func Read(ctx context.Context, body []byte, into any) error {
	if err := TooMany(body); err != nil {
		return err
	}
	if len(body) > Large {
		if err := sdk.Room(ctx); err != nil {
			return fmt.Errorf("%w: %w", ErrBusy, err)
		}
	}
	if json.Unmarshal(body, into) != nil {
		// The device can see the end of a stopped call and still answer, with nothing in it. That isn't its fault.
		if err := ctx.Err(); err != nil {
			return devicetls.Error(err)
		}
		return ErrForm
	}
	return nil
}

// Large is from where on an answer waits for its turn, see Room in pkg/sdk. It is about 70 firewall rules.
const Large = 64 << 10

// The most in one answer. There is room for 6,000 policies with 250 values and 50 objects each, such as the
// names in a list.
const (
	MostEntries = 50_000
	MostObjects = 300_000
	MostValues  = 1_500_000
)

// TooMany counts the entries of the list in an answer, all objects and all values, before anything is made of them. It
// doesn't care whether the text is valid JSON: reading it finds that out.
func TooMany(body []byte) error {
	depth, entries, objects, values, quoted := 0, 0, 0, 0, false
	for i := 0; i < len(body); i++ {
		b := body[i]
		if quoted {
			switch b {
			case '\\':
				i++
			case '"':
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			values++
			if b == '{' {
				objects++
			}
		case '}', ']':
			depth--
		case ',':
			values++
			if depth == 2 { // the answer is an object, and its list is a field of it
				entries++
			}
		}
		if entries >= MostEntries {
			return fmt.Errorf("it has more than %d entries, "+TheMost, MostEntries)
		}
		if objects > MostObjects {
			return fmt.Errorf("it has more than %d objects, "+TheMost, MostObjects)
		}
		if values > MostValues {
			return fmt.Errorf("it has more than %d values, "+TheMost, MostValues)
		}
	}
	return nil
}
