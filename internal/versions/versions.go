// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package versions is for the text with which a device names its version. A device can write there what it wants, also something
// that is no text at all. That never keeps the relay from reading the rest.
package versions

import "encoding/json"

// Text takes the version out of any answer: a text, the first text in a list, and nothing out of everything else.
type Text string

// UnmarshalJSON never fails.
func (t *Text) UnmarshalJSON(b []byte) error {
	*t = ""
	var one string
	if json.Unmarshal(b, &one) == nil {
		*t = Text(one)
		return nil
	}
	var all []json.RawMessage
	if json.Unmarshal(b, &all) == nil && len(all) != 0 && json.Unmarshal(all[0], &one) == nil {
		*t = Text(one)
	}
	return nil
}

// Unknown stands in an answer in the place of a version that the relay doesn't know. The text of the device stays out, because it can
// be anything.
const Unknown = "not known"

// Note says that with an answer. madeFor is such as "OPNsense 26.7".
func Note(madeFor string) string {
	return "The relay doesn't know this version. It is made for " + madeFor + ". A value can be missing or wrong, so compare important ones with the device."
}
