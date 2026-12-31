// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
)

// Status is the backup server itself.
type Status struct {
	Device     string `json:"device"`
	ServerTime string `json:"server_time"`
	TimeZone   string `json:"time_zone,omitempty"`
	devicetls.Certificate
}

// clock is the time of the server when the relay asked for it.
type clock struct {
	at     time.Time
	read   time.Time     // when that was, by the relay's own clock, which goes on
	zone   string        // its name, for people
	differ time.Duration // from the relay's own clock, when that is far too much
	noZone int           // how many times came without a zone
	taken  int           // how many of them the relay took for the server's own time
	ahead  int           // how many should be over, but the server's clock isn't there yet
}

const (
	// farOff is how far the clocks of the server and the relay may differ. Then nobody knows how long ago something was.
	farOff = 15 * time.Minute
	// drift is how far a time may be ahead of the clock that was read a moment before.
	drift = 5 * time.Minute
)

// clock reads the time of the server. Everybody may ask for it, so it says nothing about the rights of the relay's
// application. That the server takes its ID and secret shows in the sign-in before.
func (c *Client) clock(ctx context.Context) (*clock, error) {
	var answer struct {
		Time string `json:"serverTime"`
		Zone string `json:"timeZone"`
	}
	if _, err := c.get(ctx, timePath, nil, maxAnswer, &answer); err != nil {
		return nil, err
	}
	at, zone, ok := parse(answer.Time)
	if !ok || !zone { // without a zone nobody knows which moment it is
		return nil, c.failed(http.MethodGet, timePath, fmt.Errorf("%w: it has no time", ErrIncomplete))
	}
	k := &clock{at: at, zone: answer.Zone, read: time.Now()}
	if d := at.Sub(c.now()).Abs(); d > farOff {
		k.differ = d
	}
	return k, nil
}

// now is the time of the server at this moment. Many questions can take half an hour.
func (k *clock) now() time.Time { return k.at.Add(time.Since(k.read)) }

func (k *clock) String() string { return k.at.Format(time.RFC3339) }

func (c *Client) status(ctx context.Context) (*Status, error) {
	ctx, shown := devicetls.Look(ctx)
	k, err := c.clock(ctx)
	if err != nil {
		return nil, err
	}
	return &Status{Device: c.name, ServerTime: k.String(), TimeZone: k.zone, Certificate: shown.Certificate(c.now(), c.pinned)}, nil
}

// notKnown stands for everything that the server doesn't say, or says in a way that the relay doesn't know.
const notKnown = "not known"

// parse reads a time of the server. Without a zone, it is taken for UTC. It is false for what is no time, and for the
// year 1, which programs write for "never".
func parse(s string) (at time.Time, zone, ok bool) {
	if at, err := time.Parse(time.RFC3339, s); err == nil {
		return at, true, at.Year() > 1
	}
	at, err := time.Parse(withoutZone, s)
	return at, false, err == nil && at.Year() > 1
}

const withoutZone = "2006-01-02T15:04:05"

// when returns a time for an answer. When nobody can say which moment it is, it is not known, and sent is what the server
// wrote. Both are empty when the server names none. over says that it has to be in the past.
func (k *clock) when(s string, over bool) (shown, sent string) {
	at, zone, ok := parse(s)
	switch {
	case s == "" || !ok && strings.HasPrefix(s, "0001-"):
		return "", ""
	case !ok:
		return notKnown, ""
	case !zone:
		k.noZone++
		return notKnown, at.Format(withoutZone)
	case over && at.After(k.now().Add(drift)):
		k.ahead++
		return notKnown, at.Format(time.RFC3339)
	case k.differ != 0:
		return notKnown, at.Format(time.RFC3339)
	}
	return at.Format(time.RFC3339), ""
}

// local is when for a list whose times have no zone. They are taken for the server's own time, and a note says so.
func (k *clock) local(s string) (shown, sent string) {
	at, zone, ok := parse(s)
	if !ok || zone || k.differ != 0 {
		return k.when(s, true)
	}
	_, offset := k.at.Zone()
	here := time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), 0, time.FixedZone("", offset)) // the same on each computer
	if here.After(k.now().Add(drift)) {
		return k.when(s, true)
	}
	k.taken++
	return here.Format(time.RFC3339), at.Format(withoutZone)
}

// notes says why times are not known.
func (k *clock) notes() (notes []string) {
	if k.differ != 0 {
		notes = append(notes, fmt.Sprintf("The clock of the server and the clock of the relay differ by %s, and the relay can't say which one is right. So the times are not known, and the fields with as_sent show what the server wrote.", strings.TrimSuffix(k.differ.Round(time.Minute).String(), "0s")))
	}
	if k.noZone > 0 {
		notes = append(notes, fmt.Sprintf("Times without a time zone: %d. The server doesn't say which moment they are, so they are not known, and the fields with as_sent show what it wrote. Its own clock says %s. Often such times are in the server's own time, so compare them with that, and name this doubt.", k.noZone, k))
	}
	if k.taken > 0 {
		notes = append(notes, fmt.Sprintf("Times without a time zone: %d. The relay takes them for the server's own time, now %s. From before a change to or from summer time, they can be one hour off. The fields with as_sent show what the server wrote.", k.taken, k.at.Format("-07:00")))
	}
	if k.ahead > 0 {
		notes = append(notes, fmt.Sprintf("Times that should be over, but are later than the server's own clock: %d. They are not known.", k.ahead))
	}
	return notes
}
