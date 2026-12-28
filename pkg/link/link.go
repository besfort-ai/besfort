// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package link connects a relay to a Besfort server. It holds both ends of the
// connection and the messages between them.
//
// The relay opens one outgoing connection, a WebSocket over HTTPS, so nobody has
// to open a port on the relay's network. It works through a company proxy and
// with a company's own certificate authority.
//
// # First contact
//
// An administrator gets a one-time code from the server. [Enroll] makes a new
// Ed25519 key on the relay, sends the public half together with the code, and
// gets the relay's id back. The private half never leaves the relay. A code that
// was used is worthless, also when the answer got lost on the way: get a new one.
//
// # Every connection
//
// The server sends a fresh random challenge. The relay signs it together with the
// server's address and its own id. So an old answer does not work again, and an
// answer for one server does not work at another. Then the relay says which
// version it is and which tools it has.
//
// # Calls
//
// Only tools that read can be called. [Relay] refuses to start with any other
// tool, and [Conn] refuses a relay that offers one. A call has a time limit and a
// size limit in both directions, and several calls run at the same time.
//
// Every call says who asks: a person, and the connection of the AI client it
// comes through. This is what the server says, and the relay cannot check it.
//
// A call can also say which devices it may be about. The relay then answers as if it had
// only these. A relay says in its first message that it can do this, and [Conn] sends such
// a call to no other relay: an older one would leave the limit out and answer for every device.
//
// # When the connection ends
//
// Both ends notice within a little more than a minute, also when the network just
// goes silent. The relay cancels its running calls and never sends their results
// later. The server's side gives every waiting caller an error at once. It never
// keeps a call for later: without a connected relay, a call is an error.
//
// The relay connects again by itself, with growing pauses. It gives up only when that
// cannot help, and says why: the server does not know it any more, does not accept
// its signature, or one of the two ends is too old.
package link

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

// Protocol is the version of the messages. Both ends must speak the same one.
const Protocol = 1

// The addresses on the server.
const (
	EnrollPath = "/relay/enroll"
	LinkPath   = "/relay/link"
)

// Limits of one connection.
const (
	MaxArgs   = 64 << 10        // bytes of the arguments of a call
	MaxResult = 1 << 20         // bytes of a result
	MaxTexts  = 100             // texts of a result
	MaxCalls  = 16              // calls at the same time
	MaxTools  = 500             // tools of one relay
	MaxLimit  = 2 * time.Minute // longest time limit of a call

	defaultLimit = time.Minute
	firstBytes   = 4 << 10                                    // a message before the relay is known
	toRelayBytes = MaxArgs + 8<<10 + MaxDevices*(4*maxName+3) // any message to a relay, with the names of all devices
	toServer     = 2*MaxResult + 1<<10                        // any message to the server; JSON may write a character longer
	maxName      = 200                                        // characters of a name or an id
)

// Errors both ends use. A refused relay gets the reason in words as well.
var (
	ErrUnknownRelay = errors.New("this relay is not known to the server, or it was disconnected there: connect it with a new code")
	ErrBadCode      = errors.New("this code is wrong, was used already or has expired: get a new one")
	ErrVersion      = errors.New("the relay and the server do not speak the same version: update the older one of the two")
	ErrSignature    = errors.New("the server did not accept the proof of who this relay is: use the address from the server's own settings, or connect it with a new code")
	ErrReplaced     = errors.New("another relay connected with the same key: stop one of the two, or connect it with a new code")
	ErrDisconnected = errors.New("the relay is not connected")
	ErrCanceled     = errors.New("the call was canceled")
	ErrBusy         = errors.New("the relay has too many calls at the same time: try again in a moment")
	ErrTimeLimit    = errors.New("the relay did not answer in time")
	ErrUnknownTool  = errors.New("the relay has no such tool")
	ErrTooLarge     = errors.New("the message is too large")
	ErrFailed       = errors.New("something went wrong at the other end: try again later")
	ErrCallFailed   = errors.New("the call failed on the relay")
	ErrMessage      = errors.New("not a valid message")
	ErrNotTaken     = errors.New("the server ended the connection, because a message of this relay is not valid: update the older one of the two")
	ErrSilent       = errors.New("nothing came from the other end for too long")
	ErrOldRelay     = errors.New("this relay is too old to keep an AI client to some of the devices: update the relay")
	ErrOtherDevice  = errors.New("the relay answered about a device that this call was not allowed to read, so the answer was dropped")
)

// Tool is what a relay tells the server about one of its tools.
type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	Access      string          `json:"access"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	// WritesDown says that the tool writes something down in Besfort, such as a change that a person has to approve. Its Access
	// is ReadOnly all the same, because it touches no device. An older server or relay leaves this out.
	WritesDown bool `json:"writes_down,omitempty"`
}

// ReadOnly is the only access a tool can have here.
const ReadOnly = "read"

// Party is someone or something that asks: a fixed id and a name to show.
type Party struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Call asks a relay to run a tool.
type Call struct {
	Tool string
	Args json.RawMessage
	// Person asks, through Connection, the AI client's sign-in. The server says so;
	// the relay cannot check it.
	Person     Party
	Connection Party
	// Only holds the names of the devices this call may be about, as the relay told them to the
	// server. Nil means every device, also one that is added later. An empty list means none.
	Only []string
	// Objects asks a tool that reports findings to say with each one what it is about, and to add a
	// fingerprint of what the check looked at. Texts go to an AI client as they are, so a server asks
	// for this only when a person looks at the findings on its own page. A relay that doesn't know it
	// sends none.
	Objects bool
}

// Result is the answer of a tool: texts for the AI client. Failed says that the
// texts explain an error.
//
// Device is the device the relay asked, for the server's record. The name comes from the
// relay's own settings. This package checks how long it is, not which characters are in it.
// It is empty when the relay asked no single device: the call concerns none or was refused,
// its arguments don't fit, or they name no device that the relay has. It is also empty when
// the relay could not write its own record, and from a relay that doesn't send it. When
// [Conn.Call] returns an error, there is no Result, and so no name. So an empty Device does
// not always mean that no device was asked. The name in the arguments is no replacement: the
// AI client wrote it, and it can be wrong or made up. A server that shows it should not say
// that this device was asked.
type Result struct {
	Texts  []string `json:"texts"`
	Failed bool     `json:"failed,omitempty"`
	Device string   `json:"device,omitempty"`
}

// The kinds of messages. The server sends challenge, welcome, refused, call and
// cancel. The relay sends auth, hello, devices, result and error. Both send ping.
const (
	kindChallenge = "challenge"
	kindAuth      = "auth"
	kindWelcome   = "welcome"
	kindRefused   = "refused"
	kindHello     = "hello"
	kindDevices   = "devices"
	kindCall      = "call"
	kindCancel    = "cancel"
	kindResult    = "result"
	kindError     = "error"
	kindPing      = "ping"
)

// message is every message in one form. Which fields count depends on Kind.
type message struct {
	Kind       string          `json:"kind"`
	Protocol   int             `json:"protocol,omitempty"`
	Challenge  []byte          `json:"challenge,omitempty"`
	Relay      string          `json:"relay,omitempty"`
	Signature  []byte          `json:"signature,omitempty"`
	Version    string          `json:"version,omitempty"`
	Tools      toolList        `json:"tools,omitempty"`
	Devices    deviceList      `json:"devices,omitempty"`
	ID         uint64          `json:"id,omitempty"`
	Tool       string          `json:"tool,omitempty"`
	Args       json.RawMessage `json:"args,omitempty"`
	LimitMS    int64           `json:"limit_ms,omitempty"`
	Person     *Party          `json:"person,omitempty"`
	Connection *Party          `json:"connection,omitempty"`
	Only       nameList        `json:"only,omitzero"`    // left out for every device, and there but empty for none
	Limits     bool            `json:"limits,omitempty"` // in hello: this relay keeps to Only
	Objects    bool            `json:"objects,omitempty"`
	Result     *Result         `json:"result,omitempty"`
	Reason     string          `json:"reason,omitempty"`
}

// fits says whether a result keeps the limits.
func (r *Result) fits() bool {
	size := 0
	for _, t := range r.Texts {
		size += len(t)
	}
	return size <= MaxResult && len(r.Texts) <= MaxTexts && utf8.RuneCountInString(r.Device) <= maxName
}

var toolName = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

type toolList []Tool

func (l *toolList) UnmarshalJSON(data []byte) (err error) {
	*l, err = readList[Tool](data, MaxTools)
	return err
}

// nameList is nil only when nobody named a device.
type nameList []string

func (l *nameList) UnmarshalJSON(data []byte) error {
	list, err := readList[string](data, MaxDevices)
	if err == nil && list == nil && bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		err = errors.New("null is no list of devices") // it would mean every device
	}
	*l = append(nameList{}, list...)
	return err
}

func (l nameList) ok() bool {
	return !slices.ContainsFunc(l, func(name string) bool { return !named(name) })
}

// UnmarshalJSON limits the number of texts while reading them.
func (r *Result) UnmarshalJSON(data []byte) error {
	var in struct {
		Texts  json.RawMessage `json:"texts"`
		Failed bool            `json:"failed"`
		Device string          `json:"device"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	texts, err := readList[string](in.Texts, MaxTexts)
	*r = Result{Texts: texts, Failed: in.Failed, Device: in.Device}
	return err
}

// tooMany says how many entries a list may have.
type tooMany int

func (most tooMany) Error() string { return fmt.Sprintf("more than %d entries", int(most)) }

// readList stops at the first entry too many. A list of empty entries takes far more
// memory than its text, so it must not be read to the end first.
func readList[T any](data []byte, most int) ([]T, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err == nil && start == nil {
		return nil, nil // null: a tool that found nothing to say
	} else if err != nil || start != json.Delim('[') {
		return nil, errors.New("not a list")
	}
	var list []T
	for d.More() {
		if len(list) == most {
			return nil, tooMany(most)
		}
		var entry T
		if err := d.Decode(&entry); err != nil {
			return nil, err
		}
		list = append(list, entry)
	}
	return list, nil
}

// parse reads one message and checks that everything its kind needs is there.
// A kind it does not know is no error, so that a later version can add one.
// Its errors go into the log, so they never quote what the other end sent.
func parse(data []byte) (message, error) {
	var m message
	if err := json.Unmarshal(data, &m); err != nil {
		if most, ok := errors.AsType[tooMany](err); ok {
			return message{}, fmt.Errorf("%w: %w", ErrMessage, most)
		}
		return message{}, fmt.Errorf("%w: it is not JSON, or a field does not fit", ErrMessage)
	}
	ok := true
	switch m.Kind {
	case "":
		ok = false
	case kindChallenge:
		ok = m.Protocol > 0 && len(m.Challenge) == challengeSize
	case kindAuth:
		ok = m.Protocol > 0
	case kindHello:
		if err := checkTools(m.Tools); err != nil {
			return message{}, err
		}
		ok = named(m.Version)
	case kindDevices:
		ok = m.Devices.ok()
	case kindCall:
		ok = m.ID > 0 && toolName.MatchString(m.Tool) && len(m.Args) <= MaxArgs && m.LimitMS > 0 && m.Person.ok() && m.Connection.ok() && m.Only.ok()
	case kindCancel:
		ok = m.ID > 0
	case kindResult:
		ok = m.ID > 0 && m.Result != nil && m.Result.fits()
	case kindError:
		ok = m.ID > 0 && m.Reason != ""
	}
	if !ok {
		return message{}, fmt.Errorf("%w: %q lacks something", ErrMessage, cut(m.Kind))
	}
	return m, nil
}

func (p *Party) ok() bool { return p != nil && named(p.ID) && named(p.Name) }

func named(s string) bool { return s != "" && utf8.RuneCountInString(s) <= maxName }

func cut(s string) string {
	if utf8.RuneCountInString(s) > maxName {
		return string([]rune(s)[:maxName])
	}
	return s
}

// checkTools makes sure that no tool is marked as a write.
func checkTools(tools []Tool) error {
	if len(tools) > MaxTools {
		return fmt.Errorf("%w: %d tools, at most %d", ErrMessage, len(tools), MaxTools)
	}
	seen := map[string]bool{}
	for i, t := range tools {
		if !toolName.MatchString(t.Name) {
			return fmt.Errorf("%w: the name of tool %d is not valid", ErrMessage, i+1)
		}
		if seen[t.Name] {
			return fmt.Errorf("%w: tool %q is there twice", ErrMessage, t.Name)
		}
		seen[t.Name] = true
		if t.Access != ReadOnly {
			return fmt.Errorf("%w: tool %q does not only read, so it is refused", ErrMessage, t.Name)
		}
	}
	return nil
}

// reasons are the errors that travel by name.
var reasons = map[string]error{
	"unknown_relay": ErrUnknownRelay, "version": ErrVersion, "signature": ErrSignature, "busy": ErrBusy,
	"time_limit": ErrTimeLimit, "unknown_tool": ErrUnknownTool, "too_large": ErrTooLarge, "failed": ErrFailed,
	"replaced": ErrReplaced, "bad_code": ErrBadCode, "call_failed": ErrCallFailed, "old_relay": ErrOldRelay,
	"message": ErrNotTaken,
}

func reasonOf(err error) string {
	for name, e := range reasons {
		if errors.Is(err, e) {
			return name
		}
	}
	return "failed"
}

func errorOf(reason string) error {
	if err, ok := reasons[reason]; ok {
		return err
	}
	return ErrFailed
}
