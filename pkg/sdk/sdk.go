// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

// Package sdk is the public connector SDK of the Besfort relay.
//
// A connector describes its tools with [Tool]. Each tool says whether it only
// reads ([Read]) or can change something ([Write]). The relay decides what runs:
// it refuses to register any [Write] tool, because nothing can approve a write
// and writes must fail closed.
package sdk

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"

	"github.com/google/jsonschema-go/jsonschema"
)

// Access says what a tool may do to a device.
type Access int

const (
	// Read tools don't change a device by themselves. A change needs an approval, see internal/change.
	Read Access = iota + 1
	// Write tools can change device state. The relay refuses to register them.
	Write
)

func (a Access) String() string {
	switch a {
	case Read:
		return "read"
	case Write:
		return "write"
	default:
		return "unknown"
	}
}

// Tool is one capability a connector offers to an AI client.
type Tool struct {
	// Name is the MCP tool name: lowercase letters, digits and underscores.
	Name string
	// Title is a short human-readable name.
	Title string
	// Description tells the model what the tool does and when to use it.
	Description string
	// Access is Read or Write.
	Access Access
	// InputSchema is the JSON Schema of the arguments (draft 2020-12).
	InputSchema *jsonschema.Schema
	// WritesDown marks a Read tool that writes something down in Besfort, such as a change that a person has to approve. It
	// touches no device.
	WritesDown bool

	resolved *jsonschema.Resolved
	run      func(ctx context.Context, args json.RawMessage) (any, error)
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

// NewTool builds a tool whose arguments decode into In. The input schema is
// inferred from In (use `json` and `jsonschema` struct tags). Unknown argument
// fields are rejected.
func NewTool[In any](name, title, description string, access Access, run func(ctx context.Context, in In) (any, error)) (*Tool, error) {
	if !nameRE.MatchString(name) {
		return nil, fmt.Errorf("sdk: tool name %q is not valid", name)
	}
	if access != Read && access != Write {
		return nil, fmt.Errorf("sdk: tool %q has no access level", name)
	}
	schema, err := jsonschema.For[In](&jsonschema.ForOptions{TypeSchemas: map[reflect.Type]*jsonschema.Schema{
		reflect.TypeFor[Words](): {Types: []string{"null", "string", "array"}, Items: &jsonschema.Schema{Type: "string"}},
	}})
	if err != nil {
		return nil, fmt.Errorf("sdk: tool %q: %w", name, err)
	}
	if schema.Type != "object" {
		return nil, fmt.Errorf("sdk: tool %q: arguments must be an object", name)
	}
	// Tools take no undeclared arguments.
	schema.AdditionalProperties = &jsonschema.Schema{Not: &jsonschema.Schema{}}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("sdk: tool %q: %w", name, err)
	}
	t := &Tool{
		Name:        name,
		Title:       title,
		Description: description,
		Access:      access,
		InputSchema: schema,
		resolved:    resolved,
	}
	t.run = func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in In
		if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
			raw = json.RawMessage("{}")
		}
		var generic any
		if err := json.Unmarshal(raw, &generic); err != nil {
			return nil, &ArgError{Err: err}
		}
		if err := t.resolved.Validate(generic); err != nil {
			return nil, &ArgError{Err: err}
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return nil, &ArgError{Err: err}
		}
		return run(ctx, in)
	}
	return t, nil
}

// MustTool is NewTool that panics on error. Use it for tools defined in code.
func MustTool[In any](name, title, description string, access Access, run func(ctx context.Context, in In) (any, error)) *Tool {
	t, err := NewTool(name, title, description, access, run)
	if err != nil {
		panic(err)
	}
	return t
}

// Call validates the raw JSON arguments and runs the tool.
func (t *Tool) Call(ctx context.Context, args json.RawMessage) (any, error) {
	if t.run == nil {
		return nil, errors.New("sdk: tool was not built with NewTool")
	}
	return t.run(ctx, args)
}

// Words is an argument with a list of texts. One text without the brackets counts as a list of one.
type Words []string

// UnmarshalJSON implements json.Unmarshaler.
func (w *Words) UnmarshalJSON(b []byte) error {
	var one *string
	if json.Unmarshal(b, &one) == nil && one != nil {
		*w = Words{*one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(w))
}

// ArgError reports arguments that do not match the tool's schema.
type ArgError struct{ Err error }

func (e *ArgError) Error() string { return "invalid arguments: " + e.Err.Error() }
func (e *ArgError) Unwrap() error { return e.Err }

// Connector is a set of tools for one kind of device.
type Connector interface {
	// Name is a short lowercase id, such as "fortigate".
	Name() string
	// Tools lists the connector's tools. Connectors for different kinds of devices may offer a
	// tool with the same name, when they are a [DeviceLister] and the tool has the argument
	// "device", a text. The relay then shows one tool and passes a call to the connector that has
	// the device. An argument with the same name must have the same type and text in all of them.
	Tools() []*Tool
}

type askedKey struct{}

// Asks says that a call is about this device. A connector says it as soon as it knows the
// device, before it asks it, so that the record of the call names the device also when the
// caller left it out, or when the call fails.
func Asks(ctx context.Context, device string) {
	if note, ok := ctx.Value(askedKey{}).(func(string)); ok {
		note(device)
	}
}

// OnAsks returns a context with which note gets what the connector says with [Asks].
func OnAsks(ctx context.Context, note func(device string)) context.Context {
	return context.WithValue(ctx, askedKey{}, note)
}

type fingerprintKey struct{}

// Fingerprint returns what makes a short text out of the values that a check looked at, or nil when
// nobody asked for it. The same values give the same text, in this relay only: a secret of the relay
// is mixed in, so that nobody can guess the values. A connector must not add anything to a finding
// when this is nil, because the finding then goes to an AI client.
func Fingerprint(ctx context.Context) func(values any) (string, error) {
	f, _ := ctx.Value(fingerprintKey{}).(func(any) (string, error))
	return f
}

// Marked is a result that can hold fingerprints. When it is too large, the relay sends it without them.
type Marked interface{ WithoutObjects() any }

// WithFingerprint returns a context with which [Fingerprint] uses this secret.
func WithFingerprint(ctx context.Context, secret []byte) context.Context {
	return context.WithValue(ctx, fingerprintKey{}, func(values any) (string, error) {
		b, err := json.Marshal(values) // sorts the keys of a map
		if err != nil {
			return "", fmt.Errorf("sdk: fingerprint: %w", err)
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(b)
		return hex.EncodeToString(mac.Sum(nil)[:16]), nil
	})
}

type roomKey struct{}

// Room waits until the relay has room for the work on a large answer of a device. That takes many times
// the memory of the answer, so only a few calls do it at the same time. A connector asks when the answer
// is there and before it reads it, so that a silent device takes no room from others. A call keeps its room
// until it ends, and asking again costs nothing. The error means that the call is over.
func Room(ctx context.Context) error {
	if wait, ok := ctx.Value(roomKey{}).(func() error); ok {
		return wait()
	}
	return nil
}

// OnRoom returns a context with which [Room] calls wait.
func OnRoom(ctx context.Context, wait func() error) context.Context {
	return context.WithValue(ctx, roomKey{}, wait)
}

// Device is one of a connector's devices. A Besfort server gets to see its texts, so they
// must hold nothing secret.
type Device struct {
	Name string
	Type string // such as "FortiGate"
	// Kind says what the device is, such as "firewall" or "backup server", for a reader who doesn't know the maker's name.
	Kind    string
	Address string
	URL     string // the whole address, as the relay's settings have it
	VDOM    string // for a FortiGate, its virtual firewall that the relay reads
	// Check asks the device for the version of its software, with the credentials the
	// relay has. An error means that the device does not answer. Its text says why, and goes to a
	// Besfort server too, so it must hold nothing secret. The relay limits the time
	// and runs checks of many devices at the same time, so it has to stop when ctx ends.
	// Without a check, the device counts as one that does not answer.
	Check func(ctx context.Context) (version string, err error)
	// Note says what a person should know about that version, or nothing. It may be nil.
	Note func(version string) string
	// AccessNote says what a person should know about how the relay reaches the device, or nothing.
	// It is in the list of devices, also when the device does not answer.
	AccessNote string
	// Hide says that users, e-mail addresses and public IP addresses of this device must not leave the
	// relay. Nil means that they may.
	Hide *Hide
	// Ends says when the certificate ends with which the relay reaches the device or signs in there. It asks the device as
	// little as it can, and has to stop when ctx ends, as Check does. Nil means that there is no such date.
	Ends func(ctx context.Context) (End, error)
	// Inside says what else runs out in the device, such as a license or a certificate for its VPN. Each error names a part
	// that could not be read. It is only asked after Ends has worked. Nil means that the relay doesn't look.
	Inside func(ctx context.Context) ([]NamedEnd, []error)
}

// End is a day on which something stops working.
type End struct {
	Day  string // such as 2027-01-31, in UTC. Empty when nobody knows it
	Note string // what a person should know when the day is near, or over
}

// NamedEnd is the end of one thing in a device.
type NamedEnd struct {
	What string // such as "certificate vpn-office"
	End
}

// Hide names the fields in the answers of a device that need more than a look at their text. The
// relay puts a stand-in in place of each user, e-mail address and public IP address.
type Hide struct {
	Users    []string // fields with users or groups of users, as text or a list of texts
	Comments []string // fields that are left out of every answer
}

// DeviceLister is a [Connector] that can say which devices it has. The tool list_devices and a
// Besfort server know only the devices of these connectors. With no device configured, the relay
// doesn't offer the connector's tools.
type DeviceLister interface {
	Connector
	// Devices lists all of them, without asking them anything.
	Devices() []Device
}
