// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build js && wasm

// Command besfort-wasm is the offline review of a FortiGate backup file for a web page. It runs the same
// checks as "besfort review --backup", inside the browser, and connects to nothing.
//
// It gives the page one function, besfortCheckBackup(confText, filename), which returns the result as JSON.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"syscall/js"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/guard"
)

// answer has the parts of the report that a page shows. When ok is false, there is only the error.
type answer struct {
	OK               bool            `json:"ok"`
	Error            string          `json:"error,omitempty"`
	Firmware         json.RawMessage `json:"firmware,omitempty"`
	PoliciesReviewed json.RawMessage `json:"policies_reviewed,omitempty"`
	PoliciesEnabled  json.RawMessage `json:"policies_enabled,omitempty"` // left out when it isn't known
	Counts           json.RawMessage `json:"counts,omitempty"`
	Findings         json.RawMessage `json:"findings,omitempty"`
	NotChecked       json.RawMessage `json:"not_checked,omitempty"`
	VersionNote      json.RawMessage `json:"version_note,omitempty"`
}

func main() {
	js.Global().Set("besfortCheckBackup", js.FuncOf(func(_ js.Value, args []js.Value) any {
		a, err := check(context.Background(), args)
		if err != nil {
			a = answer{Error: err.Error() + ". There is no report"}
		}
		out, err := json.Marshal(a)
		if err != nil {
			return `{"ok":false,"error":"the report could not be written. There is no report"}`
		}
		return string(out)
	}))
	select {} // the function can be called as long as the program runs
}

func check(ctx context.Context, args []js.Value) (answer, error) {
	if len(args) != 2 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeString {
		return answer{}, errors.New("besfortCheckBackup needs the text of the backup file and its name")
	}
	client, err := fortigate.ReadBackup(args[1].String(), strings.NewReader(args[0].String()))
	if err != nil {
		return answer{}, err
	}
	conn, err := fortigate.New(client)
	if err != nil {
		return answer{}, err
	}
	rep, err := conn.Review(ctx, client)
	if err != nil {
		msg, _ := guard.Error(err)
		return answer{}, errors.New(msg)
	}
	// As on the command line, the report goes through the guard, which takes out secrets.
	checked, err := guard.CheckContext(ctx, rep, math.MaxInt)
	if err != nil {
		return answer{}, err
	}
	a := answer{OK: true}
	err = json.Unmarshal(checked.JSON, &a)
	return a, err
}
