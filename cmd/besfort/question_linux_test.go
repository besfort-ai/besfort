// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// shows says whether the terminal shows what somebody types.
func shows(t *testing.T, program *os.File) bool {
	t.Helper()
	state, err := unix.IoctlGetTermios(int(program.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return state.Lflag&unix.ECHO != 0
}

func hide(t *testing.T, program *os.File) {
	t.Helper()
	state, err := unix.IoctlGetTermios(int(program.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	state.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(int(program.Fd()), unix.TCSETS, state); err != nil {
		t.Fatal(err)
	}
}

// Ctrl+C ends a question at once, and the terminal shows again what somebody types.
func TestStopAtTheQuestion(t *testing.T) {
	person, program := terminal(t)
	ctx, stop := context.WithCancel(t.Context())
	hidden := make(chan bool, 1)
	go func() {
		until := time.Now().Add(20 * time.Second)
		for shows(t, program) && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		hidden <- !shows(t, program)
		stop()
	}()
	var asked strings.Builder
	begin := time.Now()
	text, err := readSecret(ctx, "The word", program, &asked)
	if !errors.Is(err, errNoAnswer) || text != "" || time.Since(begin) > 30*time.Second {
		t.Errorf("%q %v after %s", text, err, time.Since(begin))
	}
	if !<-hidden || !shows(t, program) || asked.String() != "The word (not shown): \n" {
		t.Errorf("the terminal shows what somebody types: %v, asked %q", shows(t, program), asked.String())
	}
	// The reading goes on by itself until an answer comes. Wait for its end: the next test can get a terminal with the same
	// number, and this reading would take the answer there. The last thing it does is to show again what somebody types.
	hide(t, program)
	if _, err := person.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(20 * time.Second); !shows(t, program); time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the reading didn't end")
		}
	}
}

func TestAnswerInATerminal(t *testing.T) {
	person, program := terminal(t)
	if _, err := person.WriteString(" made-up \n"); err != nil {
		t.Fatal(err)
	}
	if text, err := readSecret(t.Context(), "The word", program, io.Discard); err != nil || text != "made-up" || !shows(t, program) {
		t.Errorf("%q %v, the terminal shows what somebody types: %v", text, err, shows(t, program))
	}
}
