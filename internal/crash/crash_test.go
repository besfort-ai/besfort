// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package crash_test

import (
	"errors"
	"math/big"
	"regexp"
	"slices"
	"testing"

	"github.com/besfort-ai/besfort/internal/crash"
)

// roomy makes the stack large. Windows puts what it knows about a memory error onto the stack of the goroutine,
// and on a new one there isn't room for that on every computer. Go then ends the whole program.
//
//go:noinline
func roomy() byte {
	var room [64 << 10]byte
	for i := range room {
		room[i] = byte(i)
	}
	return room[len(room)/2]
}

func TestWhere(t *testing.T) {
	var none []int
	var nobody *struct{ name string }
	for want, crashes := range map[string]func(){
		`^string at crash/crash_test\.go:\d+$`:                func() { panic("password=hunter2hunter2") },
		`^\*errors\.errorString at crash/crash_test\.go:\d+$`: func() { panic(errors.New("hunter2hunter2")) },
		`^runtime\.\w+ at crash/crash_test\.go:\d+$`:          func() { none[len(none)]++ },
		`^runtime\.\w+ at crash/crash_test\.go:\d+ *$`:        func() { roomy(); nobody.name = "" },
		// It crashes deep in Go's own code, and what matters is who of us called it.
		`^string at big/natdiv\.go:\d+, called at crash/crash_test\.go:\d+$`: func() { new(big.Int).Div(big.NewInt(1), new(big.Int)) },
		// Our own function crashes, and Go's code called it.
		`^int at crash/crash_test\.go:\d+$`: func() { slices.SortFunc([]int{2, 1}, func(int, int) int { panic(7) }) },
	} {
		func() {
			defer func() {
				if got := crash.Where(recover()); !regexp.MustCompile(want).MatchString(got) {
					t.Errorf("%q, want %s", got, want)
				}
			}()
			crashes()
		}()
	}
}

// A connector passes on a crash that happened beside its caller. The place stays the first one.
func TestWhereOfAPassedOnCrash(t *testing.T) {
	defer func() {
		if got := crash.Where(recover()); got != "string at fortigate/client.go:1" {
			t.Errorf("%q", got)
		}
	}()
	panic(&crash.Error{Place: "string at fortigate/client.go:1"})
}
