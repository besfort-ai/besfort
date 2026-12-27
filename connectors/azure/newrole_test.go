// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure_test

import (
	"net/http"
	"testing"
	"time"
)

// Azure refuses a question, and later somebody has the role. The relay doesn't have to start again, and it signs in once a
// minute at most.
func TestRoleGivenLater(t *testing.T) {
	l := start(t)
	refuse := true
	l.spoil = func(w http.ResponseWriter, _ *http.Request) bool {
		if refuse {
			w.WriteHeader(http.StatusForbidden)
		}
		return refuse
	}
	const want = "It needs the role Reader in the subscription. If somebody has just given it, wait a few minutes and ask again"
	for range 30 { // five minutes
		l.fails("refused", want)
		l.later(10 * time.Second)
	}
	if l.SignIns() != 5 || l.reads.Load() != 30 {
		t.Errorf("%d sign-ins and %d requests for 30 questions", l.SignIns(), l.reads.Load())
	}
	refuse = false
	l.later(time.Minute)
	for range 3 {
		l.must()
		l.later(10 * time.Minute)
	}
	if l.SignIns() != 6 {
		t.Errorf("%d sign-ins, and nothing is missing any more", l.SignIns())
	}
}
