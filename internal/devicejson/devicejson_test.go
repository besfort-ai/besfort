// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicejson_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/devicejson"
)

// An empty answer is the fault of the device, but not when somebody stopped the call. A whole answer is one in both cases.
func TestAnswerOfAStoppedCall(t *testing.T) {
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for _, body := range []string{"", `{"name":`, "<html>"} {
		var into struct{ Name string }
		if err := devicejson.Read(t.Context(), []byte(body), &into); !errors.Is(err, devicejson.ErrForm) {
			t.Errorf("%q: %v", body, err)
		}
		if err := devicejson.Read(stopped, []byte(body), &into); !errors.Is(err, context.Canceled) || errors.Is(err, devicejson.ErrForm) {
			t.Errorf("%q in a stopped call: %v", body, err)
		}
	}
	late, end := context.WithTimeout(t.Context(), 0)
	defer end()
	var into struct{ Name string }
	if err := devicejson.Read(late, nil, &into); err == nil || !strings.Contains(err.Error(), "did not answer in time") {
		t.Errorf("too late: %v", err)
	}
	if err := devicejson.Read(stopped, []byte(`{"name":"fw1"}`), &into); err != nil || into.Name != "fw1" {
		t.Errorf("a whole answer: %v, %+v", err, into)
	}
}
