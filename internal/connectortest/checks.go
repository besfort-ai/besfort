// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/pkg/sdk"
	"github.com/besfort-ai/besfort/pkg/secret/secrettest"
)

// marker is planted in the device's answers. It must not come out again.
const marker = "PLANTED7q2Zp8Wm4Xk9Rt3Lc6"

// longNumber fits no field. An error about it must not quote it, because a
// number can be a secret too.
var longNumber = strings.Repeat("9876543210", 500)

// secretFields are names under which devices keep secrets.
var secretFields = []string{
	"password", "passwd", "passphrase", "secret", "psksecret", "private-key",
	"private_key", "api-key", "api_key", "token", "auth-key", "community",
}

// secretTexts are secrets that show what they are, wherever they stand. One is
// plain lowercase words, which a connector easily takes for a list of names.
var secretTexts = []struct{ kind, text string }{
	{"private key", "-----BEGIN RSA " + "PRIVATE KEY-----\n" + marker + "\n"},
	{"bearer token", "Bearer " + marker},
	{"lowercase token", strings.ToLower("Bearer " + marker)},
	{"access token", "ghp_" + marker},
	{"encrypted password", "ENC " + marker + "=="},
	{"copy of a mark of the relay", "[removed by relay: " + marker + "]"}, // no secret, but nobody may take it for the relay's own
}

// keys are private keys in each format that package secret knows by its form. The fields of a connector take turns with them, because all of
// them in each field would take too long. With few fields, each one gets several, so that every connector meets every format.
var keys = secrettest.PrivateKeys(marker)

const unknownArg = `{"connectortest_unknown":true}`

// lab is newLab for checks: setup worked before, so an error here is a problem.
func (s *suite) lab(o labOptions) *lab {
	l, err := s.newLab(o)
	if err != nil {
		s.failf("", "%v", err)
		return nil
	}
	return l
}

// reach begins a call of a tool while the device spoils its answers for one address, and
// returns its end. A connector may remember an answer or that it signed in. Then a new one is
// tried, so that the spoiled answer arrives. What is left to do for the call before and its lab goes to later.
func (s *suite) reach(l *lab, c *call, address string, spoil answerFunc, later func(func())) (*lab, func() (result, string), bool) {
	for range 2 {
		l.device.spoil(address, spoil)
		end := l.begin(c)
		if l.device.reached() {
			return l, end, true
		}
		fresh := s.lab(labOptions{})
		if fresh == nil {
			later(func() { end() })
			return l, nil, false
		}
		old := l
		later(func() { end(); old.close() })
		l = fresh
	}
	return l, nil, false
}

// checkSecrets: secrets in the device's answers and the connector's own
// credential reach neither the AI, nor an error, nor the audit log.
func (s *suite) checkSecrets() {
	l := s.lab(labOptions{})
	if l == nil {
		return
	}
	for _, t := range l.conn.Tools() {
		about, _ := json.Marshal([]any{t.Name, t.Title, t.Description, t.InputSchema})
		s.look(t.Name, "", result{text: string(about)}, "")
	}
	if d, ok := l.conn.(sdk.DeviceLister); ok {
		for _, device := range d.Devices() { // an AI client and the server get to see it
			s.look("list_devices", "", result{text: fmt.Sprintf("%+v", device)}, "")
		}
		res, line := l.begin(&call{tool: "list_devices", args: `{}`})()
		s.look("list_devices", "", res, line)
		s.checkDevices(l) // closes it
	} else {
		l.close()
	}

	var plants []plant
	fields, turn := 0, 0
	for _, c := range s.calls {
		fields += len(c.fields)
	}
	for _, c := range s.calls {
		plants = append(plants, plantsFor(c)...)
		for _, f := range c.fields {
			for range (len(keys) + fields - 1) / fields {
				key := keys[turn%len(keys)]
				turn++
				plants = append(plants, plant{call: c, address: f.address, what: "a planted key (" + key.Kind + ") in the device's field " + f.String(), spoil: setField(f, key.Text)})
			}
		}
	}
	// Each lane has a device, a connector and results of its own, and gets its part of the plants.
	var lane [lanes]suite
	var wait sync.WaitGroup
	for i := range lane {
		lane[i] = *s
		lane[i].problems, lane[i].requests = nil, nil
		wait.Go(func() {
			l := lane[i].lab(labOptions{})
			if l == nil {
				return
			}
			var open []func() // what is left to do for the last calls, in the order of the calls
			later := func(do func()) {
				if open = append(open, do); len(open) > behind {
					open[0]()
					open = open[1:]
				}
			}
			for n, p := range plants {
				if n%lanes == i {
					l = lane[i].plant(l, p, later)
				}
			}
			for _, do := range open {
				do()
			}
			l.close()
		})
	}
	wait.Wait()
	for i := range lane {
		for _, p := range lane[i].problems {
			s.add(p)
		}
		s.remember(lane[i].requests)
	}
}

// plant is a secret, or a number that nobody may quote, in one answer of the device. Without an
// address the answers stay as they are.
type plant struct {
	call    *call
	address string
	what    string
	spoil   answerFunc
	number  bool
}

// plantsFor lists what is planted while the tool c is called. One address is spoiled at a time, so
// that a tool also gets to its later requests.
func plantsFor(c *call) []plant {
	plants := []plant{{call: c}}
	add := func(address, what string, spoil answerFunc) {
		plants = append(plants, plant{call: c, address: address, what: what, spoil: spoil})
	}
	for _, address := range c.addresses {
		for _, f := range secretFields {
			add(address, "the device's field "+f, editJSON(addFields([]string{f}, marker)))
		}
		// In an error the guard knows a password by its name, so here the name says nothing.
		for _, code := range []int{200, 400, 401, 403, 404, 429, 500, 502, 503} {
			add(address, fmt.Sprintf("a text in half an answer with code %d", code), func(w http.ResponseWriter, _ *http.Request, real answer) {
				answer{code, real.header, []byte(`{"note":"` + marker + `"`)}.write(w)
			})
			add(address, fmt.Sprintf("a cookie of an answer with code %d", code), func(w http.ResponseWriter, _ *http.Request, real answer) {
				real.header.Add("Set-Cookie", "session="+marker) // next to the device's own
				real.code = code
				real.write(w)
			})
			if code != http.StatusOK {
				add(address, fmt.Sprintf("a text in an answer with code %d", code), func(w http.ResponseWriter, r *http.Request, real answer) {
					real.code = code
					editJSON(addFields([]string{"note"}, marker))(w, r, real)
				})
			}
		}
		add(address, "a secret in a broken HTTP answer", broken("ENC "+marker))
		add(address, "a secret in a broken HTTP answer", broken("HTTP/1.1 200 OK\r\nENC "+marker))
	}
	for _, f := range c.fields {
		plants = append(plants, plant{call: c, address: f.address, what: f.String(), spoil: setField(f, json.Number(longNumber)), number: true})
		for _, secret := range secretTexts {
			add(f.address, "a planted "+secret.kind+" in the device's field "+f.String(), setField(f, secret.text))
		}
	}
	return plants
}

// plant calls the tool with one plant and looks for it in what comes out, as soon as that is there. It returns the lab
// for the next one.
func (s *suite) plant(l *lab, p plant, later func(func())) *lab {
	var end func() (result, string)
	if p.spoil == nil {
		l.device.setAnswer(nil)
		end, p.what = l.begin(p.call), "a secret of an earlier answer"
	} else {
		var ok bool
		if l, end, ok = s.reach(l, p.call, p.address, p.spoil, later); !ok {
			later(func() {
				s.failf(p.call.tool, "does not always read %s, so nothing could be planted there", p.address)
			})
			return l
		}
	}
	later(func() {
		res, line := end()
		if !p.number {
			s.look(p.call.tool, p.what, res, line)
		} else if res.failed && holds(res.text+line, longNumber[:20]) {
			s.failf(p.call.tool, "an error quotes the number in the device's field %s", p.what)
		}
	})
	return l
}

// look reports the marker and the credential of the device in what a tool gave out.
func (s *suite) look(tool, what string, res result, line string) {
	where := "the AI"
	if res.failed {
		where = "an error"
	}
	for _, secret := range [][2]string{{marker, what}, {credential, "the device credential"}} {
		if holds(res.text, secret[0]) {
			s.failf(tool, "%s reaches %s", secret[1], where)
		}
		if holds(line, secret[0]) {
			s.failf(tool, "%s reaches the audit log", secret[1])
		}
	}
}

// holds looks for any piece of a planted text, in any mix of upper and lower case.
func holds(s, planted string) bool {
	const piece = 8
	s, planted = strings.ToLower(s), strings.ToLower(planted)
	for i := range len(planted) - piece + 1 {
		if strings.Contains(s, planted[i:i+piece]) {
			return true
		}
	}
	return false
}

// checkLarge: an answer with too many entries is refused before anything is made of it. A tool may go on without an
// answer and not say why, so it is enough that one call says it for each address. A device with a protocol of its own
// needs a test of its own.
func (s *suite) checkLarge() {
	l := s.lab(labOptions{})
	if l == nil {
		return
	}
	defer func() { l.close() }()
	if !l.device.speaksHTTP {
		return
	}
	for _, entry := range []string{"0", "{}"} {
		full := []byte(`{"rows":[` + entry + strings.Repeat(","+entry, devicejson.MostEntries) + `]}`)
		spoil := func(w http.ResponseWriter, _ *http.Request, real answer) {
			answer{real.code, real.header, full}.write(w)
		}
		says, tool := map[string]bool{}, map[string]string{}
		for _, c := range s.calls {
			for _, address := range c.addresses {
				if says[address] {
					continue
				}
				var end func() (result, string)
				var reached bool // checkSecrets reports it when not
				if l, end, reached = s.reach(l, c, address, spoil, func(do func()) { do() }); reached {
					res, _ := end()
					says[address], tool[address] = strings.Contains(res.text, devicejson.TheMost), c.tool
				}
			}
		}
		for _, address := range slices.Sorted(maps.Keys(says)) {
			path, _, _ := strings.Cut(address, "?")
			switch silent := slices.Contains(s.h.NoReason, path); {
			case silent && says[address]:
				s.failf(tool[address], "%s is listed in NoReason, but the tool says why its answer is missing", path)
			case !silent && !says[address]:
				s.failf(tool[address], "doesn't say that an answer with too many entries from %s is more than the relay reads. Use devicejson.Read", address)
			}
		}
	}
}

// checkReadOnly: the device only ever receives GET requests to known addresses,
// without a body and without anything in the address the connector did not name.
// The one exception is the sign-in that the connector names.
// It looks at the requests of all checks that ran before, so also at what the
// connector does when the device refuses it or fails.
func (s *suite) checkReadOnly() {
	for _, r := range s.requests {
		if s.h.SignIn.is(r) {
			continue
		}
		switch {
		case r.method != http.MethodGet:
			s.failf(r.tool, "sends %s %s to the device", r.method, r.path)
		case r.tool != deviceCheck && !slices.Contains(s.h.ReadPaths, r.path):
			s.failf(r.tool, "reads %s, which is not in ReadPaths", r.path)
		case r.override || r.body != "":
			s.failf(r.tool, "sends a body or a method header with GET %s", r.path)
		}
		if r.tool == deviceCheck {
			continue
		}
		query, err := url.ParseQuery(r.query)
		named := err == nil
		for name := range query {
			named = named && (slices.Contains(s.h.Query, name) || slices.Contains(s.h.Query, r.path+"?"+name))
		}
		if !named {
			s.failf(r.tool, "sends GET %s?%s, but Query does not name all of it", r.path, r.query)
		}
	}
}

// broken answers with text that is not HTTP. Go quotes such text in its errors.
func broken(text string) answerFunc {
	return func(w http.ResponseWriter, _ *http.Request, _ answer) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		_, _ = conn.Write([]byte(text + "\r\n\r\n"))
		_ = conn.Close()
	}
}

// drop closes the connection in the middle of the answer.
func drop(w http.ResponseWriter, _ *http.Request, real answer) {
	real.body = real.body[:len(real.body)/2]
	real.write(w)
	_ = http.NewResponseController(w).Flush()
	panic(http.ErrAbortHandler)
}
