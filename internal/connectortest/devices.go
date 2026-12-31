// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// deviceCheck is in the place of a tool when the relay itself asks a device whether it answers.
const deviceCheck = "Check in Devices"

// askDevice asks a device the way besfort check and the connection to a server do.
func askDevice(d sdk.Device) result {
	ctx, cancel := context.WithTimeout(context.Background(), normalTimeout+grace)
	defer cancel()
	version, err := d.Check(ctx)
	if err != nil {
		return result{text: err.Error(), failed: true}
	}
	return result{text: version}
}

// checkDevices spoils the answers to that question. The relay only takes out what looks like a
// secret, so neither the version nor the error may hold a text of the device or the credential.
func (s *suite) checkDevices(l *lab) {
	for n := range l.conn.(sdk.DeviceLister).Devices() {
		d := l.conn.(sdk.DeviceLister).Devices()[n] // of the connector as it is now: tryCheck may have made a new one
		if d.Check == nil {
			continue
		}
		l.device.setTool(deviceCheck)
		var mu sync.Mutex // a connector may send several requests at once
		var addresses []string
		l.device.setAnswer(func(w http.ResponseWriter, r *http.Request, real answer) {
			mu.Lock()
			if address := r.URL.RequestURI(); !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
			mu.Unlock()
			real.write(w)
		})
		s.look(deviceCheck, "a text of the device", askDevice(d), "")
		mu.Lock()
		found := slices.Clone(addresses)
		mu.Unlock()
		if len(found) == 0 {
			s.failf(deviceCheck, "sends no request to the device, so nothing could be planted there")
		}
		for _, address := range found {
			for _, code := range []int{200, 400, 401, 403, 404, 429, 500, 503} {
				for what, body := range map[string]string{
					"a text in an answer":      `{"note":"` + marker + " " + credential + `"}`,
					"a text in half an answer": `{"note":"` + marker + " " + credential + `"`,
				} {
					l = s.tryCheck(l, n, address, fmt.Sprintf("%s with code %d", what, code), func(w http.ResponseWriter, _ *http.Request, real answer) {
						answer{code, real.header, []byte(body)}.write(w)
					})
				}
			}
			l = s.tryCheck(l, n, address, "a text in a broken HTTP answer", broken(marker+" "+credential))
		}
	}
	l.close()
}

// tryCheck asks device number n while one answer is spoiled. A connector may remember an answer, or
// wait after a refused one. Then a new one is asked, so that the spoiled answer arrives.
func (s *suite) tryCheck(l *lab, n int, address, what string, spoil answerFunc) *lab {
	for range 2 {
		l.device.setTool(deviceCheck)
		l.device.spoil(address, spoil)
		res := askDevice(l.conn.(sdk.DeviceLister).Devices()[n])
		s.look(deviceCheck, what, res, "") // also when it didn't ask: it may quote what it kept
		if l.device.reached() {
			return l
		}
		fresh := s.lab(labOptions{})
		if fresh == nil {
			return l
		}
		l.close()
		l = fresh
	}
	s.failf(deviceCheck, "does not always read %s, so nothing could be planted there", address)
	return l
}
