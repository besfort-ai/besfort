// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/internal/devicetls"
)

// TestRealDomain reads a real domain once with every tool. BESFORT_AD_FILE names a JSON file with
// host, address, port, user, password and fingerprint of a test domain; without it the test is
// skipped. It prints numbers only, never a name or a text from the domain.
func TestRealDomain(t *testing.T) {
	t.Parallel()
	file := os.Getenv("BESFORT_AD_FILE")
	if file == "" {
		t.Skip("BESFORT_AD_FILE is not set")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("the file can't be read")
	}
	var target struct {
		Host, Address, User, Password, Fingerprint string
		Port                                       json.Number
	}
	if json.Unmarshal(b, &target) != nil || target.Password == "" {
		t.Fatal("the file is not what this test needs")
	}
	hide := func(err error) string {
		s := err.Error()
		for _, secret := range []string{target.Password, target.User, target.Host, target.Address, target.Fingerprint} {
			s = strings.ReplaceAll(s, secret, "<hidden>")
		}
		return s
	}
	url := "ldaps://" + target.Address + ":" + target.Port.String()
	pin, cert, err := devicetls.FetchPin(t.Context(), url)
	if err != nil {
		t.Fatal(hide(err))
	}
	want, err := devicetls.ParsePin(target.Fingerprint)
	if err != nil {
		t.Fatal(hide(err))
	}
	if got, err := devicetls.ParsePin(pin); err != nil || got != want || cert.VerifyHostname(target.Host) != nil {
		t.Fatal("the certificate has another fingerprint or another name")
	}
	l := &lab{t: t}
	client, err := activedirectory.NewClient(activedirectory.DeviceConfig{Name: "real", URL: url, User: target.User, Password: target.Password, PinSHA256: pin})
	if err != nil {
		t.Fatal(hide(err))
	}
	conn, err := activedirectory.New(client)
	if err != nil {
		t.Fatal(hide(err))
	}
	domain, err := call[activedirectory.Domain](l, conn, "get_directory_domain", `{}`)
	if err != nil {
		t.Fatal(hide(err))
	}
	t.Logf("domain: level %s, minimum length %d, history %d, locks after %d", domain.Level, domain.MinLength, domain.History, domain.LockAfter)
	for _, c := range [][2]string{
		{"list_directory_users", `{}`}, {"list_directory_users", `{"disabled":true}`}, {"list_directory_users", `{"never_signed_in":true}`},
		{"list_directory_users", `{"pwd_never_expires":true}`}, {"list_directory_users", `{"locked":true}`}, {"list_directory_users", `{"inactive_days":90}`},
		{"list_directory_groups", `{}`}, {"list_privileged_accounts", `{}`}, {"list_directory_computers", `{}`}, {"list_directory_computers", `{"old_system":true}`},
		{"get_directory_group_members", `{"group":"Domain Admins"}`},
	} {
		page, err := call[activedirectory.Page[map[string]any]](l, conn, c[0], c[1])
		if err != nil {
			t.Errorf("%s %s: %s", c[0], c[1], hide(err))
			continue
		}
		t.Logf("%s %s: %d", c[0], c[1], page.Total)
	}
	// The accounts of a test domain are new. A clock that is ahead shows the checks that go by age.
	for _, ahead := range []int{0, 400} {
		activedirectory.SetNowForTest(conn, time.Now().UTC().AddDate(0, 0, ahead))
		r, err := call[activedirectory.ReviewPage](l, conn, "review_directory", `{"limit":1}`)
		if err != nil {
			t.Fatal(hide(err))
		}
		t.Logf("review in %d days: %d of %d users enabled, %d computers, findings %v", ahead, r.Enabled, r.Users, r.Computers, r.CountsByID)
		for _, g := range r.NotChecked {
			t.Logf("not checked, or with gaps: %s", g.ID)
		}
	}
}
