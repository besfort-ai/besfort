// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The rights of the folder are all that keeps others from the socket. So whatever can stand for everybody is refused.
func TestWhyOpen(t *testing.T) {
	const domain = "S-1-5-21-1004336348-1177238915-682003330"
	me, err := windows.StringToSid(domain + "-1001")
	if err != nil {
		t.Fatal(err)
	}
	const guide = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	for rights, want := range map[string]string{
		"O:BA" + guide: "", "O:SY" + guide: "",
		"O:" + domain + "-1001" + guide:                                        "", // started by hand
		"O:BA" + guide + "(A;;0x1200a9;;;" + domain + "-1002)":                 "", // one person
		"O:BA" + guide + "(A;;0x1200a9;;;" + domain + "-500)":                  "", // the first Administrator
		"O:BA" + guide + "(A;;0x1200a9;;;S-1-12-1-1111-2222-3333-4444)":        "", // one person of Microsoft Entra
		"O:BA" + guide + "(D;;FA;;;WD)":                                        "",
		"O:" + domain + "-1002" + guide:                                        "belongs to somebody else",
		"O:BU" + guide:                                                         "belongs to somebody else",
		"O:BAD:NO_ACCESS_CONTROL":                                              "no list of rights",
		"O:BA" + guide + "(OA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;;BA)":   "kind that the relay doesn't know",
		"O:BA" + guide + `(XA;;FR;;;WD;(Member_of {SID(BA)}))`:                 "kind that the relay doesn't know",
		"O:BA" + guide + "(A;;FR;;;" + domain + "-513)":                        "is open to " + domain + "-513", // Domain Users
		"O:BA" + guide + "(A;;FR;;;" + domain + "-515)":                        "is open to",                    // Domain Computers
		"O:BA" + guide + "(A;OICIIO;FR;;;" + domain + "-513)":                  "is open to",                    // only for the socket itself
		"O:BA" + guide + "(A;;FR;;;" + domain + "-1002)(A;;FR;;;S-1-5-32-545)": "is open to S-1-5-32-545",       // Users
		"O:BA" + guide + "(A;;FR;;;S-1-5-32-546)":                              "is open to",                    // Guests
		"O:BA" + guide + "(A;;FR;;;S-1-5-32-547)":                              "is open to",                    // Power Users
		"O:BA" + guide + "(A;;FR;;;S-1-1-0)":                                   "is open to",                    // Everyone
		"O:BA" + guide + "(A;;FR;;;S-1-2-0)":                                   "is open to",                    // LOCAL
		"O:BA" + guide + "(A;;FR;;;S-1-2-1)":                                   "is open to",                    // CONSOLE LOGON
		"O:BA" + guide + "(A;;FR;;;S-1-5-2)":                                   "is open to",                    // NETWORK
		"O:BA" + guide + "(A;;FR;;;S-1-5-4)":                                   "is open to",                    // INTERACTIVE
		"O:BA" + guide + "(A;;FR;;;S-1-5-7)":                                   "is open to",                    // without a name
		"O:BA" + guide + "(A;;FR;;;S-1-5-11)":                                  "is open to",                    // Authenticated Users
		"O:BA" + guide + "(A;;FR;;;S-1-5-14)":                                  "is open to",                    // REMOTE INTERACTIVE LOGON
		"O:BA" + guide + "(A;;FR;;;S-1-5-15)":                                  "is open to",                    // This Organization
		"O:BA" + guide + "(A;;FR;;;S-1-5-113)":                                 "is open to",                    // Local account
		"O:BA" + guide + "(A;;FR;;;S-1-15-2-1)":                                "is open to",                    // ALL APPLICATION PACKAGES
		"O:BA" + guide + "(A;OICIIO;FA;;;S-1-3-0)":                             "is open to",                    // CREATOR OWNER
	} {
		sd, err := windows.SecurityDescriptorFromString(rights)
		if err != nil {
			t.Errorf("%s: %v", rights, err)
			continue
		}
		if got, err := whyOpen(sd, me); err != nil || (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q %v, want %q", rights, got, err, want)
		}
	}
}

// Behind a link stands a folder that somebody else can choose.
func TestNoLinkAsFolder(t *testing.T) {
	dir := t.TempDir()
	link, target := filepath.Join(dir, "link"), filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := closedFolder(filepath.Join(link, "s")); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Error(err)
	}
	// A start that is refused takes nothing away.
	old, err := net.Listen("unix", filepath.Join(target, "s"))
	if err != nil {
		t.Fatal(err)
	}
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	closeIt(old)
	l, err := listenAt(t.Context(), filepath.Join(link, "s"))
	closeIt(l)
	if _, gone := os.Lstat(filepath.Join(target, "s")); err == nil || gone != nil {
		t.Errorf("refused, but the old socket is gone: %v, %v", err, gone)
	}
}
