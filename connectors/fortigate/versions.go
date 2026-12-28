// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The relay is made for this line of FortiOS, and these versions of it were read on a real
// device. docs/devices.md names them.
const madeFor = "7.4"

var testedOn = []string{"7.4.14"}

var versionText = regexp.MustCompile(`^v?(\d{1,3}\.\d{1,3})\.(\d{1,3})$`)

// VersionNote says what a person has to know about the version a FortiGate names in its
// answers. It is empty for a tested one.
func VersionNote(version string) string {
	tested := strings.Join(testedOn, ", ")
	m := versionText.FindStringSubmatch(version)
	switch {
	case m == nil && version != "":
		return fmt.Sprintf("The FortiGate names its FortiOS version in a way that this relay can't read. The relay is made for %s and tested on %s. Values can be missing or wrong, so compare them with the firewall.", madeFor, tested)
	case m == nil:
		return fmt.Sprintf("The FortiGate does not name its FortiOS version. This relay is made for %s and tested on %s. Values can be missing or wrong, so compare them with the firewall.", madeFor, tested)
	case slices.Contains(testedOn, m[1]+"."+m[2]):
		return ""
	case m[1] == madeFor:
		return fmt.Sprintf("This relay is made for FortiOS %s and tested on %s. This FortiGate has %s.%s.", madeFor, tested, m[1], m[2])
	}
	return fmt.Sprintf("This relay is made for FortiOS %s and tested on %s. This FortiGate has %s.%s. A value can be missing or wrong, so compare important ones with the firewall.", madeFor, tested, m[1], m[2])
}

// before reports whether a version is older than this patch of a line. False when it can't be read.
func before(version, line string, patch int) bool {
	m := versionText.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	n, _ := strconv.Atoi(m[2])
	return older(m[1], line) || m[1] == line && n < patch
}

// countsOneWay reports whether this version leaves out, in the counters of a policy with the action
// IPsec, what comes in through the VPN. Fortinet fixed it in 7.2.9, 7.4.5 and 7.6.1. A version that
// can't be read counts as one of them.
func countsOneWay(version string) bool {
	return !versionText.MatchString(version) || before(version, "7.2", 9) ||
		!before(version, "7.4", 0) && before(version, "7.4", 5) || !before(version, "7.6", 0) && before(version, "7.6", 1)
}

// older compares two lines of FortiOS, such as 7.2 and 7.4.
func older(a, b string) bool {
	number := func(s string) int {
		major, minor, _ := strings.Cut(s, ".")
		x, _ := strconv.Atoi(major)
		y, _ := strconv.Atoi(minor)
		return x*1000 + y
	}
	return number(a) < number(b)
}
