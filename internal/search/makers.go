// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package search

import (
	"crypto/x509"
	"slices"
	"strings"
)

const (
	guideFortiGate = "fortigate-setup.md"
	guideOPNsense  = "opnsense-setup.md"
	guideUniFi     = "unifi-setup.md"
	guideSwitch    = "switch-setup.md"
	guideSNMP      = "snmp-device-setup.md"
)

const mikroTik = 14988

// makers are numbers from the list of the IANA: https://www.iana.org/assignments/enterprise-numbers. Numbers of programs that
// run on devices of many makers, such as 8072 of Net-SNMP, are not here.
var makers = map[uint32]string{
	9: "Cisco", 11: "HP", 171: "D-Link", 253: "Xerox", 318: "APC", 367: "Ricoh", 476: "Vertiv", 534: "Eaton", 641: "Lexmark", 674: "Dell", 789: "NetApp", 850: "Tripp Lite",
	890: "Zyxel", 1248: "Epson", 1347: "Kyocera", 1588: "Brocade", 1602: "Canon", 1916: "Extreme Networks", 2001: "Oki", 2011: "Huawei", 2435: "Brother", 2620: "Check Point",
	2636: "Juniper", 3375: "F5", 3808: "CyberPower", 4329: "Siemens", 4526: "Netgear", 6486: "Alcatel-Lucent Enterprise", 6574: "Synology", 6876: "VMware", 8741: "SonicWall",
	10704: "Barracuda", 11863: "TP-Link", 12356: "Fortinet", 14823: "Aruba", mikroTik: "MikroTik", 18334: "Konica Minolta", 24681: "QNAP", 25053: "Ruckus", 25461: "Palo Alto Networks",
	25506: "H3C", 30065: "Arista", 41112: "Ubiquiti", 47196: "Hewlett Packard Enterprise",
}

// judge says what this can be. Everything it goes by comes from the device, so it is a hint for the administrator.
func (h heard) judge() Found {
	f := Found{State: NotRecognized}
	for _, c := range h.certificates {
		if f.Says == "" {
			f.Says = c.Subject.CommonName
		}
		switch names := namesOf(c); {
		case strings.Contains(names, "fortinet") && (strings.Contains(names, "fortigate") || strings.HasPrefix(c.Subject.CommonName, "FG") || strings.HasPrefix(c.Subject.CommonName, "FWF")):
			return Found{State: Recognized, What: "Fortinet FortiGate", Says: c.Subject.CommonName, Guide: guideFortiGate}
		case strings.Contains(names, "opnsense"):
			return Found{State: Recognized, What: "OPNsense firewall", Says: c.Subject.CommonName, Guide: guideOPNsense}
		case strings.Contains(names, "unifi"):
			return Found{State: Recognized, What: "Ubiquiti UniFi console", Says: c.Subject.CommonName, Guide: guideUniFi}
		}
	}
	switch {
	case h.maker == mikroTik || strings.HasPrefix(h.greeting, "SSH-2.0-ROSSSH"):
		f.State, f.What, f.Guide = Recognized, "MikroTik", guideSwitch
	case h.snmp:
		f.State, f.What, f.Guide = NotTested, makers[h.maker], guideSNMP
	}
	return f
}

// HasReader reports whether a certificate is the one of a device that the relay reads in its own way. A device with a
// certificate of somebody else can't be recognized by it.
func HasReader(c *x509.Certificate) bool {
	return heard{certificates: []*x509.Certificate{c}}.judge().State == Recognized || strings.Contains(namesOf(c), "veeam")
}

// namesOf are the names in a certificate that say what the device is, in small letters. The authority behind it says nothing about
// that: many people make their own on a firewall, and then sign the certificates of all their servers with it.
func namesOf(c *x509.Certificate) string {
	return strings.ToLower(strings.Join(slices.Concat([]string{c.Subject.CommonName}, c.Subject.Organization, c.Subject.OrganizationalUnit), "\n"))
}
