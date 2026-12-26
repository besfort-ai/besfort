package views

// deviceKind is how the pages call one type of device that a relay reports. Every page takes the words from here.
type deviceKind struct {
	one, many string
	long      string   // where there is room, when it says more than one
	words     []string // what people look for, in small letters
	review    string   // what "Review this" goes on with. Empty when there is no review
	noVersion bool     // the relay may never say one, so the pages don't call it unknown
}

var deviceKinds = map[string]deviceKind{
	"FortiGate":        {one: "FortiGate firewall", many: "FortiGate firewalls", words: []string{"fortigate firewalls", "firewalls"}, review: "firewall"},
	"OPNsense":         {one: "OPNsense firewall", many: "OPNsense firewalls", words: []string{"opnsense firewalls", "firewalls"}, review: "firewall"},
	"Switch":           {one: "Network switch", many: "Network switches", words: []string{"network switches", "switches"}, review: "switch"},
	"Active Directory": {one: "Active Directory domain", many: "Active Directory domains", words: []string{"active directory domains", "domains"}, review: "domain"},
	"Veeam":            {one: "Veeam backup server", many: "Veeam backup servers", words: []string{"veeam backup servers", "backup servers"}, noVersion: true},
	"UniFi":            {one: "UniFi console", many: "UniFi consoles", long: "UniFi console (WiFi and network)", words: []string{"unifi consoles", "consoles", "wifi"}},
}

// kindOf falls back to the word of the relay, which can know more types than this server.
func kindOf(device string) deviceKind {
	k, ok := deviceKinds[device]
	if !ok {
		k = deviceKind{one: device, many: device}
	}
	if k.long == "" {
		k.long = k.one
	}
	return k
}

// DevicesOfKind is the title of a list with devices of one type.
func DevicesOfKind(device string) string { return kindOf(device).many }

// reviewLabel is on the button that reviews a device.
func (d Device) reviewLabel() string { return "Review this " + kindOf(d.Type).review }

// noReview says that a device answers and Besfort has no review for it. A page says so in place of the button.
func (d Device) noReview() bool { return d.Reachable && kindOf(d.Type).review == "" }

// withoutVersion says that there is no version to show, and no reason to call it unknown.
func (d Device) withoutVersion() bool { return d.Version == "" && kindOf(d.Type).noVersion }
