package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/web/views"
)

// question is an example for people to copy. It shows only while the relay offers all the tools it needs.
type question struct {
	text  string // "{}" is the name of a device. Without it, the question is about all of its kind
	tools []string
}

// mostExamples is how many a kind of device shows: the first ones that the relay can answer.
const mostExamples = 5

// kind is a type of device that a relay can read.
type kind struct {
	device    string // as the relay calls the type
	some      string // stands for a device whose name is no plain name
	simulated bool   // the relay never read a real one
	questions []question
}

var kinds = []kind{
	{device: "FortiGate", some: "my FortiGate", questions: []question{
		{"Review {}. What should I look at first, and why?", []string{"review_firewall"}},
		{"Which rule on {} decides when 10.0.0.25 on interface lan wants to reach 192.0.2.10 on port 443 through interface wan1?", []string{"find_deciding_rule"}},
		{"Which firewall rules on {} have not been used for 90 days?", []string{"list_firewall_rules", "get_firewall_rule_hits"}},
		{"Which rules on {} let something in from the internet?", []string{"list_firewall_rules", "list_interfaces"}},
		{"Which VPN tunnels on {} are down?", []string{"list_vpn_tunnels"}},
		{"What does {} forward from the internet to computers inside?", []string{"list_nat_rules", "list_firewall_rules"}},
	}},
	{device: "OPNsense", some: "my OPNsense", questions: []question{
		{"Review {}. What should I look at first, and why?", []string{"review_firewall"}},
		{"Which rules on {} are too open, and why?", []string{"list_firewall_rules", "list_address_objects", "list_interfaces"}},
		{"Which aliases do the rules on {} use, and what is behind them?", []string{"list_firewall_rules", "list_address_objects"}},
		{"Which version does {} run, and is a VPN down right now?", []string{"get_device_status", "list_vpn_tunnels", "list_interfaces"}},
	}},
	{device: "Switch", some: "my switch", questions: []question{
		{"Review {}. What should worry me, and why?", []string{"review_switch"}},
		{"What is connected to {}, and at which port?", []string{"list_neighbors", "list_mac_addresses"}},
		{"At which switch and port is the device with the hardware address 00:00:5e:00:53:01 plugged in?", []string{"find_device_port"}},
		{"Which ports on {} are down, and for how long?", []string{"list_interfaces"}},
		{"Which VLANs does {} have, and which ports carry them?", []string{"list_vlans"}},
		{"Which ports on {} have errors?", []string{"list_interfaces"}},
		{"How much power over Ethernet does {} give, and how much is left?", []string{"list_power_ports"}},
	}},
	{device: "Active Directory", some: "of our company", questions: []question{
		{"Review the domain {}. What should we clean up first, and why?", []string{"review_directory"}},
		{"Who has the rights of an administrator in the domain {}, and through which groups?", []string{"list_privileged_accounts"}},
		{"Which accounts in the domain {} have not been used for 90 days?", []string{"list_directory_users"}},
		{"Which computers in the domain {} run a Windows without free updates?", []string{"list_directory_computers"}},
		{"How long must a password be in the domain {}, and when does an account get locked?", []string{"get_directory_domain"}},
	}},
	{device: "Veeam", some: "our backup server", simulated: true, questions: []question{
		{"Did last night's backups on {} run, and what went wrong?", []string{"list_backup_jobs", "list_backup_runs"}},
		{"Which machines on {} have no good copy from the last 2 days?", []string{"list_backed_up_machines"}},
		{"Which computers of our domain have no backup on {}?", []string{"find_machines_without_backup", "list_directory_computers"}},
		{"How full is the backup storage of {}?", []string{"list_backup_storage"}},
	}},
	{device: "UniFi", some: "our UniFi console", simulated: true, questions: []question{
		{"Which network devices on {} are not online?", []string{"list_network_devices"}},
		{"Who is connected to {} right now, and where?", []string{"list_connected_clients"}},
		{"Which WiFi networks does {} have, and how are they protected?", []string{"list_wifi_networks"}},
	}},
}

// plainName is a name as people give it in the settings of a relay. Nothing else gets into a question,
// because people paste the question into their AI client.
var plainName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (s *Server) askPage(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	devices, told, connected := s.relays.Devices(u.TenantID)
	v := whatToAsk(devices, s.relays.Tools(u.TenantID))
	v.Connected, v.Told = connected, !told.IsZero()
	if !connected {
		st, err := s.relays.Status(r.Context(), u.TenantID)
		if err != nil {
			s.relayFailed(w, r, err)
			return
		}
		if st.Relay != nil {
			v.Away = st.Relay.Name
		}
	}
	called := s.called(r.Context(), u.TenantID)
	for _, k := range v.Kinds { // the questions stay as they are: an AI client only knows the name on the relay
		for i, d := range k.Devices {
			k.Devices[i] = withCalled(d, called)
		}
	}
	if p, ok := s.userPage(w, r, u, "What can I ask?", "devices"); ok {
		s.render(w, r, http.StatusOK, views.AskPage(p, viewUser(*u), v))
	}
}

// whatToAsk puts together what the relay can read now and which examples fit that.
func whatToAsk(devices []link.Device, tools []link.Tool) (v views.Ask) {
	offered := map[string]bool{}
	for _, t := range tools {
		offered[t.Name] = true
		title := t.Title
		if title == "" {
			title = t.Name
		}
		if !slices.Contains(v.Tools, title) {
			v.Tools = append(v.Tools, title)
		}
	}
	byType := map[string][]link.Device{}
	for _, d := range devices {
		byType[d.Type] = append(byType[d.Type], d)
	}
	for _, k := range kinds {
		list := byType[k.device]
		delete(byType, k.device)
		if len(list) == 0 {
			continue
		}
		about := askAbout(k.device, list)
		about.Simulated = k.simulated
		name := k.some
		for _, d := range list { // the first one that answers now
			if d.Reachable && plainName.MatchString(d.Name) {
				name = d.Name
				break
			}
		}
		for _, q := range k.questions {
			if len(about.Questions) < mostExamples && !slices.ContainsFunc(q.tools, func(t string) bool { return !offered[t] }) {
				about.Questions = append(about.Questions, strings.ReplaceAll(q.text, "{}", name))
			}
		}
		v.Kinds = append(v.Kinds, about)
	}
	var others []string
	for t := range byType {
		others = append(others, t)
	}
	slices.Sort(others)
	for _, t := range others {
		v.Kinds = append(v.Kinds, askAbout(t, byType[t]))
	}
	return v
}

func askAbout(device string, list []link.Device) views.AskKind {
	k := views.AskKind{Title: views.DevicesOfKind(device), Silent: true}
	for _, d := range list {
		k.Devices = append(k.Devices, d.Name)
		if d.Reachable {
			k.Silent = false
		}
	}
	return k
}
