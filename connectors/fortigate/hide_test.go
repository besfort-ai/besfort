// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

type keepsLines struct{ lines []audit.Event }

func (k *keepsLines) Append(e audit.Event) (audit.Event, error) {
	k.lines = append(k.lines, e)
	return e, nil
}

// peopled puts people and public addresses into every text that somebody can type into a FortiGate.
func peopled(v any, key string) any {
	switch t := v.(type) {
	case map[string]any:
		if t["policyid"] == 7.0 {
			t["users"], t["groups"], t["fsso-groups"] = refsOf("Anna Planted"), refsOf("anna@planted.example"), refsOf("CN=Planted")
		}
		if t["policyid"] == 8.0 { // more than ten, so that the number of one starts like another
			var many []any
			for i := range 9 {
				many = append(many, refsOf(fmt.Sprintf("Planted %d", i))...)
			}
			t["users"] = many
		}
		for k := range t {
			if k != "users" && k != "groups" && k != "fsso-groups" {
				t[k] = peopled(t[k], k)
			}
		}
		for id, name := range map[float64]string{4: "public-web-1", 5: "x@planted.example", 6: "X@planted.example"} { // the last two look the same in an answer
			if services, ok := t["service"].([]any); ok && t["policyid"] == id {
				t["service"] = append(services, refsOf(name)...)
			}
		}
	case []any:
		for i := range t {
			t[i] = peopled(t[i], key)
		}
	case string:
		switch {
		case slices.Contains([]string{"comment", "comments", "description"}, key):
			return "Ben Planted has it"
		case slices.Contains([]string{"", "all", "none", "ALL", "always"}, t):
		case slices.Contains([]string{"name", "p2name", "alias", "hostname", "interface-name", "extintf", "schedule", "q_origin_key", "interface", "zone", "fqdn"}, key):
			return t + "_198.51.100.77_2001:db8::77/64_c.planted@example.com_site:2001:db8::78_198-51-100-77_198.51.100.78/1_198.51.100.1..198.51.100.9"
		}
	}
	return v
}

func refsOf(name string) []any { return []any{map[string]any{"name": name}} }

// peopledTools are the tools of a simulated FortiGate with people in it.
func peopledTools(t *testing.T, hide bool) (*mcpserver.Tools, []*sdk.Tool) {
	t.Helper()
	m, err := fortios.New(token)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, r)
		var answer map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
			t.Error(err)
		}
		answer["results"] = peopled(answer["results"], "")
		w.WriteHeader(rec.Code)
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	cl, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, Token: token, PinSHA256: devicetls.FormatPin(sum[:]), Hide: hide})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &keepsLines{}, CallsPerMinute: 60000}, conn)
	if err != nil {
		t.Fatal(err)
	}
	return tools, conn.Tools()
}

// Whatever a tool says about a FortiGate with this setting, no user, no comment, no e-mail address
// and no public address is in it.
func TestNobodyLeavesTheRelay(t *testing.T) {
	t.Parallel()
	real := regexp.MustCompile(`(?i)planted|198.51.100|203\.0\.113\.|192\.0\.2\.|2001:db8`)
	const aim = `{"source_ip":"192.168.10.41","destination_ip":"172.16.10.20","port":443}`
	found := map[bool]map[string]bool{false: {}, true: {}}
	for hide := range found {
		tools, all := peopledTools(t, hide)
		for _, tool := range all {
			for _, args := range []string{`{}`, `{"source_ip":"10.20.1.1","destination_ip":"192.168.10.50"}`, `{"name":"all"}`, `{"ip_address":"192.168.10.47"}`, `{"tunnel":"to_branch"}`, `{"kind":"firewall/policy"}`, aim} {
				res := tools.RunLink(t.Context(), link.Call{Tool: tool.Name, Args: json.RawMessage(args)})
				if res.Failed && args == `{}` && !slices.Contains([]string{"find_object_uses", "find_deciding_rule", "find_hardware_address", "explain_vpn_tunnel", "read_settings"}, tool.Name) { // these need more
					t.Errorf("%s: %v", tool.Name, res.Texts)
				}
				if res.Failed && args == aim && tool.Name == "find_deciding_rule" {
					t.Errorf("%s: %v", tool.Name, res.Texts)
				}
				if res.Failed && tool.Name == "read_settings" && strings.Contains(args, "kind") {
					t.Errorf("%s: %v", tool.Name, res.Texts)
				}
				if res.Failed && strings.Contains(res.Texts[0], "invalid arguments") {
					continue
				}
				for _, text := range res.Texts {
					if at := real.FindStringIndex(text); at != nil {
						found[hide][tool.Name] = true
						if hide {
							t.Errorf("%s %s: %s", tool.Name, args, text[max(0, at[0]-60):min(len(text), at[1]+60)])
						}
					}
				}
				if hide && args == `{}` && !res.Failed && tool.Name != "get_firewall_rule_hits" && tool.Name != "list_settings" && !strings.Contains(res.Texts[len(res.Texts)-1], "hidden_notice") {
					t.Errorf("%s doesn't say that something is hidden: %s", tool.Name, res.Texts[len(res.Texts)-1])
				}
			}
		}
	}
	// Without the setting, nearly every tool names somebody. So the check above can find them.
	if names := slices.Sorted(maps.Keys(found[false])); len(names) < 9 || !found[false]["find_object_uses"] || !found[false]["find_hardware_address"] || !found[false]["read_settings"] {
		t.Errorf("only these name anybody: %v", names)
	}
}

// Somebody asks for a computer by the name that an answer showed, and by one from before a restart.
func TestHardwareAddressOfAHiddenName(t *testing.T) {
	t.Parallel()
	tools, _ := peopledTools(t, true)
	ask := func(field, value string) (a fortigate.HardwareAnswer) {
		args, err := json.Marshal(map[string]string{field: value})
		if err != nil {
			t.Fatal(err)
		}
		res := tools.RunLink(t.Context(), link.Call{Tool: "find_hardware_address", Args: args})
		if res.Failed || json.Unmarshal([]byte(res.Texts[0]), &a) != nil {
			t.Fatalf("%s: %v", value, res.Texts)
		}
		return a
	}
	first := ask("ip_address", "192.168.10.47")
	if len(first.Found) != 1 || !strings.Contains(first.Found[0].Name, "public-") {
		t.Fatalf("no hidden name: %+v", first)
	}
	if again := ask("computer_name", first.Found[0].Name); again.Answer != "found" || again.Found[0].MAC != first.Found[0].MAC || again.Found[0].Name != first.Found[0].Name {
		t.Errorf("by its shown name: %+v", again)
	}
	// Only the whole name counts, so nobody can ask for a hidden one piece by piece.
	for _, part := range []string{"PC-BOOKS-07", "PC-BOOKS-07_198", "PC-BOOKS-07_198.51", strings.SplitN(first.Found[0].Name, ".", 2)[0] + "x"} {
		if a := ask("computer_name", part); a.Answer != "not found" {
			t.Errorf("by a part, %s: %+v", part, a)
		}
	}
	if old := ask("computer_name", "PC-public-zzz-1"); old.Answer != "not found" || !strings.Contains(old.Note, "didn't give since it started") {
		t.Errorf("a text from before a restart: %+v", old)
	}
	if none := ask("computer_name", "PC-99"); strings.Contains(none.Note, "didn't give") {
		t.Errorf("an ordinary name: %+v", none)
	}
}

// A question can have the text that stands for an address. When two names look the same in the answers, nobody guesses.
func TestHardwareAddressByWhatAnAnswerShows(t *testing.T) {
	t.Parallel()
	m, ts, pin := newLab(t)
	cl, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, Token: token, PinSHA256: pin, Hide: true})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &keepsLines{}, CallsPerMinute: 600}, conn)
	if err != nil {
		t.Fatal(err)
	}
	lease := func(ip, mac, name string) map[string]any {
		return map[string]any{"ip": ip, "mac": mac, "hostname": name, "expire_time": 4102444800}
	}
	if err := m.SetResults(fortigate.PathDHCP, []map[string]any{lease("198.51.100.7", "02:00:5e:00:10:01", "one"), lease("192.168.10.2", "02:00:5e:00:10:02", "a-198.51.100.9"), lease("192.168.10.3", "02:00:5e:00:10:03", "a-198-51-100-9")}); err != nil {
		t.Fatal(err)
	}
	ask := func(args map[string]string) link.Result {
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		return tools.RunLink(t.Context(), link.Call{Tool: "find_hardware_address", Args: b})
	}
	var a fortigate.HardwareAnswer
	for _, args := range []map[string]string{{"computer_name": "one"}, {"ip_address": ""}} {
		if args["computer_name"] == "" {
			args["ip_address"] = a.Found[0].IP // what the first answer showed
		}
		if res := ask(args); res.Failed || json.Unmarshal([]byte(res.Texts[0]), &a) != nil || a.Answer != "found" || a.Found[0].MAC != "02:00:5e:00:10:01" || !strings.HasPrefix(a.Found[0].IP, "public-") {
			t.Fatalf("%v: %v", args, res.Texts)
		}
	}
	if res := ask(map[string]string{"ip_address": "192.168.10.2"}); res.Failed || json.Unmarshal([]byte(res.Texts[0]), &a) != nil {
		t.Fatal(res.Texts)
	}
	if res := ask(map[string]string{"computer_name": a.Found[0].Name}); !res.Failed || !strings.Contains(res.Texts[0], "several names on this device look the same") {
		t.Errorf("%s: %v", a.Found[0].Name, res.Texts)
	}
}
