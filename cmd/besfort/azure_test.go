// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	readentra "github.com/besfort-ai/relay/connectors/entra"
	"github.com/besfort-ai/relay/internal/config"
	"github.com/besfort-ai/relay/internal/support"
	mock "github.com/besfort-ai/relay/mock/azure"
	"github.com/besfort-ai/relay/mock/entra"
)

// azureLab is a config with Azure in it, a key from besfort entra-key, and a simulation with one subscription and one open rule.
func azureLab(t *testing.T) (cfg, stored, part string, sim *mock.Server) {
	t.Helper()
	cfg = filepath.Join(t.TempDir(), "config.json")
	_, stored, part = madeByTheCommand(t, cfg)
	part = strings.Replace(part, `"entra":`, `"azure":`, 1)
	writeText(t, cfg, "{"+part+"}")
	_, c := pairOf(t, stored, filepath.Join(filepath.Dir(cfg), "entra-office.cer"))
	sim = mock.New(c)
	sim.Networks[mock.ID(1)] = []entra.Object{mock.SecurityGroup(1, "web", entra.List{mock.SecurityRule("remote", 100, "Inbound", "protocol", "Tcp", "destinationPortRange", "3389")})}
	leadHere(t, sim)
	return cfg, stored, part, sim
}

// From the command that makes the key to an answer and a review, with nothing else in the config.
func TestAzureFromTheKeyToTheAnswer(t *testing.T) {
	cfg, stored, _, sim := azureLab(t)
	_, c := pairOf(t, stored, filepath.Join(filepath.Dir(cfg), "entra-office.cer"))
	ends := c.NotAfter.UTC().Format("2006-01-02")
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 0 || !strings.Contains(out, "  office: ok, signed in to Microsoft Azure, subscriptions that the relay may use: 1 of 1, the certificate of the relay ends on "+ends+"\n    Only subscriptions in which the app has a role are in here. Azure doesn't tell the relay about others. ") || strings.Contains(out, "stored on") {
		t.Errorf("check: %d %s%s", code, out, errOut)
	}
	cs := overStdio(t, cfg)
	list, _ := answerOf(t, cs, "list_devices")
	answer := call(t, cs, "get_device_status", "office") + call(t, cs, "list_firewall_rules", "office") + call(t, cs, "list_public_addresses", "office") + call(t, cs, "review_firewall", "office") + list
	if n := strings.Count(answer, "Azure doesn't tell the relay about others."); n != 4 {
		t.Errorf("%d of 4 answers say that subscriptions can be missing", n)
	}
	for _, want := range []string{`"certificate_ends":"` + ends + `"`, "Microsoft Azure", mock.ID(1), `"remote"`, `"AZU-002"`} {
		if !strings.Contains(answer, want) {
			t.Errorf("%s is missing in %s", want, answer)
		}
	}
	tools, err := cs.ListTools(t.Context(), &mcp.ListToolsParams{})
	if err != nil || len(tools.Tools) != 6 {
		t.Errorf("tools: %+v %v", tools, err)
	}
	for _, device := range []string{"", "office"} {
		if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", device); code != 0 || !strings.Contains(out, "# Firewall review: office\n") || !strings.Contains(out, "opens TCP 3389 (RDP) to the whole internet (AZU-002)") {
			t.Errorf("review of %q: %d %s%s", device, code, out, errOut)
		}
	}
	help := supportFile(t, cfg)
	record, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{"the check": out + errOut, "an answer": answer, "the file for support": help, "the record": string(record)} {
		noneOf(t, what, text, stored)
		if strings.Contains(text, sim.Token()) {
			t.Errorf("%s holds the token", what)
		}
	}
	holdsNone(t, help, "entra-office", entra.Directory, entra.App, mock.ID(1), "Production")
	if want := "device 1: Microsoft Azure, key in " + ownStore[runtime.GOOS] + "\n    ok after "; !strings.Contains(help, want) || !strings.Contains(help, ", the certificate ends on "+ends+"\n") {
		t.Errorf("%q is missing:\n%s", want, help)
	}
	if sim.Wrong() != 0 {
		t.Errorf("%d requests that were neither the sign-in nor a GET", sim.Wrong())
	}
}

func TestAzureCheckSaysWhatIsWrong(t *testing.T) {
	cfg, _, part, sim := azureLab(t)
	right := sim.Assignments[mock.ID(1)]
	for _, c := range []struct {
		what, from, to string // in the config
		do             func()
		code           int
		want           []string
	}{
		{"no certificate", "entra-office.cer", "none.cer", nil, 1, []string{"office: FAILED: azure office: the certificate of the relay is not there: "}},
		{"a name for the ID", entra.Directory, "office.example", nil, 1, []string{"office: FAILED: azure office: the directory ID and the application ID must be the ones"}},
		{"another app", entra.App, entra.Directory, nil, 1, []string{"office: FAILED: ", "AADSTS700016"}},
		{"no subscription", "", "", func() { sim.Subscriptions = nil }, 1, []string{"office: FAILED: azure office: Microsoft took the sign-in, but there is no subscription that the relay may use. Microsoft lists no subscription for the app"}},
		{"an app that may write", "", "", func() { sim.Assignments[mock.ID(1)] = []entra.Object{mock.Assignment(1, 1, mock.Owner)} }, 1, []string{"office: FAILED: azure office: ", "Not used: subscription " + mock.ID(1) + ". "}},
		{"one of two", "", "", func() { sim.Subscriptions = append(sim.Subscriptions, mock.Subscription(2, "Test")) }, 0, []string{"office: ok, signed in to Microsoft Azure, subscriptions that the relay may use: 1 of 2, ", "\n    Not used: subscription " + mock.ID(2) + ". ", " Azure doesn't tell the relay about others. "}},
	} {
		sim.Subscriptions, sim.Assignments[mock.ID(1)] = []entra.Object{mock.Subscription(1, "Production")}, right
		writeText(t, cfg, "{"+strings.Replace(part, c.from, c.to, 1)+"}")
		if c.do != nil {
			c.do()
		}
		out, errOut, code := runCLI(t, "--config", cfg, "check")
		if code != c.code {
			t.Errorf("%s: %d %s%s", c.what, code, out, errOut)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: %q is missing in:\n%s", c.what, want, out)
			}
		}
	}
}

// The check names everything that is wrong with the settings at once, also without the key.
func TestAzureCheckNamesAllMistakes(t *testing.T) {
	path := configWith(t, `{"azure":[{"name":"office","directory_id":"office.example","application_id":"`+entra.App+`","credential":"nothing","certificate_file":"none.cer"}]}`)
	out, _, code := runCLI(t, "--config", path, "check")
	if code != 1 || strings.Contains(out, "is valid") {
		t.Errorf("%d %s", code, out)
	}
	wantLines(t, out, "office: FAILED: azure office: the credential must begin with", "office: FAILED: azure office: the directory ID and the application ID must be",
		"office: FAILED: azure office: the certificate of the relay is not there")

	// A certificate of another kind, and no key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	one := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, one, one, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path = configWith(t, `{"azure":[{"name":"office","directory_id":"`+entra.Directory+`","application_id":"`+entra.App+`","credential":"env:NOT_THERE","certificate_file":"none.cer"}]}`)
	writeText(t, filepath.Join(filepath.Dir(path), "none.cer"), string(der))
	if out, _, code := runCLI(t, "--config", path, "check"); code != 1 || strings.Count(out, "office: FAILED: ") != 2 || !strings.Contains(out, "office: FAILED: azure office: the key must be an RSA key") {
		t.Errorf("%d %s", code, out)
	}
}

// Without its key, Azure takes no other device away. The reason stays on this computer.
func TestAzureWithoutItsKey(t *testing.T) {
	cfg := labConfig(t)
	keys, _, part := madeByTheCommand(t, cfg)
	if err := os.Remove(filepath.Join(keys, "entra-office")); err != nil {
		t.Fatal(err)
	}
	edit(t, cfg, "}]}", "}],"+strings.Replace(part, `"entra":`, `"azure":`, 1)+"}")
	cs := overStdio(t, cfg)
	if got := call(t, cs, "get_device_status", "lab"); !strings.Contains(got, "FGT-LAB") {
		t.Errorf("the FortiGate next to it: %s", got)
	}
	if got := call(t, cs, "get_device_status", "office"); !strings.Contains(got, "besfort check says why") || strings.Contains(got, "credential") {
		t.Errorf("Azure: %s", got)
	}
	if got := endDatesOf(t, cfg)["office"]; got.Ends != "" || !strings.Contains(got.Reason, "besfort check says why") || strings.Contains(got.Reason, "credential") {
		t.Errorf("the end of its certificate: %+v", got)
	}
}

// The status, the check and the list of all ends say it when the certificate of the relay ends soon.
func TestAzureCertificateEndsSoon(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	keys, _, part := madeByTheCommand(t, cfg)
	now := time.Now()
	_, _, ends, err := readentra.NewKey(now)
	if err != nil {
		t.Fatal(err)
	}
	key, der, ends, err := readentra.NewKey(now.Add(now.Sub(ends) + 10*24*time.Hour + time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(filepath.Dir(cfg), "entra-office.cer")
	writeText(t, file, string(der))
	writeText(t, filepath.Join(keys, "entra-office"), key)
	writeText(t, cfg, "{"+strings.Replace(part, `"entra":`, `"azure":`, 1)+"}")
	_, c := pairOf(t, key, file)
	leadHere(t, mock.New(c))
	day := ends.UTC().Format(time.DateOnly)
	want := "The certificate of the relay ends on " + day + ", in "
	if got := endDatesOf(t, cfg)["office"]; got.Ends != day || !strings.HasPrefix(got.Note, want) {
		t.Errorf("the list: %+v", got)
	}
	if got := call(t, overStdio(t, cfg), "get_device_status", "office"); !strings.Contains(got, want) {
		t.Errorf("the status: %s", got)
	}
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, want) {
		t.Errorf("the check: %d %s", code, out)
	}
}

// A review that could not do everything ends with the code for that.
func TestAzureReviewWithAGap(t *testing.T) {
	cfg, _, _, sim := azureLab(t)
	sim.Networks[mock.ID(1)] = []entra.Object{mock.SecurityGroup(1, "web", entra.List{mock.SecurityRule("remote", 100, "Inbound", "protocol", "Tcp", "destinationPortRange", "3389")}, "provisioningState", "Updating")}
	if out, errOut, code := runCLI(t, "--config", cfg, "review"); code != 3 || !strings.Contains(out, "Maybe about something old: ") {
		t.Errorf("%d %s%s", code, out, errOut)
	}
}

// The file for support counts the devices in the order of the check, and knows the tools for Azure.
func TestAzureInTheFileForSupport(t *testing.T) {
	one := config.Entra{Name: "zebra", DirectoryID: entra.Directory, ApplicationID: entra.App}
	names := new(support.Cleaner)
	calls := deviceNames(names, &config.Config{UniFi: []config.UniFi{{Name: "wifi"}}, Entra: []config.Entra{{Name: "people"}}, Azure: []config.Entra{one}})
	if calls["wifi"] != "device 1" || calls["people"] != "device 2" || calls["zebra"] != "device 3" {
		t.Errorf("%v", calls)
	}
	if got := names.Clean("check " + entra.App + " and " + entra.Directory); !strings.Contains(got, "[application 3]") || !strings.Contains(got, "[directory 3]") {
		t.Errorf("the two IDs: %s", got)
	}
	if !ownTools()["list_public_addresses"] {
		t.Error("the tools for Azure are missing")
	}
}

// With the setting, a public address goes out only as a stand-in.
func TestAzureHides(t *testing.T) {
	cfg, _, part, sim := azureLab(t)
	sim.Networks[mock.ID(1)] = []entra.Object{mock.SecurityGroup(1, "web", entra.List{mock.SecurityRule("from-198.51.100.7", 100, "Inbound", "sourceAddressPrefix", "198.51.100.7", "destinationAddressPrefix", "10.0.0.4"),
		mock.SecurityRule("other", 200, "Inbound", "sourceAddressPrefix", "10.0.0.5")})}
	for _, hide := range []bool{false, true} {
		writeText(t, cfg, "{"+strings.Replace(part, "}]", fmt.Sprintf(`,"hide_users_and_public_addresses":%v}]`, hide), 1)+"}")
		cs := overStdio(t, cfg)
		rules, review := call(t, cs, "list_firewall_rules", "office"), call(t, cs, "review_firewall", "office")
		if strings.Contains(rules+review, "198.51.100.7") == hide || regexp.MustCompile(`public-[a-z2-7]{3}-[0-9]+`).MatchString(rules) != hide || !strings.Contains(rules, "10.0.0.4") {
			t.Errorf("hide %v: %s\n%s", hide, rules, review)
		}
	}
}
