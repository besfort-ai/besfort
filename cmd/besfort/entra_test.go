// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/relay/internal/config"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/internal/support"
	azuremock "github.com/besfort-ai/relay/mock/azure"
	mock "github.com/besfort-ai/relay/mock/entra"
)

// leadTo leads the relay to a simulation of Microsoft on this computer, given as its address, a blank and the fingerprint of its
// certificate. A connection that isn't meant for one of Microsoft's three hosts fails. So does every one when there is no simulation:
// no test may reach Microsoft.
func leadTo(simulation string) func(*http.Transport) {
	address, pin, _ := strings.Cut(simulation, " ")
	return func(way *http.Transport) {
		way.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if pin != "" {
			check, err := devicetls.Config(pin, "")
			if err != nil {
				panic(err)
			}
			way.TLSClientConfig = check
		}
		way.DialContext = func(ctx context.Context, network, asked string) (net.Conn, error) {
			if !strings.HasPrefix(address, "127.0.0.1:") || asked != mock.SignInHost+":443" && asked != mock.ReadHost+":443" && asked != azuremock.ReadHost+":443" {
				return nil, errors.New("a test wants to go to " + asked)
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
	}
}

// microsoft starts a simulation of a directory that knows the certificate in file.
func microsoft(t *testing.T, stored, file string) (sim *mock.Server, address string) {
	t.Helper()
	_, c := pairOf(t, stored, file)
	sim = mock.New(c)
	return sim, leadHere(t, sim)
}

// leadHere starts a simulation, leads this relay and the ones that the test starts to it, and gives its address.
func leadHere(t *testing.T, sim http.Handler) (address string) {
	t.Helper()
	srv := httptest.NewTLSServer(sim)
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	to := srv.Listener.Addr().String() + " " + hex.EncodeToString(pin[:])
	t.Setenv("BESFORT_TEST_MICROSOFT", to)
	before := toMicrosoft
	t.Cleanup(func() { toMicrosoft = before })
	toMicrosoft = leadTo(to)
	return srv.Listener.Addr().String()
}

// madeByTheCommand runs besfort entra-key, and returns the folder of the keys, the stored key and the part of the config that fits.
func madeByTheCommand(t *testing.T, cfg string) (keys, stored, part string) {
	t.Helper()
	keys = t.TempDir()
	storeOf(t, folderStore(keys))
	t.Setenv("BESFORT_TEST_KEYS", keys)
	out, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office")
	credential := fmt.Sprintf(`"credential": "%s:entra-office"`, ownStore[runtime.GOOS])
	if code != 0 || !strings.Contains(out, credential+` and "certificate_file": "entra-office.cer".`) {
		t.Fatalf("entra-key: %d %s%s", code, out, errOut)
	}
	b, err := os.ReadFile(filepath.Join(keys, "entra-office"))
	if err != nil {
		t.Fatal(err)
	}
	return keys, string(b), fmt.Sprintf(`"entra":[{"name":"office","directory_id":%q,"application_id":%q,%s,"certificate_file":"entra-office.cer"}]`, mock.Directory, mock.App, credential)
}

func writeText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// From the command that makes the key to an answer, with nothing else in the config.
func TestEntraFromTheKeyToTheAnswer(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	_, stored, part := madeByTheCommand(t, cfg)
	writeText(t, cfg, "{"+part+"}")
	file := filepath.Join(filepath.Dir(cfg), "entra-office.cer")
	sim, _ := microsoft(t, stored, file)
	_, c := pairOf(t, stored, file)
	ends := c.NotAfter.UTC().Format("2006-01-02")
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 0 || !strings.Contains(out, "  office: ok, signed in to Microsoft Entra ID, the certificate of the relay ends on "+ends+"\n") || strings.Contains(out, "stored on") {
		t.Errorf("check: %d %s%s", code, out, errOut)
	}
	cs := overStdio(t, cfg)
	list, _ := answerOf(t, cs, "list_devices")
	answer := call(t, cs, "get_device_status", "office") + call(t, cs, "list_entra_users", "office") + call(t, cs, "list_entra_groups", "office") + call(t, cs, "list_entra_admins", "office") + list
	for _, want := range []string{`"certificate_ends":"` + ends + `"`, `"User.Read.All":"yes"`, "Microsoft Entra ID", "anna.albers@example.com", "Night Shift", `"role":"Global Administrator"`} {
		if !strings.Contains(answer, want) {
			t.Errorf("%s is missing in %s", want, answer)
		}
	}
	if tools, err := cs.ListTools(t.Context(), nil); err != nil || len(tools.Tools) != 7 {
		t.Errorf("tools: %v %v", tools, err)
	}
	for device, want := range map[string]string{"": "the config has nothing to review", "office": "the config has nothing to review"} {
		if _, errOut, code := runCLI(t, "--config", cfg, "review", "--device", device); code != 1 || !strings.Contains(errOut, want) {
			t.Errorf("review of %q: %d %s", device, code, errOut)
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
	if sim.Wrong() != 0 || sim.SignIns() != 3 { // of the check, of the client and for support
		t.Errorf("%d sign-ins, and %d requests that were neither one nor a GET", sim.SignIns(), sim.Wrong())
	}
}

func TestEntraCheckSaysWhatIsWrong(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	keys, stored, part := madeByTheCommand(t, cfg)
	file := filepath.Join(filepath.Dir(cfg), "entra-office.cer")
	sim, _ := microsoft(t, stored, file)
	right, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "entra-key", "shop"); code != 0 {
		t.Fatal(errOut)
	}
	place := ownStore[runtime.GOOS]
	service := map[string]string{"linux": "The relay's service needs the line LoadCredentialEncrypted= with this name", "windows": `"Run as administrator"`}[runtime.GOOS]
	for _, c := range []struct {
		what, from, to string // in the config
		do             func()
		code           int
		want           []string
	}{
		{"no key", ":entra-office", ":entra-none", nil, 1, []string{"office: FAILED: credential in " + place + ": there is no secret under this name", service, "This key comes from besfort entra-key, and not from besfort secret set"}},
		{"no key in a variable", place + ":entra-office", "env:ZEBRA_NONE", nil, 1, []string{"office: FAILED: credential in env: there is no secret under this name. The variable is only there"}},
		{"no certificate", "entra-office.cer", "entra-none.cer", nil, 1, []string{"office: FAILED: entra office: the certificate of the relay is not there: ", "entra-none.cer", "make both anew under another name"}},
		{"the certificate of another key", "entra-office.cer", "entra-shop.cer", nil, 1, []string{"office: FAILED: entra office: the certificate doesn't belong to the key. Both have to come from the same run of besfort entra-key"}},
		{"another key", ":entra-office", ":entra-shop", nil, 1, []string{"the certificate doesn't belong to the key"}},
		{"something else as the certificate", "", "", func() { writeText(t, file, "hello") }, 1, []string{"office: FAILED: entra office: the file in certificate_file holds no certificate"}},
		{"something else as the key", "", "", func() { writeText(t, filepath.Join(keys, "entra-office"), "zebra-7Hs2kW9c-4Tq8-secret") }, 1, []string{"office: FAILED: what is stored as its key is no key that the relay can read"}},
		{"a name for the ID", mock.Directory, "office.example", nil, 1, []string{"office: FAILED: entra office: the directory ID and the application ID must be the ones"}},
		{"another app", mock.App, mock.Directory, nil, 1, []string{"office: FAILED: ", "AADSTS700016", "check the application ID and the directory ID"}},
		{"a clock that is behind", "", "", func() { sim.Now = func() time.Time { return time.Now().Add(7 * time.Minute) } }, 0, []string{"office: ok, signed in", "\n    The clock of the relay's computer is 7 minutes behind Microsoft's, so set it right"}},
		{"a clock that is wrong by an hour", "", "", func() { sim.Now = func() time.Time { return time.Now().Add(-time.Hour) } }, 1, []string{"AADSTS700024", "The clock of the relay's computer is 60 minutes ahead of Microsoft's"}},
		{"a token that nobody can read", "", "", func() { sim.Opaque = true }, 0, []string{"office: ok, signed in", "\n    The relay couldn't see which rights its app has in this directory"}},
		{"no permission", "", "", func() { sim.Roles = nil }, 0, []string{"office: ok, signed in", "names no permission", "to sign in, the relay needs none."}},
		{"an app that may write", "", "", func() { sim.Roles = mock.List{"User.ReadWrite.All"} }, 1, []string{"office: FAILED: ", "take away from the app the permissions User.ReadWrite.All"}},
	} {
		sim.Now, sim.Opaque, sim.Roles = time.Now, false, mock.List{"User.Read.All"}
		if err := os.WriteFile(file, right, 0o600); err != nil {
			t.Fatal(err)
		}
		writeText(t, filepath.Join(keys, "entra-office"), stored)
		writeText(t, cfg, "{"+strings.Replace(part, c.from, c.to, 1)+"}")
		if c.do != nil {
			c.do()
		}
		out, errOut, code := runCLI(t, "--config", cfg, "check")
		if code != c.code || strings.Contains(out+errOut, "zebra-7Hs2") {
			t.Errorf("%s: %d %s%s", c.what, code, out, errOut)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: %q is missing in:\n%s", c.what, want, out)
			}
		}
		noneOf(t, c.what, out+errOut, stored)
	}
}

// The check names everything that is wrong with a directory at once, each mistake one time.
func TestEntraCheckNamesAllMistakes(t *testing.T) {
	part := `"entra":[{"name":"office","directory_id":"office.example","application_id":"` + mock.App + `","credential":"%s","certificate_file":"none.cer"}]`
	path := configWith(t, "{"+fmt.Sprintf(part, "nothing")+"}")
	out, _, code := runCLI(t, "--config", path, "check")
	if code != 1 || strings.Contains(out, "is valid") {
		t.Errorf("%d %s", code, out)
	}
	wantLines(t, out, "office: FAILED: entra office: the credential must begin with", "office: FAILED: entra office: the directory ID and the application ID must be",
		"office: FAILED: entra office: the certificate of the relay is not there")

	// An address in the place of the file is not repeated.
	path = configWith(t, strings.Replace("{"+fmt.Sprintf(part, "env:NOT_THERE")+"}", "none.cer", "https://abc:zebra@192.0.2.1", 1))
	if out, errOut, _ := runCLI(t, "--config", path, "check"); strings.Contains(out+errOut, "zebra") || strings.Count(out, "office: FAILED: entra office: ") != 2 {
		t.Errorf("%s%s", out, errOut)
	}

	// Empty settings are named once, by the config itself, and nothing else is made up about them.
	path = configWith(t, `{"entra":[{"name":"office"}]}`)
	out, errOut, code := runCLI(t, "--config", path, "check")
	if code != 1 || strings.Count(out+errOut, "is missing") != 4 || strings.Contains(out+errOut, "not there") || strings.Contains(out+errOut, "must be the ones") {
		t.Errorf("%d %s%s", code, out, errOut)
	}
}

// Without its key, a directory takes no other device away. Alone, the relay doesn't start.
func TestEntraWithoutItsKey(t *testing.T) {
	cfg := labConfig(t)
	keys, _, part := madeByTheCommand(t, cfg)
	if err := os.Remove(filepath.Join(keys, "entra-office")); err != nil {
		t.Fatal(err)
	}
	edit(t, cfg, "}]}", "}],"+part+"}")
	cs := overStdio(t, cfg)
	if got := call(t, cs, "get_device_status", "lab"); !strings.Contains(got, "FGT-LAB") {
		t.Errorf("the FortiGate next to it: %s", got)
	}
	if got := call(t, cs, "get_device_status", "office"); !strings.Contains(got, "besfort check says why") || strings.Contains(got, "credential") {
		t.Errorf("the directory: %s", got)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "office"); code != 1 || !strings.Contains(errOut, "there is no review for the directory office of Microsoft Entra ID; these can be reviewed: lab") {
		t.Errorf("review: %d %s", code, errOut)
	}
	writeText(t, cfg, "{"+part+"}")
	if _, errOut, code := runCLI(t, "--config", cfg, "mcp"); code != 1 || !strings.Contains(errOut, "device office: credential in "+ownStore[runtime.GOOS]) {
		t.Errorf("alone: %d %s", code, errOut)
	}
}

// With the setting, an address goes out only as a stand-in. The only text from outside is a permission in an error.
func TestEntraHides(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	_, stored, part := madeByTheCommand(t, cfg)
	sim, _ := microsoft(t, stored, filepath.Join(filepath.Dir(cfg), "entra-office.cer"))
	sim.Roles = mock.List{"198.51.100.7"}
	for _, hide := range []bool{false, true} {
		writeText(t, cfg, "{"+strings.Replace(part, "}]", fmt.Sprintf(`,"hide_users_and_public_addresses":%v}]`, hide), 1)+"}")
		if got := call(t, overStdio(t, cfg), "get_device_status", "office"); !strings.Contains(got, "take away from the app") || strings.Contains(got, "198.51.100.7") == hide {
			t.Errorf("hide %v: %s", hide, got)
		}
	}
	// A question with a stand-in of an answer before finds the same person, and the record has no name either.
	sim.Roles = mock.List{"User.Read.All", "GroupMember.Read.All", "RoleManagement.Read.Directory"}
	cs := overStdio(t, cfg)
	ask := func(tool string, args map[string]any) string {
		t.Helper()
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %+v", tool, err, res)
		}
		return res.Content[0].(*mcp.TextContent).Text
	}
	members := ask("get_entra_group_members", map[string]any{"group": "VPN Users"})
	standIn := regexp.MustCompile(`user-[a-z2-7]{3}-[0-9]+`).FindString(members)
	one, admins := ask("list_entra_users", map[string]any{"search": standIn}), ask("list_entra_admins", nil)
	if standIn == "" || !strings.Contains(one, `"total":1`) || !strings.Contains(one, `"display_name":"`+standIn+`"`) || !strings.Contains(one, mock.ID(1)) {
		t.Errorf("%q: %s\n%s", standIn, one, members)
	}
	record, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	holdsNone(t, members+one+admins+ask("list_entra_users", nil)+string(record), "Anna", "Albers", "anna.albers", "Celik")
}

// The file for support has nothing that names the directory, its app or a file.
func TestSupportWithEntra(t *testing.T) {
	cfg := labConfig(t)
	_, stored, part := madeByTheCommand(t, cfg)
	file := filepath.Join(filepath.Dir(cfg), "entra-office.cer")
	microsoft(t, stored, file)
	second := func(name, from, to string) string {
		one := strings.TrimSuffix(strings.TrimPrefix(part, `"entra":[`), "]")
		return strings.Replace(strings.Replace(one, `"office"`, `"`+name+`"`, 1), from, to, 1)
	}
	edit(t, cfg, "}]}", `}],"unifi":[{"name":"wifi","url":"https://192.0.2.1","credential":"env:NOT_THERE"}],`+strings.TrimSuffix(part, "]")+","+second("zebra-two", "entra-office.cer", "zebra-lost.cer")+","+second("zebra-three", ":entra-office", ":zebra-key")+"]}")
	got := supportFile(t, cfg)
	noneOf(t, "the file", got, stored)
	holdsNone(t, got, "zebra", "entra-office", mock.Directory, mock.App, filepath.Dir(cfg))
	_, c := pairOf(t, stored, file)
	place := ownStore[runtime.GOOS]
	for _, want := range []string{
		"device 2: UniFi, ",
		"device 3: Microsoft Entra ID, key in " + place + "\n    ok after ",
		", the certificate ends on " + c.NotAfter.UTC().Format("2006-01-02") + "\n",
		"device 4: Microsoft Entra ID, key in " + place + "\n    FAILED after ",
		"the certificate of the relay is not there: open [file 4]: ",
		"device 5: Microsoft Entra ID, key in " + place + "\n    FAILED after ",
		"comes from besfort entra-key, and not from besfort secret set",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
	// The two IDs get names of their own, so that somebody who helps can tell them apart.
	names := new(support.Cleaner)
	deviceNames(names, &config.Config{Entra: []config.Entra{{Name: "office", DirectoryID: mock.Directory, ApplicationID: mock.App}}})
	if got := names.Clean("check " + mock.App + " and " + mock.Directory); !strings.Contains(got, "[application 1]") || !strings.Contains(got, "[directory 1]") {
		t.Errorf("the two IDs: %s", got)
	}
}
