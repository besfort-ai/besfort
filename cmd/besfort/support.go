// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/connectors/apidevices"
	"github.com/besfort-ai/besfort/connectors/azure"
	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/connectors/snmpdevices"
	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/connectors/unifi"
	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/secrets"
	"github.com/besfort-ai/besfort/internal/support"
)

// cmdSupport writes a file that a person can show to others who help. It holds fixed fields, and errors
// that went through a support.Cleaner. It works with a broken config too, because then people need help.
func cmdSupport(ctx context.Context, cfgPath string, stdout io.Writer) error {
	now := time.Now()
	f, err := newSupportFile(now)
	if err != nil {
		return fmt.Errorf("the file belongs into the folder where you are, and it can't be made there: %w. Go to a folder where you may write, such as your own, and run it again", err)
	}
	report := supportReport(ctx, cfgPath, now)
	if ctx.Err() != nil { // the devices that it didn't reach any more would look broken
		return errors.Join(errors.New("stopped, so it wrote no file"), f.Close(), os.Remove(f.Name()))
	}
	_, err = io.WriteString(f, report)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Written: %s\nThe relay sent it to nobody. Read it before you send it: an issue on GitHub is public.\n"+
		"Names, addresses and keys are left out, but no program can know every name.\n", f.Name())
	return nil
}

// newSupportFile makes a new file in the folder where the person is, and never writes over one.
func newSupportFile(now time.Time) (*os.File, error) {
	for i := 1; ; i++ {
		name := "besfort-support-" + now.Format(time.DateOnly)
		if i > 1 {
			name += fmt.Sprintf("-%d", i)
		}
		f, err := os.OpenFile(name+".txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if !errors.Is(err, os.ErrExist) || i == 100 {
			return f, err
		}
	}
}

func supportReport(ctx context.Context, cfgPath string, now time.Time) string {
	var out strings.Builder
	var clean support.Cleaner
	say := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }
	say("Besfort relay: a file for somebody who helps\n")
	say("Read it before you send it. %s stands for a word that the relay left out, because it", support.Left)
	say("isn't sure that the word says nothing about your network. All times are UTC.\n")
	say("Written:  %s", now.UTC().Format(time.DateTime))
	say("Version:  %s, %s", shownVersion(version), runtime.Version())
	say("System:   %s/%s %s", runtime.GOOS, runtime.GOARCH, systemVersion())
	say("User:     %s", person())

	var wrong faults
	var res *secrets.Resolver
	var name map[string]string
	cfg, err := config.Read(cfgPath)
	if err == nil {
		wrong = mistakes(cfg)
	}
	broken := err != nil || len(wrong.relay) > 0
	if !broken {
		res, err = storesFor(cfgPath, cfg)
		broken = err != nil
	}
	if !broken {
		name = deviceNames(&clean, cfg)
	}
	settings(&clean, cfgPath) // after the names, which say more
	what, all := "There is a mistake in the config", wrong.list()
	if broken {
		what = "The config: FAILED"
	}
	if err != nil {
		all = append(all, err)
	}
	if len(all) > 0 {
		say("")
	}
	for _, err := range all { // each by itself: what looks like a secret takes the whole text around it along
		say("%s: %s", what, clean.Clean(err.Error()))
	}
	if broken {
		say("Without it the relay knows no devices, no server and no record of calls.")
		return out.String()
	}

	list := deviceList(cfg, res)
	say("\nDevices, asked now: %d", len(list))
	asked, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	answers := askEach(asked, list, &clean)
	for i, d := range list {
		say("  %s: %s", name[d.name], d.settings)
		say("    %s", answers[i])
	}
	if cfg.OpenBao != nil {
		say("Keys can come from OpenBao.")
	}
	if cfg.Infisical != nil {
		say("Keys can come from Infisical.")
	}

	say("\nBesfort server: %s", serverState(cfg, cfgPath, &clean))
	recordOfCalls(ctx, say, &clean, cfg, name)
	return out.String()
}

// quoted are the texts in the config, also in one that nobody can read as a whole.
var quoted = regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"(\s*:)?`)

// fields are the names of all settings that the relay knows.
var fields = func() []string {
	var names []string
	var walk func(reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return
		}
		for f := range t.Fields() {
			if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" {
				names = append(names, name)
				walk(f.Type)
			}
		}
	}
	walk(reflect.TypeFor[config.Config]())
	return names
}()

// callFolders gives the folders of a file a name too: an error can name one of them alone.
func callFolders(clean *support.Cleaner, name, path string) {
	full, _ := filepath.Abs(path)
	for _, p := range []string{path, full} {
		for dir := filepath.Dir(p); dir != filepath.Dir(dir) && strings.Trim(dir, `./\`) != ""; dir = filepath.Dir(dir) {
			clean.Call(name, dir)
		}
	}
}

// settings makes sure that no value from the config gets through, whatever is wrong with the config.
func settings(clean *support.Cleaner, cfgPath string) {
	clean.Quote(append([]string{"besfort", "check", "fingerprint", "init", "secret", "set"}, fields...)...)
	clean.Call("[the config]", cfgPath)
	callFolders(clean, "[a folder]", cfgPath)
	callFolders(clean, "[a folder]", filepath.Join(secrets.FileFolder(), "x"))
	for _, folder := range []func() (string, error){os.UserHomeDir, os.Getwd} {
		if dir, err := folder(); err == nil {
			callFolders(clean, "[a folder]", filepath.Join(dir, "x"))
		}
	}
	b, err := secrets.ReadFile(cfgPath)
	if err != nil {
		return
	}
	for _, m := range quoted.FindAllStringSubmatch(string(b), -1) {
		if m[2] != "" && slices.Contains(fields, strings.ToLower(m[1])) {
			continue
		}
		var value string
		if json.Unmarshal([]byte(`"`+m[1]+`"`), &value) != nil { // such as a path with single backslashes
			value = strings.ReplaceAll(m[1], `\\`, `\`)
		}
		if method(strings.ToLower(value)) != support.Left {
			continue // a hint names it too
		}
		_, key, _ := strings.Cut(value, ":") // where a key is kept, such as env:FW1
		clean.Call(support.Left, m[1], value, key)
		if strings.ContainsAny(value, `/\`) && !strings.Contains(value, "://") {
			clean.Call(support.Left, filepath.Clean(value))
			callFolders(clean, "[a folder]", value)
			callFolders(clean, "[a folder]", key)
			// A path without a beginning counts from the folder of the config.
			if !filepath.IsAbs(value) {
				from := filepath.Join(filepath.Dir(cfgPath), value)
				clean.Call(support.Left, from)
				callFolders(clean, "[a folder]", from)
			}
		}
	}
}

// deviceNames gives each device, address, certificate file and VDOM a name of its own. It is the same everywhere in the file.
func deviceNames(clean *support.Cleaner, cfg *config.Config) map[string]string {
	name := map[string]string{}
	for i, d := range cfg.FortiGate {
		n := i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[address %d]", n), addresses(d.URL)...)
		clean.Call(fmt.Sprintf("[file %d]", n), d.CAFile)
		callFolders(clean, "[a folder]", d.CAFile)
		clean.Call(fmt.Sprintf("[VDOM %d]", n), d.VDOM)
	}
	for i, d := range slices.Concat(cfg.Switches, cfg.SNMPDevices) {
		n := len(cfg.FortiGate) + i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[address %d]", n), addresses(d.Address)...)
	}
	for i, d := range cfg.ActiveDirectory {
		n := len(cfg.FortiGate) + len(cfg.Switches) + len(cfg.SNMPDevices) + i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[address %d]", n), addresses(d.URL)...)
		clean.Call(fmt.Sprintf("[file %d]", n), d.CAFile)
		callFolders(clean, "[a folder]", d.CAFile)
	}
	for i, d := range cfg.OPNsense {
		n := len(cfg.FortiGate) + len(cfg.Switches) + len(cfg.SNMPDevices) + len(cfg.ActiveDirectory) + i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[address %d]", n), addresses(d.URL)...)
		clean.Call(fmt.Sprintf("[file %d]", n), d.CAFile)
		callFolders(clean, "[a folder]", d.CAFile)
	}
	for i, d := range cfg.Veeam {
		n := len(cfg.FortiGate) + len(cfg.Switches) + len(cfg.SNMPDevices) + len(cfg.ActiveDirectory) + len(cfg.OPNsense) + i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[address %d]", n), addresses(d.URL)...)
		clean.Call(fmt.Sprintf("[file %d]", n), d.CAFile)
		callFolders(clean, "[a folder]", d.CAFile)
	}
	for i, d := range cfg.UniFi {
		n := cfg.Devices() - len(cfg.Azure) - len(cfg.Entra) - len(cfg.APIDevices) - len(cfg.UniFi) + i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[address %d]", n), addresses(d.URL)...)
		clean.Call(fmt.Sprintf("[file %d]", n), d.CAFile)
		callFolders(clean, "[a folder]", d.CAFile)
	}
	for i, d := range cfg.APIDevices {
		n := cfg.Devices() - len(cfg.Azure) - len(cfg.Entra) - len(cfg.APIDevices) + i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[address %d]", n), addresses(d.URL)...)
		clean.Call(fmt.Sprintf("[file %d]", n), d.CAFile)
		callFolders(clean, "[a folder]", d.CAFile)
		clean.Call(fmt.Sprintf("[header %d]", n), d.Header)
		clean.Call(fmt.Sprintf("[user %d]", n), d.User)
	}
	for i, d := range slices.Concat(cfg.Entra, cfg.Azure) {
		n := cfg.Devices() - len(cfg.Entra) - len(cfg.Azure) + i + 1
		name[d.Name] = fmt.Sprintf("device %d", n)
		clean.Call(name[d.Name], d.Name)
		clean.Call(fmt.Sprintf("[directory %d]", n), d.DirectoryID)
		clean.Call(fmt.Sprintf("[application %d]", n), d.ApplicationID)
		clean.Call(fmt.Sprintf("[file %d]", n), d.CertificateFile)
		callFolders(clean, "[a folder]", d.CertificateFile)
	}
	clean.Call("[the audit file]", cfg.AuditFile)
	callFolders(clean, "[a folder]", cfg.AuditFile)
	if v := cfg.OpenBao; v != nil {
		clean.Call("[OpenBao]", addresses(v.URL)...)
		clean.Call("[the file for OpenBao]", v.CAFile)
		callFolders(clean, "[a folder]", v.CAFile)
	}
	if v := cfg.Infisical; v != nil {
		clean.Call("[Infisical]", addresses(v.URL)...)
		clean.Call("[the file for Infisical]", v.CAFile)
		callFolders(clean, "[a folder]", v.CAFile)
	}
	return name
}

// addresses are the ways in which an error can write the address of a device or server.
func addresses(address string) []string {
	host := strings.TrimSuffix(address[strings.Index(address, "//")+1:], "/")
	host = strings.TrimPrefix(host, "/")
	short := host
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.HasSuffix(host, "]") {
		short = host[:i]
	}
	return []string{address, strings.TrimSuffix(address, "/"), host, short, strings.Trim(short, "[]")}
}

var places = []string{"keychain", "dpapi", "systemd", "env", "file", "openbao", "infisical"}

// keptIn says where a key is, and not its name.
func keptIn(credential string) string {
	place, _, _ := strings.Cut(credential, ":")
	if !slices.Contains(places, place) {
		place = "an unknown place"
	}
	return place
}

// method is how a switch protects its answers. Until the relay asks it, anything can stand there.
func method(name string) string {
	if slices.Contains([]string{"sha1", "sha224", "sha256", "sha384", "sha512", "aes128", "aes256"}, name) {
		return name
	}
	return support.Left
}

// device is one from the config, of any kind.
type device struct {
	name, settings string
	ask            func(context.Context) (string, error) // returns a version, if there is one to show
}

// certificate says how the relay checks the one of a device.
func certificate(pin, caFile string) string {
	switch {
	case pin != "" && caFile != "":
		return "fingerprint set, own certificate authority"
	case pin != "":
		return "fingerprint set"
	case caFile != "":
		return "own certificate authority"
	}
	return "certificate checked by the system"
}

func deviceList(cfg *config.Config, res *secrets.Resolver) []device {
	var list []device
	for _, d := range cfg.FortiGate {
		vdom := ""
		if d.VDOM != "" {
			vdom = ", VDOM set"
		}
		list = append(list, device{d.Name, fmt.Sprintf("FortiGate, key in %s, %s%s, time limit %d s", keptIn(d.Credential), certificate(d.PinSHA256, d.CAFile), vdom, int(d.Timeout().Seconds())), func(ctx context.Context) (string, error) {
			key, err := res.Resolve(ctx, d.Credential)
			if err != nil {
				return "", err
			}
			client, err := fortigate.NewClient(firewall(d, key))
			if err != nil {
				return "", err
			}
			st, err := client.SystemStatus(ctx)
			if err != nil {
				return "", err
			}
			if !versionOnly.MatchString(st.Firmware) {
				return ", version unknown", nil
			}
			return ", FortiOS " + strings.TrimPrefix(st.Firmware, "v"), nil
		}})
	}
	for i, d := range slices.Concat(cfg.Switches, cfg.SNMPDevices) {
		kind := "switch"
		if i >= len(cfg.Switches) {
			kind = "SNMP device"
		}
		how := "SNMPv2c without encryption, community in " + keptIn(d.CommunityCredential)
		if !d.AllowUnencrypted {
			how = fmt.Sprintf("SNMPv3 with %s and %s, passwords in %s and %s", method(cmp.Or(d.Auth, "sha256")), method(cmp.Or(d.Priv, "aes128")), keptIn(d.AuthCredential), keptIn(d.PrivCredential))
		}
		list = append(list, device{d.Name, fmt.Sprintf("%s, %s, time limit %d s", kind, how, int(d.Timeout().Seconds())), func(ctx context.Context) (string, error) {
			access, err := switchAccess(d, func(ref string) (string, error) { return res.Resolve(ctx, ref) })
			if err != nil {
				return "", err
			}
			client, err := switches.NewClient(switches.DeviceConfig{Name: d.Name, SNMP: access})
			if err == nil {
				_, err = client.Status(ctx)
			}
			return "", err
		}})
	}
	for _, d := range cfg.ActiveDirectory {
		list = append(list, device{d.Name, fmt.Sprintf("Active Directory, password in %s, %s, time limit %d s", keptIn(d.Credential), certificate(d.PinSHA256, d.CAFile), int(d.Timeout().Seconds())), func(ctx context.Context) (string, error) {
			password, err := res.Resolve(ctx, d.Credential)
			if err != nil {
				return "", err
			}
			client, err := activedirectory.NewClient(domain(d, password))
			if err != nil {
				return "", err
			}
			conn, err := activedirectory.New(client)
			if err == nil {
				_, err = conn.Overview(ctx, d.Name)
			}
			return "", err
		}})
	}
	for _, d := range cfg.OPNsense {
		list = append(list, device{d.Name, fmt.Sprintf("OPNsense, key in %s, %s, time limit %d s", keptIn(d.Credential), certificate(d.PinSHA256, d.CAFile), int(d.Timeout().Seconds())), func(ctx context.Context) (string, error) {
			secret, err := res.Resolve(ctx, d.Credential)
			if err != nil {
				return "", err
			}
			client, err := opnsense.NewClient(opnSense(d, secret))
			if err != nil {
				return "", err
			}
			conn, err := opnsense.New(client)
			if err != nil {
				return "", err
			}
			st, err := conn.Status(ctx, d.Name)
			if err != nil {
				return "", err
			}
			more := ", OPNsense " + st.Version // the connector takes only digits, points and the number of a patch
			if st.Gateways == nil {
				more += ", but its gateways could not be read" // besfort check says why
			}
			return more, nil
		}})
	}
	for _, d := range cfg.Veeam {
		list = append(list, device{d.Name, fmt.Sprintf("Veeam, secret in %s, %s, time limit %d s", keptIn(d.Credential), certificate(d.PinSHA256, d.CAFile), int(d.Timeout().Seconds())), func(ctx context.Context) (string, error) {
			secret, err := res.Resolve(ctx, d.Credential)
			if err != nil {
				return "", err
			}
			client, err := veeam.NewClient(backupServer(d, secret))
			if err != nil {
				return "", err
			}
			conn, err := veeam.New(client)
			if err == nil {
				_, err = conn.Status(ctx, d.Name)
			}
			return "", err
		}})
	}
	for _, d := range cfg.UniFi {
		list = append(list, device{d.Name, fmt.Sprintf("UniFi, key in %s, %s, time limit %d s", keptIn(d.Credential), certificate(d.PinSHA256, d.CAFile), int(d.Timeout().Seconds())), func(ctx context.Context) (string, error) {
			key, err := res.Resolve(ctx, d.Credential)
			if err != nil {
				return "", err
			}
			client, err := unifi.NewClient(console(d, key))
			if err != nil {
				return "", err
			}
			conn, err := unifi.New(client)
			if err != nil {
				return "", err
			}
			version, err := conn.Version(ctx, d.Name)
			if version == "" && err == nil {
				return ", UniFi Network in a version that the relay doesn't know", nil
			}
			return ", UniFi Network " + version, err // the connector takes only digits and points
		}})
	}
	for _, d := range cfg.APIDevices {
		how := "key"
		switch {
		case d.User != "":
			how = "user and password, password"
		case d.Header != "":
			how = "key in a header of its own, kept"
		}
		list = append(list, device{d.Name, fmt.Sprintf("API device, %s in %s, %s, time limit %d s", how, keptIn(d.Credential), certificate(d.PinSHA256, d.CAFile), int(d.Timeout().Seconds())), func(ctx context.Context) (string, error) {
			key, err := res.Resolve(ctx, d.Credential)
			if err != nil {
				return "", err
			}
			client, err := apidevices.NewClient(apiDevice(d, key))
			if err != nil {
				return "", err
			}
			return client.Reach(ctx)
		}})
	}
	for _, d := range cfg.Entra {
		list = append(list, device{d.Name, fmt.Sprintf("Microsoft Entra ID, key in %s", keptIn(d.Credential)), func(ctx context.Context) (string, error) {
			device, err := tenant(d, storedKey(ctx, res))
			if err != nil {
				return "", err
			}
			client, err := entra.NewClient(device)
			if err != nil {
				return "", err
			}
			conn, err := entra.New(client)
			if err != nil {
				return "", err
			}
			st, err := conn.Status(ctx, d.Name)
			if err != nil {
				return "", err
			}
			return ", the certificate ends on " + st.CertificateEnds, nil
		}})
	}
	for _, d := range cfg.Azure {
		list = append(list, device{d.Name, fmt.Sprintf("Microsoft Azure, key in %s", keptIn(d.Credential)), func(ctx context.Context) (string, error) {
			device, err := tenant(d, storedKey(ctx, res))
			if err != nil {
				return "", err
			}
			client, err := azure.NewClient(azure.DeviceConfig(device))
			if err != nil {
				return "", err
			}
			conn, err := azure.New(client)
			if err != nil {
				return "", err
			}
			st, err := conn.Status(ctx, d.Name)
			if err != nil {
				return "", err
			}
			return ", the certificate ends on " + st.CertificateEnds, nil
		}})
	}
	return list
}

// askEach asks every device, also when the key of another one is missing.
func askEach(ctx context.Context, list []device, clean *support.Cleaner) []string {
	answers := make([]string, len(list))
	done, places := make(chan struct{}), make(chan struct{}, 50)
	for i, d := range list {
		go func() {
			places <- struct{}{}
			began := time.Now()
			more, err := d.ask(ctx)
			took := time.Since(began).Seconds()
			if answers[i] = fmt.Sprintf("ok after %.1f s%s", took, more); err != nil {
				answers[i] = fmt.Sprintf("FAILED after %.1f s: %s", took, clean.Clean(err.Error()))
			}
			<-places
			done <- struct{}{}
		}()
	}
	for range list {
		<-done
	}
	return answers
}

// versionOnly is what the file shows of an answer.
var versionOnly = regexp.MustCompile(`^v?[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,3})?$`)

func serverState(cfg *config.Config, cfgPath string, clean *support.Cleaner) string {
	c, err := loadConnection(cfgPath)
	if errors.Is(err, errNotConnected) {
		return "not connected to one"
	}
	if err != nil {
		return "FAILED: " + clean.Clean(err.Error())
	}
	clean.Call("[the server]", addresses(c.Server)...)
	clean.Call("[the relay]", c.Name, c.Relay)
	s, err := readState(cfg, c)
	if err != nil {
		return "set up, but " + clean.Clean(err.Error())
	}
	if s.Connected {
		return fmt.Sprintf("connected for %d minutes", int(time.Since(s.Since).Minutes()))
	}
	return fmt.Sprintf("not connected for %d minutes: %s", int(time.Since(s.Since).Minutes()), clean.Clean(s.Problem))
}

// untilStopped ends a long read when somebody stops the command.
type untilStopped struct {
	ctx context.Context
	r   io.Reader
}

func (u untilStopped) Read(p []byte) (int, error) {
	if err := u.ctx.Err(); err != nil {
		return 0, err
	}
	return u.r.Read(p)
}

// recordOfCalls says whether the record is whole, and shows the last 20 calls that brought no answer.
func recordOfCalls(ctx context.Context, say func(string, ...any), clean *support.Cleaner, cfg *config.Config, name map[string]string) {
	switch err := audit.Writable(cfg.AuditFile); {
	case errors.Is(err, audit.ErrRoomUnknown):
		say("\nThe record of calls: %v", err)
	case err != nil:
		say("\nThe record of calls can't be written: %s", clean.Clean(err.Error()))
	}
	f, err := os.Open(cfg.AuditFile)
	if errors.Is(err, os.ErrNotExist) {
		say("\nRecord of calls: there is none yet")
		return
	}
	if err != nil {
		say("\nRecord of calls: FAILED: %s", clean.Clean(err.Error()))
		return
	}
	defer f.Close()
	r, err := audit.Whole(f)
	if err != nil {
		say("\nRecord of calls: FAILED: %s", clean.Clean(err.Error()))
		return
	}
	var bad []audit.Event
	lines := 0
	broken := audit.Read(untilStopped{ctx, r}, func(e audit.Event) {
		lines++
		if e.Tool == "" && e.LeftOut > 0 || outcome(e) == audit.OK {
			return
		}
		if bad = append(bad, e); len(bad) > 20 {
			bad = bad[1:]
		}
	})
	if broken != nil {
		say("\nRecord of calls: %d lines, then FAILED: %s", lines, clean.Clean(broken.Error()))
	} else {
		say("\nRecord of calls: intact, %d lines", lines)
	}
	if len(bad) == 0 {
		if broken == nil {
			say("Every call in it worked.")
		}
		return
	}
	say("The last calls that were refused, stopped or failed:")
	tools := ownTools()
	for _, e := range bad {
		tool := e.Tool
		if !tools[tool] {
			tool = support.Left
		}
		say("  %s  %s, %s, %s, %d ms", e.Time.UTC().Format(time.DateTime), outcomeName(e), tool, cmp.Or(name[e.Device], "no device in the config"), e.DurationMS)
		if why := strings.TrimSpace(e.Reason + " " + e.Error); why != "" {
			say("    %s", clean.Clean(why))
		}
	}
}

// outcomeName is one of the words that the relay writes. The file could have others.
func outcomeName(e audit.Event) string {
	switch o := outcome(e); o {
	case refused, "failed", audit.Canceled:
		return o
	}
	return support.Left
}

// ownTools are the tools of this relay. An AI client can ask for one with any name.
func ownTools() map[string]bool {
	names := map[string]bool{"list_devices": true, "list_end_dates": true}
	firewalls, err := fortigate.New()
	sw, err2 := switches.New()
	anySNMP, err9 := snmpdevices.New()
	domains, err3 := activedirectory.New()
	others, err4 := opnsense.New()
	backups, err5 := veeam.New()
	consoles, err6 := unifi.New()
	tenants, err7 := entra.New()
	clouds, err8 := azure.New()
	anyAPI, err10 := apidevices.New()
	if errors.Join(err, err2, err3, err4, err5, err6, err7, err8, err9, err10) != nil {
		return names
	}
	for _, t := range slices.Concat(firewalls.Tools(), sw.Tools(), anySNMP.Tools(), domains.Tools(), others.Tools(), backups.Tools(), consoles.Tools(), anyAPI.Tools(), tenants.Tools(), clouds.Tools()) {
		names[t.Name] = true
	}
	return names
}

// person says with which rights somebody asks, and no name.
func person() string {
	switch {
	case runtime.GOOS == "windows" && serviceOnly() != "":
		return "a normal user, who can't see the service"
	case runtime.GOOS == "windows":
		return "an Administrator"
	case os.Geteuid() == 0:
		return "root"
	}
	return "a normal user"
}
