// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command besfort runs the Besfort relay: tools for firewalls, network switches,
// Active Directory, Microsoft Entra ID, Microsoft Azure and backup servers, for AI clients, as a local MCP server (stdio) or over a connection to a Besfort
// server, plus a review on the command line.
package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/term"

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
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/infisical"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/internal/openbao"
	"github.com/besfort-ai/besfort/internal/secrets"
	"github.com/besfort-ai/besfort/internal/snmp"
	"github.com/besfort-ai/besfort/internal/versions"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const usage = `besfort: connects AI clients to the devices on your network.
Version: %s

Usage:
  besfort [--config FILE] <command> [arguments]
  besfort help <command>      all options of a command, and an example

Set up:
  init                 write an example config file, and say what to do next
  search [RANGE]       look which devices there are in your network
  fingerprint URL      show the fingerprint of a device's certificate, for the config
  secret set REF       store the key of a device
  entra-key NAME       make a key and a certificate for Microsoft Entra
  check                check the config and connect to every device

Use:
  review               look for common mistakes in your firewalls, switches, WiFi,
                       domain and backups
  compare OLD NEW      say what is different between two backup files of a FortiGate
  mcp                  the connection for an AI client on this computer, which starts it
  extension            the same for the extension of Claude Desktop
  audit                show the last calls, and check the record of all calls

Changes, which are off until an administrator turns them on:
  changes on|off       turn changes on for a FortiGate, or off for a device
  approve [NUMBER]     show what waits, approve a change, or take it back
  approver add         add the passkey of a person
  approver check       say whether a passkey signed a text, both as JSON on stdin

With a Besfort server:
  connect SERVER CODE  connect this relay, with a one-time code from there
  run                  keep the relay connected until you stop it
  status               show whether the relay is connected
  disconnect           delete the relay's key and forget the server

When something is wrong:
  support              write a file for somebody who helps you, without the names,
                       addresses and keys of your network
  version              print the version

Exit codes: 0 worked, 1 failed, 2 no such command, 3 there is no complete review,
because a part of the device's answer or of the output is missing, 4 the relay cannot
run until somebody connects it.

The config file defaults to %s.
The variable BESFORT_CONFIG names another one, and --config counts before it.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

const logNote = "note: Go's network code reported a problem with a connection. The details are left out, because they can quote the device."

// quietLog replaces every line of Go's standard log with a fixed note. The
// relay writes its own messages elsewhere.
type quietLog struct{ out io.Writer }

func (q quietLog) Write(p []byte) (int, error) {
	if _, err := fmt.Fprintln(q.out, logNote); err != nil {
		return 0, err
	}
	return len(p), nil
}

// commands are the ones in the switch of run.
var commands = []string{"init", "search", "fingerprint", "secret", "entra-key", "check", "review", "compare", "mcp", "extension", "connect", "run", "status", "disconnect", "audit", "support", "changes", "approve", "approver", "version", "help"}

// alone are the commands that take nothing. The others look at what stands behind them by themselves.
var alone = []string{"init", "check", "extension", "status", "disconnect", "support", "version"}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	messages := stdout // for programs, not for a terminal
	stdout, stderr = newPlainWriter(stdout), newPlainWriter(stderr)
	log.SetOutput(quietLog{stderr})
	global := flag.NewFlagSet("besfort", flag.ContinueOnError)
	global.SetOutput(stderr)
	cfgPath := global.String("config", cmp.Or(os.Getenv("BESFORT_CONFIG"), config.DefaultPath()), "config file")
	showVersion := global.Bool("version", false, "print the version")
	global.Usage = func() { fmt.Fprintf(stderr, usage, shownVersion(version), config.DefaultPath()) }
	if err := global.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	rest := global.Args()
	if *showVersion {
		rest = []string{"version"}
	}
	if len(rest) == 0 {
		global.Usage()
		return 2
	}
	// Whoever asks a command for help wants nothing done. A command that doesn't exist stays an error.
	if slices.Contains(commands, rest[0]) && slices.ContainsFunc(rest[1:], func(a string) bool { return a == "-h" || a == "-help" || a == "--help" }) {
		rest = []string{"help", rest[0]}
	}
	if len(rest) > 1 && slices.Contains(alone, rest[0]) {
		fmt.Fprintf(stderr, "error: besfort %s takes nothing behind it, so nothing was done. --config belongs before the command: besfort --config FILE %[1]s\n", rest[0])
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch rest[0] {
	case "version":
		fmt.Fprintf(stdout, "besfort %s (%s, %s/%s)\n", shownVersion(version), runtime.Version(), runtime.GOOS, runtime.GOARCH)
	case "init":
		err = cmdInit(*cfgPath, stdout)
	case "search":
		err = cmdSearch(ctx, *cfgPath, rest[1:], stdin, stdout)
	case "fingerprint":
		err = cmdFingerprint(ctx, rest[1:], stdout)
	case "secret":
		err = cmdSecret(ctx, rest[1:], stdin, stdout, stderr)
	case "entra-key":
		err = cmdEntraKey(ctx, *cfgPath, rest[1:], stdout)
	case "check":
		err = cmdCheck(ctx, *cfgPath, stdout)
	case "review":
		err = cmdReview(ctx, *cfgPath, rest[1:], stdout, stderr)
	case "compare":
		err = cmdCompare(ctx, rest[1:], stdout, stderr)
	case "mcp":
		way, wrong := mcpArgs(rest[1:], stderr)
		switch {
		case wrong != nil:
			return 2
		case way.catalog:
			err = cmdCatalog(ctx, stderr)
		case way.socket != "":
			err = cmdSocket(ctx, way.socket, stdin, messages)
		case way.log:
			err = withLog(filepath.Join(filepath.Dir(logPath()), "mcp.log"), stderr, func(w io.Writer) error { return cmdMCP(ctx, *cfgPath, way.listen, w) })
		default:
			err = cmdMCP(ctx, *cfgPath, way.listen, stderr)
		}
	case "extension":
		err = cmdExtension(ctx, *cfgPath, stderr)
	case "connect":
		err = cmdConnect(ctx, *cfgPath, rest[1:], stdin, stdout, stderr)
	case "run":
		err = cmdRun(ctx, *cfgPath, rest[1:], stderr)
	case "status":
		err = cmdStatus(*cfgPath, stdout)
	case "disconnect":
		err = cmdDisconnect(ctx, *cfgPath, stdout)
	case "audit":
		stop() // it only reads, so Ctrl+C may end it at once, also in the middle of a long file
		err = cmdAudit(*cfgPath, rest[1:], stdout)
	case "support":
		err = cmdSupport(ctx, *cfgPath, stdout)
	case "help":
		if len(rest) == 1 {
			global.Usage()
			break
		}
		page, ok := helps[rest[1]]
		if !ok {
			fmt.Fprintf(stderr, "unknown command %q\n\n", rest[1])
			global.Usage()
			return 2
		}
		fmt.Fprint(stderr, page)
	case "changes":
		err = cmdChanges(ctx, *cfgPath, rest[1:], stdin, stdout, stderr)
	case "approve":
		err = cmdApprove(ctx, *cfgPath, rest[1:], stdin, stdout)
	case "approver":
		err = cmdApprover(ctx, *cfgPath, rest[1:], stdin, stdout)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", rest[0])
		global.Usage()
		return 2
	}
	if gaps := new(gapsError); errors.As(err, gaps) {
		fmt.Fprintln(stderr, "note:", err)
		return 3
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		if rest[0] == "check" {
			fmt.Fprintln(stderr, "To ask others for help: besfort support writes a file without the names, addresses and keys of your network.")
		}
		if errors.As(err, new(incompleteError)) {
			return 3
		}
		if errors.As(err, new(errStay)) {
			return 4
		}
		return 1
	}
	return 0
}

const exampleConfig = `{
  "fortigate": [
    {
      "name": "fw1",
      "url": "https://192.168.1.99",
      "vdom": "root",
      "credential": "%s",
      "pin_sha256": "paste the output of: besfort fingerprint https://192.168.1.99"
    }
  ]
}
`

func cmdInit(path string, stdout io.Writer) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists; edit it instead", path)
	}
	if err := secrets.MakeFolder(filepath.Dir(path)); err != nil {
		return err
	}
	cred, steps := keyFor(runtime.GOOS, os.Geteuid() == 0)
	if err := os.WriteFile(path, fmt.Appendf(nil, exampleConfig, cred), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote %s with a FortiGate as an example. For another device, take the example out and follow its guide:\n"+
		"https://github.com/besfort-ai/besfort/blob/main/README.md#what-works-today\n\nNext, for a FortiGate:\n  1. besfort fingerprint https://<your FortiGate>\n  2. edit the file: url and pin_sha256\n%s", path, steps)
	return nil
}

// keyFor returns where the example config looks for the API key, and the steps that put it there
// and use it. Each has to work for the person who runs init.
func keyFor(system string, root bool) (cred, steps string) {
	const connect = "https://github.com/besfort-ai/besfort/blob/main/docs/connect.md"
	const client = "https://github.com/besfort-ai/besfort/blob/main/docs/linux-ai-client.md"
	const store = "  3. besfort secret set %s\n"
	switch {
	case system == "darwin":
		cred = "keychain:fortigate-fw1"
	case system == "windows":
		cred = "dpapi:fortigate-fw1" //nolint:gosec // a reference to where the key lives, not a key
	case system == "linux" && root:
		cred = "systemd:fortigate-fw1"
		return cred, fmt.Sprintf(store, cred) + "  4. let systemd start it. For an AI client on this computer: " + client + "\n     For a Besfort server: " + connect + "\nOnly the service can read a key that is stored this way. \"besfort check\" in a terminal cannot.\n"
	default:
		return "env:FGT_KEY", "  3. read -rs FGT_KEY && export FGT_KEY\n     and paste the API key. It is not shown, and it is gone when you close this terminal.\n     Every program that you start from this terminal has it, and while one runs, your other programs can read it too.\n     For an AI client, keep the key away from it: " + client + "\n" +
			"  4. besfort check\nTo keep the relay running with a stored key, run \"besfort init\" as root: " + connect + "\n"
	}
	return cred, fmt.Sprintf(store, cred) + "  4. besfort check\n"
}

func cmdFingerprint(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: besfort fingerprint https://host[:port] or ldaps://host[:port]")
	}
	pin, cert, err := devicetls.FetchPin(ctx, args[0])
	if err != nil {
		return shownError(err)
	}
	where := "On a FortiGate: System > Certificates. On others, the browser shows it for the page of the device. Look from a computer that you trust."
	if strings.HasPrefix(strings.ToLower(args[0]), "ldaps:") {
		where = "Step 2 of the guide for Active Directory has the commands for a domain controller. The thumbprint that Windows shows is another, shorter value."
	}
	fmt.Fprintf(stdout, "Subject:  %s\nIssuer:   %s\nExpires:  %s\nSHA-256:  %s\n\nCompare the SHA-256 with the certificate on the device itself before you put it in pin_sha256. %s\n",
		shown(cert.Subject.String()), shown(cert.Issuer.String()), cert.NotAfter.Format("2 Jan 2006"), pin, where)
	return nil
}

func cmdSecret(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) != 2 || args[0] != "set" {
		return errors.New("usage: besfort secret set BACKEND:KEY")
	}
	backend, key, err := secrets.Parse(args[1])
	if err != nil {
		return err
	}
	if err := secrets.ForDevice(args[1]); err != nil {
		return err
	}
	switch backend {
	case "openbao":
		return errors.New("openbao: the relay only reads there. Store the key with OpenBao's own program or page, in the field \"token\"")
	case "file":
		return errors.New("file: the relay only reads there, and nothing encrypts it. Give the key to the container as a secret of Docker, Podman or Kubernetes")
	case "infisical":
		return errors.New("infisical: the relay only reads there. Store the key with Infisical's own program or page")
	}
	store, ok := openStores().Store(backend)
	if !ok {
		return secrets.ErrBackend
	}
	setter, ok := store.(secrets.Setter)
	if !ok {
		switch backend {
		case "env":
			return errors.New(notInEnv(runtime.GOOS))
		case "systemd":
			return errors.New("systemd: run  systemd-creds encrypt --name=NAME - /etc/credstore.encrypted/NAME  and add  LoadCredentialEncrypted=NAME  to the unit, with your name for NAME")
		}
		return fmt.Errorf("%s: %w", backend, secrets.ErrUnsupported)
	}
	if backend == "keychain" {
		fmt.Fprintln(stderr, "macOS asks for the API token or password now (it is not shown while you type).")
		return setter.Set(ctx, key, "")
	}
	value, err := readSecret(ctx, "API token or password", stdin, stderr)
	if err != nil {
		return err
	}
	if err := setter.Set(ctx, key, value); err != nil {
		return err
	}
	if s, ok := store.(interface{ ReadableBy() string }); ok {
		fmt.Fprintf(stdout, "Stored for %s.\n", s.ReadableBy())
	}
	return nil
}

// notInEnv says where a key belongs instead of a variable that somebody writes down.
func notInEnv(system string) string {
	const never = ". Never write the key itself into the settings of an AI client"
	switch system {
	case "darwin":
		return "env: the relay only reads variables. Store the key with  besfort secret set keychain:fortigate-fw1  and put keychain:fortigate-fw1 into the config" + never
	case "windows":
		return "env: the relay only reads variables. Store the key with  besfort secret set dpapi:fortigate-fw1  and put dpapi:fortigate-fw1 into the config" + never
	}
	return "env: the relay only reads variables. In the terminal that starts the relay, run  read -rs NAME && export NAME  with your name for NAME, and paste the key" + never
}

// errNoAnswer is the end of a question that somebody stopped, for example with Ctrl+C.
var errNoAnswer = errors.New("stopped before there was an answer, so nothing was done")

// readSecret asks for something that nobody else should see. what says it in the terminal.
func readSecret(ctx context.Context, what string, stdin io.Reader, stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fd := int(f.Fd()) // once: the reading below can go on after this has ended
		before, err := term.GetState(fd)
		if err != nil {
			return "", err
		}
		fmt.Fprint(stderr, what+" (not shown): ")
		text, err := unlessStopped(ctx, func() (string, error) {
			b, err := term.ReadPassword(fd)
			return string(b), err
		})
		if errors.Is(err, errNoAnswer) {
			err = errors.Join(err, term.Restore(fd, before)) // or the terminal goes on hiding what somebody types
		}
		fmt.Fprintln(stderr)
		return strings.TrimSpace(text), err
	}
	line, err := unlessStopped(ctx, func() (string, error) { return bufio.NewReader(stdin).ReadString('\n') })
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// unlessStopped waits for what somebody types, but no longer than ctx. Nothing can end the reading itself, so it goes
// on until the program ends, and what comes then is thrown away.
func unlessStopped(ctx context.Context, read func() (string, error)) (string, error) {
	type answer struct {
		text string
		err  error
	}
	typed := make(chan answer, 1)
	go func() {
		text, err := read()
		typed <- answer{text, err}
	}()
	select {
	case a := <-typed:
		if ctx.Err() == nil {
			return a.text, a.err
		}
	case <-ctx.Done():
	}
	return "", errNoAnswer
}

// devices are the connectors for everything in the config.
type devices struct {
	fortigate *fortigate.Connector
	switches  *switches.Connector
	snmp      *snmpdevices.Connector
	directory *activedirectory.Connector
	opnsense  *opnsense.Connector
	veeam     *veeam.Connector
	unifi     *unifi.Connector
	api       *apidevices.Connector
	entra     *entra.Connector
	azure     *azure.Connector
	broken    []notSetUp
	shortKeys int
}

func (d devices) all() []sdk.Connector {
	return []sdk.Connector{d.fortigate, d.switches, d.snmp, d.directory, d.opnsense, d.veeam, d.unifi, d.api, d.entra, d.azure}
}

// loadDevices reads the config and builds the connectors.
func loadDevices(ctx context.Context, cfgPath string) (*config.Config, devices, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, devices{}, err
	}
	all, err := setUp(ctx, cfgPath, cfg)
	return cfg, all, err
}

// setUp builds the connectors for a config that has been read.
func setUp(ctx context.Context, cfgPath string, cfg *config.Config) (devices, error) {
	res, err := storesFor(cfgPath, cfg)
	if err != nil {
		return devices{}, err
	}
	var broken []notSetUp
	firewalls, err := loadFortiGates(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	sw, err := switches.New(loadSwitches(ctx, cfg.Switches, res, &broken)...)
	if err != nil {
		return devices{}, err
	}
	anySNMP, err := snmpdevices.New(loadSwitches(ctx, cfg.SNMPDevices, res, &broken)...)
	if err != nil {
		return devices{}, err
	}
	domains, err := loadDomains(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	others, err := loadOPNsense(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	backups, err := loadVeeam(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	consoles, err := loadUniFi(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	anyAPI, err := loadAPIDevices(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	tenants, err := loadEntra(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	clouds, err := loadAzure(ctx, cfg, res, &broken)
	if err != nil {
		return devices{}, err
	}
	return devices{firewalls, sw, anySNMP, domains, others, backups, consoles, anyAPI, tenants, clouds, broken, res.TooShort()}, nil
}

// notSetUp is a device that the relay can't ask, for example because its password is missing. The
// others still work.
type notSetUp struct {
	device string
	why    error
}

// Error goes to the AI client and to a Besfort server, so the reason, which can name folders of
// this computer, stays out.
func (e notSetUp) Error() string {
	return "the relay could not set up this device when it started. On the relay's computer, besfort check says why. Then start the relay again"
}

// reason is err for the person at this computer.
func reason(err error) error {
	var e notSetUp
	if errors.As(err, &e) {
		return e.why
	}
	return err
}

// serve says which devices don't work. When none does, the relay doesn't start: often the store
// of the secrets isn't there yet, and a later start finds it.
func (d devices) serve(cfg *config.Config, logger *slog.Logger) error {
	if len(d.broken) > 0 && len(d.broken) == cfg.Devices() {
		return fmt.Errorf("device %s: %w", d.broken[0].device, shownError(d.broken[0].why))
	}
	for _, b := range d.broken {
		logger.Error("this device is not set up, the others are", "device", b.device, "error", shownError(b.why).Error())
	}
	if d.shortKeys > 0 {
		logger.Warn("one or more keys are too short or too simple for the relay to look for in answers; use at least 8 characters, not one character repeated", "count", d.shortKeys)
	}
	return nil
}

func loadFortiGates(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*fortigate.Connector, error) {
	var clients []*fortigate.Client
	for _, d := range cfg.FortiGate {
		var cl *fortigate.Client
		token, err := res.Resolve(ctx, d.Credential)
		device := firewall(d, token)
		if err == nil {
			cl, err = fortigate.NewClient(device)
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = fortigate.Unusable(device, notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return fortigate.New(clients...)
}

func firewall(d config.FortiGate, token string) fortigate.DeviceConfig {
	return fortigate.DeviceConfig{
		Name: d.Name, URL: d.URL, VDOM: d.VDOM, Token: token,
		CAFile: d.CAFile, PinSHA256: d.PinSHA256, Timeout: d.Timeout(), Hide: d.HideUsersAndPublicAddresses,
	}
}

func loadSwitches(ctx context.Context, list []config.Switch, res *secrets.Resolver, broken *[]notSetUp) []*switches.Client {
	find := func(ref string) (string, error) { return res.Resolve(ctx, ref) }
	var clients []*switches.Client
	for _, d := range list {
		access, err := switchAccess(d, find)
		var cl *switches.Client
		if err == nil {
			cl, err = switches.NewClient(switches.DeviceConfig{Name: d.Name, SNMP: access})
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = switches.Unusable(d.Name, d.Address, notSetUp{d.Name, err})
			if d.AllowUnencrypted {
				cl.Unencrypted()
			}
		}
		clients = append(clients, cl)
	}
	return clients
}

// switchAccess says how to sign in to a switch. It asks find for each password, or for the community,
// and the error names each that is missing.
func switchAccess(d config.Switch, find func(ref string) (string, error)) (snmp.Config, error) {
	access := snmp.Config{Address: d.Address, User: d.User, Timeout: d.Timeout()}
	if !d.AllowUnencrypted {
		access.Auth, access.Priv = cmp.Or(d.Auth, "sha256"), cmp.Or(d.Priv, "aes128")
	}
	var missing error
	said := map[string]bool{} // what stands in the error already
	for _, c := range []struct {
		field, ref string
		to         *string
	}{{"auth_credential", d.AuthCredential, &access.AuthPassword}, {"priv_credential", d.PrivCredential, &access.PrivPassword}, {"community_credential", d.CommunityCredential, &access.Community}} {
		if c.ref == "" {
			continue // the config says which ones are needed
		}
		var err error
		if *c.to, err = find(c.ref); err == nil {
			continue
		}
		text := err.Error()
		if said[text] { // such as a server with the passwords that doesn't answer
			missing = fmt.Errorf("%w, and the same for the setting %s", missing, c.field)
			continue
		}
		said[text] = true
		err = fmt.Errorf("%w (setting %s)", err, c.field) // "auth_credential: …" would look like a secret
		if missing != nil {
			err = fmt.Errorf("%w; %w", missing, err)
		}
		missing = err
	}
	return access, missing
}

func loadDomains(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*activedirectory.Connector, error) {
	var clients []*activedirectory.Client
	for _, d := range cfg.ActiveDirectory {
		var cl *activedirectory.Client
		password, err := res.Resolve(ctx, d.Credential)
		device := domain(d, password)
		if err == nil {
			cl, err = activedirectory.NewClient(device)
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = activedirectory.Unusable(device, notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return activedirectory.New(clients...)
}

func domain(d config.ActiveDirectory, password string) activedirectory.DeviceConfig {
	return activedirectory.DeviceConfig{
		Name: d.Name, URL: d.URL, User: d.User, Password: password,
		CAFile: d.CAFile, PinSHA256: d.PinSHA256, Timeout: d.Timeout(),
	}
}

func loadOPNsense(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*opnsense.Connector, error) {
	var clients []*opnsense.Client
	for _, d := range cfg.OPNsense {
		var cl *opnsense.Client
		secret, err := res.Resolve(ctx, d.Credential)
		device := opnSense(d, secret)
		if err == nil {
			cl, err = opnsense.NewClient(device)
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = opnsense.Unusable(device, notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return opnsense.New(clients...)
}

func opnSense(d config.OPNsense, secret string) opnsense.DeviceConfig {
	return opnsense.DeviceConfig{
		Name: d.Name, URL: d.URL, Key: d.User, Secret: secret,
		CAFile: d.CAFile, PinSHA256: d.PinSHA256, Timeout: d.Timeout(),
	}
}

func loadVeeam(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*veeam.Connector, error) {
	var clients []*veeam.Client
	for _, d := range cfg.Veeam {
		var cl *veeam.Client
		secret, err := res.Resolve(ctx, d.Credential)
		device := backupServer(d, secret)
		if err == nil {
			cl, err = veeam.NewClient(device)
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = veeam.Unusable(device, notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return veeam.New(clients...)
}

func backupServer(d config.Veeam, secret string) veeam.DeviceConfig {
	return veeam.DeviceConfig{
		Name: d.Name, URL: d.URL, ID: d.User, Secret: secret,
		CAFile: d.CAFile, PinSHA256: d.PinSHA256, Timeout: d.Timeout(), Hide: d.HideUsersAndPublicAddresses,
	}
}

func loadUniFi(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*unifi.Connector, error) {
	var clients []*unifi.Client
	for _, d := range cfg.UniFi {
		var cl *unifi.Client
		key, err := res.Resolve(ctx, d.Credential)
		device := console(d, key)
		if err == nil {
			cl, err = unifi.NewClient(device)
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = unifi.Unusable(device, notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return unifi.New(clients...)
}

func console(d config.UniFi, key string) unifi.DeviceConfig {
	return unifi.DeviceConfig{Name: d.Name, URL: d.URL, Key: key, CAFile: d.CAFile, PinSHA256: d.PinSHA256, Timeout: d.Timeout(), Hide: d.HideUsersAndPublicAddresses}
}

func loadAPIDevices(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*apidevices.Connector, error) {
	var clients []*apidevices.Client
	for _, d := range cfg.APIDevices {
		var cl *apidevices.Client
		key, err := res.Resolve(ctx, d.Credential)
		device := apiDevice(d, key)
		if err == nil {
			cl, err = apidevices.NewClient(device)
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = apidevices.Unusable(device, notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return apidevices.New(clients...)
}

func apiDevice(d config.APIDevice, key string) apidevices.DeviceConfig {
	return apidevices.DeviceConfig{Name: d.Name, URL: d.URL, Key: key, Header: d.Header, User: d.User, CAFile: d.CAFile, PinSHA256: d.PinSHA256, Timeout: d.Timeout()}
}

func loadEntra(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*entra.Connector, error) {
	var clients []*entra.Client
	for _, d := range cfg.Entra {
		var cl *entra.Client
		device, err := tenant(d, storedKey(ctx, res))
		if err == nil {
			cl, err = entra.NewClient(device)
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = entra.Unusable(device, notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return entra.New(clients...)
}

func loadAzure(ctx context.Context, cfg *config.Config, res *secrets.Resolver, broken *[]notSetUp) (*azure.Connector, error) {
	var clients []*azure.Client
	for _, d := range cfg.Azure {
		var cl *azure.Client
		device, err := tenant(d, storedKey(ctx, res))
		if err == nil {
			cl, err = azure.NewClient(azure.DeviceConfig(device))
		}
		if err != nil {
			*broken = append(*broken, notSetUp{d.Name, err})
			cl = azure.Unusable(azure.DeviceConfig(device), notSetUp{d.Name, err})
		}
		clients = append(clients, cl)
	}
	return azure.New(clients...)
}

// toMicrosoft is nil. Tests lead the connection to a simulation with it.
var toMicrosoft func(*http.Transport)

// tenant reads the certificate of a directory, and asks find for its key.
func tenant(d config.Entra, find func(ref string, c *x509.Certificate) (crypto.Signer, error)) (entra.DeviceConfig, error) {
	device := entra.DeviceConfig{Name: d.Name, DirectoryID: d.DirectoryID, ApplicationID: d.ApplicationID, Hide: d.HideUsersAndPublicAddresses, Lead: toMicrosoft}
	b, err := secrets.ReadFile(d.CertificateFile)
	err = devicetls.CertificateFile(d.CertificateFile, err)
	if errors.Is(err, os.ErrNotExist) {
		return device, fmt.Errorf("the certificate of the relay is not there: %w. besfort entra-key has written it together with the key. If the file is lost, make both anew under another name", err)
	}
	if err == nil {
		device.Certificate, err = entra.ReadCertificate(b)
	}
	if err == nil {
		device.Key, err = find(d.Credential, device.Certificate)
	}
	return device, err
}

// storedKey gets the key of a directory from where the config says.
func storedKey(ctx context.Context, res *secrets.Resolver) func(string, *x509.Certificate) (crypto.Signer, error) {
	return func(ref string, _ *x509.Certificate) (crypto.Signer, error) {
		text, err := res.Resolve(ctx, ref)
		if err == nil {
			return entra.ReadKey(text)
		}
		if place, _, _ := strings.Cut(ref, ":"); errors.Is(err, secrets.ErrNotFound) {
			const other = ". Is the name right? This key comes from besfort entra-key, and not from besfort secret set"
			switch place { // what the store says is for a key that somebody types
			case "systemd":
				return nil, fmt.Errorf("credential in systemd: %w. The relay's service needs the line LoadCredentialEncrypted= with this name%s", secrets.ErrNotFound, other)
			case "dpapi":
				return nil, fmt.Errorf("credential in dpapi: %w%s. A terminal opened with \"Run as administrator\" has keys of its own, and only the relay's service uses them, too", secrets.ErrNotFound, other)
			case "keychain":
				return nil, fmt.Errorf("credential in keychain: %w%s", secrets.ErrNotFound, other)
			}
		}
		return nil, err
	}
}

// storesFor says where the keys of the devices are.
func storesFor(cfgPath string, cfg *config.Config) (*secrets.Resolver, error) {
	return storesOn(openStores(), cfgPath, cfg)
}

// storesOn adds the places of the config to the ones of this computer.
func storesOn(own *secrets.Resolver, cfgPath string, cfg *config.Config) (*secrets.Resolver, error) {
	res, err := openbao.Add(own, cfg)
	if err == nil {
		res, err = infisical.Add(res, cfg)
	}
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", cfgPath, err)
	}
	return res, nil
}

// checkConfig finds the mistakes in the config for which nobody has to look for a key or ask a
// device. The audit file is not among them: who may write it depends on who starts the relay.
func checkConfig(cfgPath string) error {
	cfg, err := config.Read(cfgPath)
	if err != nil {
		return err
	}
	return mistakes(cfg).all(cfgPath)
}

// faults is what is wrong in a config.
type faults struct {
	relay   []error   // with one of these, the relay doesn't start
	servers []error   // about the servers with the keys. The relay starts, and only a device with a key there doesn't work
	devices [][]error // a list for each device, in the order of besfort check. The other devices work
}

func (f faults) list() []error { return slices.Concat(f.relay, f.servers, slices.Concat(f.devices...)) }

func (f faults) all(cfgPath string) error {
	if err := errors.Join(f.list()...); err != nil {
		return fmt.Errorf("config %s: %w", cfgPath, err)
	}
	return nil
}

// mistakes finds what checkConfig names.
func mistakes(cfg *config.Config) (wrong faults) {
	const noKey, address, https = "nobody-has-looked-for-the-key", "192.0.2.1", "https://192.0.2.1"
	res := openStores().With("openbao", nil).With("infisical", nil) // Validate says when the config has no part for them
	find := func(ref string) (string, error) {
		if ref == "" {
			return noKey, nil // Validate says that it is missing, as with all that is empty
		}
		return noKey, res.Check(ref)
	}
	wrong.relay = cfg.Mistakes()
	server := func(part, address, credential, pin, caFile string) {
		if _, err := devicetls.Config(pin, caFile); err != nil {
			wrong.relay = append(wrong.relay, fmt.Errorf("%s: %w", part, err))
		}
		if u, err := url.Parse(address); err == nil && u.Host != "" && !devicetls.Usable(u) { // Validate says the rest
			wrong.servers = append(wrong.servers, fmt.Errorf("%s: url needs a name or an IP address, and a port from 1 to 65535 when there is one", part))
		}
		if _, err := find(credential); err != nil {
			wrong.servers = append(wrong.servers, fmt.Errorf("%s: the server with the keys: %w", part, err))
		}
	}
	if s := cfg.OpenBao; s != nil {
		server("openbao", s.URL, s.Credential, s.PinSHA256, s.CAFile)
	}
	if s := cfg.Infisical; s != nil {
		server("infisical", s.URL, s.Credential, s.PinSHA256, s.CAFile)
	}
	// device keeps what a connector says about one. A connector names only the first mistake, so each step puts
	// something right in the place of one setting, and the connector looks again.
	device := func(kind, name string, credential error, look func() error, steps ...func()) {
		var found []error
		if credential != nil {
			found = append(found, fmt.Errorf("%s %s: %w", kind, name, credential))
		}
		for _, step := range append([]func(){func() {}}, steps...) {
			step()
			if err := look(); err != nil && !says(found, err) {
				found = append(found, err)
			}
		}
		wrong.devices = append(wrong.devices, found)
	}
	overTLS := func(kind string, i int, name, url, user *string, credential, right string, look func() error) {
		_, err := find(credential)
		*name, *url, *user = config.Shown(*name, i), cmp.Or(*url, right), cmp.Or(*user, noKey)
		device(kind, *name, err, look, func() { *url = right }, func() { *user = noKey })
	}
	made := func(_ any, err error) error { return err }
	for i, d := range cfg.FortiGate {
		overTLS("FortiGate", i, &d.Name, &d.URL, new(string), d.Credential, https, func() error { return made(fortigate.NewClient(firewall(d, noKey))) })
	}
	for i, d := range slices.Concat(cfg.Switches, cfg.SNMPDevices) {
		kind := "switch"
		if i >= len(cfg.Switches) {
			kind, i = "SNMP device", i-len(cfg.Switches)
		}
		d.Name = config.Shown(d.Name, i)
		access, err := switchAccess(d, find)
		access.User, access.AuthPassword, access.PrivPassword, access.Community = cmp.Or(d.User, noKey), noKey, noKey, ""
		if d.AllowUnencrypted { // then only the address can be wrong
			access.User, access.Auth, access.Priv = noKey, "sha256", "aes128"
		}
		if d.Address == "" || strings.Contains(d.Address, "/") {
			access.Address = address // Validate says it
		}
		look := func() error { return made(switches.NewClient(switches.DeviceConfig{Name: d.Name, SNMP: access})) }
		device(kind, d.Name, err, look, func() { access.Address = address }, func() { access.User = noKey }, func() { access.Auth = "sha256" })
	}
	for i, d := range cfg.ActiveDirectory {
		overTLS("Active Directory", i, &d.Name, &d.URL, &d.User, d.Credential, "ldaps://"+address, func() error { return made(activedirectory.NewClient(domain(d, noKey))) })
	}
	for i, d := range cfg.OPNsense {
		overTLS("OPNsense", i, &d.Name, &d.URL, &d.User, d.Credential, https, func() error { return made(opnsense.NewClient(opnSense(d, noKey))) })
	}
	for i, d := range cfg.Veeam {
		overTLS("Veeam", i, &d.Name, &d.URL, &d.User, d.Credential, https, func() error { return made(veeam.NewClient(backupServer(d, noKey))) })
	}
	for i, d := range cfg.UniFi {
		overTLS("UniFi", i, &d.Name, &d.URL, new(string), d.Credential, https, func() error { return made(unifi.NewClient(console(d, noKey))) })
	}
	for i, d := range cfg.APIDevices {
		overTLS("API device", i, &d.Name, &d.URL, new(string), d.Credential, https, func() error {
			own := apiDevice(d, noKey)
			if own.Header != "" {
				own.User = "" // Validate says that both are there
			}
			return made(apidevices.NewClient(own))
		})
	}
	app := func(kind string, i int, d config.Entra, ids, set func(entra.DeviceConfig) error) {
		const id = "00000000-0000-0000-0000-000000000000"
		d.Name = config.Shown(d.Name, i)
		d.DirectoryID, d.ApplicationID = cmp.Or(d.DirectoryID, id), cmp.Or(d.ApplicationID, id)
		_, err := find(d.Credential)
		directory, unread := tenant(d, func(_ string, c *x509.Certificate) (crypto.Signer, error) { return entra.NoKey(c), nil })
		asked := directory
		look := func() error { return ids(asked) }
		device(kind, d.Name, err, func() error { return look() }, func() {
			directory.DirectoryID, directory.ApplicationID = id, id
			look = func() error {
				switch {
				case d.CertificateFile == "":
					return nil // Validate says it
				case unread != nil:
					return fmt.Errorf("%s %s: %w", kind, d.Name, unread)
				}
				return set(directory)
			}
		})
	}
	for i, d := range cfg.Entra {
		app("entra", i, d, entra.DeviceConfig.CheckIDs, func(c entra.DeviceConfig) error { return made(entra.NewClient(c)) })
	}
	for i, d := range cfg.Azure {
		app("azure", i, d, func(c entra.DeviceConfig) error { return azure.DeviceConfig(c).CheckIDs() }, func(c entra.DeviceConfig) error { return made(azure.NewClient(azure.DeviceConfig(c))) })
	}
	return wrong
}

// says reports whether one of the errors in found has the text of err in it.
func says(found []error, err error) bool {
	return slices.ContainsFunc(found, func(f error) bool { return strings.Contains(f.Error(), err.Error()) })
}

// serviceState is the folder that systemd makes for the service at its first start.
var serviceState = "/var/lib/besfort"

func madeBySystemd(path string) bool {
	return runtime.GOOS == "linux" && filepath.Dir(path) == serviceState
}

// oldKey is the age in days from which on the check advises a new key.
const oldKey = 180

// keyAge is the line about the age of a device's key or password, and where somebody makes a new one. It is empty when
// nobody knows when the key was stored. An old key is no fault, so the check doesn't fail because of it.
func keyAge(what, where string, stored, now time.Time) string {
	if stored.IsZero() {
		return ""
	}
	line := "    " + what + " stored on " + stored.Local().Format("2 Jan 2006")
	if days := int(now.Sub(stored).Hours() / 24); days >= oldKey {
		return fmt.Sprintf("%s, %d days ago. Time for a new one: make it %s, store it with \"besfort secret set\" and start the relay again\n", line, days, where)
	}
	return line + "\n"
}

// checked is what besfort check shows of a device: a line, a note if there is one, or an error.
type checked struct {
	what, note string
	err        error
}

// askAll runs the questions to the devices, up to 50 at the same time, so that a device that hangs takes no
// time of the others. next returns one answer after the other, in the order of the questions.
func askAll(questions []func() checked) (next func() checked) {
	answers := make([]chan checked, len(questions))
	for i := range answers {
		answers[i] = make(chan checked, 1)
	}
	places := make(chan struct{}, 50)
	go func() {
		for i, ask := range questions {
			places <- struct{}{}
			go func() {
				defer func() { <-places }()
				answers[i] <- ask()
			}()
		}
	}()
	i := -1
	return func() checked {
		i++
		return <-answers[i]
	}
}

// notes puts what there is to say into one line.
func notes(all ...string) string {
	return strings.Join(slices.DeleteFunc(all, func(s string) bool { return s == "" }), " ")
}

func checkFortiGate(ctx context.Context, conn *fortigate.Connector, name string) checked {
	cl, err := conn.Device(name)
	if err != nil {
		return checked{err: err}
	}
	st, err := cl.SystemStatus(ctx)
	if err != nil {
		return checked{err: err}
	}
	what := shown(shown(st.Hostname) + " " + shown(st.Model) + ", firmware " + cmp.Or(shown(st.Firmware), "unknown"))
	if st.Build != 0 {
		what += fmt.Sprintf(" build %d", st.Build)
	}
	return checked{what: what, note: notes(st.VersionNote, st.CertificateNote)}
}

func checkSwitch(ctx context.Context, conn interface {
	Device(name string) (*switches.Client, error)
}, kind, name string) checked {
	cl, err := conn.Device(name)
	if err != nil {
		return checked{err: err}
	}
	st, err := cl.Status(ctx)
	if err != nil {
		return checked{err: err}
	}
	what := kind + " without a name"
	if st.Name != nil && *st.Name != "" {
		what = kind + " " + shown(*st.Name)
	}
	return checked{what: what, note: notes(st.Support, st.Connection)}
}

func checkDomain(ctx context.Context, conn *activedirectory.Connector, name string) checked {
	d, err := conn.Overview(ctx, name)
	if err != nil {
		return checked{err: err}
	}
	return checked{what: shown("domain " + shown(d.Domain) + ", answered by " + shown(d.Controller)), note: d.CertificateNote}
}

func checkOPNsense(ctx context.Context, conn *opnsense.Connector, name string) checked {
	st, err := conn.Status(ctx, name)
	if err != nil {
		return checked{err: err}
	}
	return checked{what: shown(st.Name) + ", OPNsense " + shown(st.Version), note: notes(st.VersionNote, st.Note, st.CertificateNote)}
}

func checkVeeam(ctx context.Context, conn *veeam.Connector, name string) checked {
	st, err := conn.Status(ctx, name)
	if err != nil {
		return checked{err: err}
	}
	return checked{what: "Veeam backup server, its clock says " + shown(st.ServerTime), note: st.CertificateNote}
}

func checkAPIDevice(ctx context.Context, conn *apidevices.Connector, name string) checked {
	note, err := conn.Reach(ctx, name)
	if err != nil {
		return checked{err: err}
	}
	return checked{what: "device with an API. It answers. The key isn't tried here, because no path is known that every device has", note: notes(apidevices.GeneralSupport, note)}
}

func checkUniFi(ctx context.Context, conn *unifi.Connector, name string) checked {
	version, sites, note, err := conn.Try(ctx, name)
	version = cmp.Or(version, versions.Unknown)
	if err != nil {
		return checked{err: err}
	}
	if sites == 0 {
		return checked{err: fmt.Errorf("UniFi Network %s answers, but this key sees no site, so there is nothing to read. Look at the rights of its admin", shown(version))}
	}
	return checked{what: fmt.Sprintf("UniFi Network %s, sites: %d", shown(version), sites), note: note}
}

func checkEntra(ctx context.Context, conn *entra.Connector, name string) checked {
	st, err := conn.Status(ctx, name)
	if err != nil {
		return checked{err: err}
	}
	return checked{what: "signed in to Microsoft Entra ID, the certificate of the relay ends on " + st.CertificateEnds, note: strings.TrimSpace(st.RightsNote + " " + strings.Join(st.Notes, " "))}
}

// checkAzure needs one subscription that the relay may use. Otherwise there is nothing that it can answer.
func checkAzure(ctx context.Context, conn *azure.Connector, name string) checked {
	st, err := conn.Status(ctx, name)
	if err != nil {
		return checked{err: err}
	}
	used, notes := 0, []string{}
	for _, s := range st.Subscriptions {
		if s.Used {
			used++
		} else {
			notes = append(notes, fmt.Sprintf("Not used: subscription %s. %s", s.ID, s.Reason))
		}
		if s.Note != "" {
			notes = append(notes, fmt.Sprintf("Subscription %s: %s", s.ID, s.Note))
		}
	}
	notes = append(notes, st.Notes...)
	if used == 0 {
		return checked{err: fmt.Errorf("azure %s: Microsoft took the sign-in, but there is no subscription that the relay may use. %s", name, strings.Join(notes, " "))}
	}
	return checked{what: fmt.Sprintf("signed in to Microsoft Azure, subscriptions that the relay may use: %d of %d, the certificate of the relay ends on %s", used, len(st.Subscriptions), st.CertificateEnds), note: strings.Join(append(notes, st.RightsNote), " ")}
}

// longRecord is the size from which besfort check says that the audit file is long. The relay then needs more than 10 seconds to start.
var longRecord int64 = 500e6

func cmdCheck(ctx context.Context, cfgPath string, stdout io.Writer) error {
	fmt.Fprintf(stdout, "besfort %s\n", shownVersion(version))
	cfg, err := config.Read(cfgPath)
	if err != nil {
		return err
	}
	wrong := mistakes(cfg)
	if len(wrong.relay) > 0 {
		return wrong.all(cfgPath)
	}
	conn, err := setUp(ctx, cfgPath, cfg)
	if err != nil {
		return err
	}
	state := "is valid"
	if len(wrong.list()) > 0 {
		state = "has mistakes"
	}
	fmt.Fprintf(stdout, "Config %s %s. Audit file: %s\n", cfgPath, state, cfg.AuditFile)
	for _, err := range wrong.servers {
		fmt.Fprintf(stdout, "  %v\n", shownError(err))
	}
	unwritable := audit.Writable(cfg.AuditFile)
	if errors.Is(unwritable, audit.ErrNoFolder) && madeBySystemd(cfg.AuditFile) {
		fmt.Fprintf(stdout, "  The folder %s is not there yet. systemd makes it when the service starts for the first time.\n", serviceState)
		unwritable = nil
	} else if errors.Is(unwritable, audit.ErrRoomUnknown) {
		fmt.Fprintf(stdout, "  The audit file: %v.\n", unwritable)
		unwritable = nil
	} else if unwritable != nil {
		fmt.Fprintf(stdout, "  The audit file: FAILED: %v\n", shownError(unwritable))
	}
	if unwritable == nil {
		if err := wholeRecord(ctx, cfg.AuditFile); errors.Is(err, audit.ErrChanged) {
			fmt.Fprintf(stdout, "  The audit file: FAILED: %v. %s\n", shownError(err), audit.PutAside)
			unwritable = err
		} else if err != nil {
			return err
		} else if info, err := os.Stat(cfg.AuditFile); err == nil && info.Size() >= longRecord {
			fmt.Fprintf(stdout, "  The audit file has %d MB. The relay reads all of it at each start and never deletes anything in it. To begin a new one: %sproblems.md#when-the-record-gets-long\n", info.Size()/1e6, docs)
		}
	}
	if cfg.Devices() == 0 {
		fmt.Fprintln(stdout, "  No device is configured yet, so the relay offers no tools. Write one into the config, as the guide of the device shows, then run besfort check again.")
	}
	if conn.shortKeys > 0 {
		fmt.Fprintf(stdout, "  Warning: %d key(s) are too short or too simple for the relay to look for in answers (use at least 8 characters, not one character repeated).\n", conn.shortKeys)
	}
	res := openStores()
	// age is the line for what the relay signs in with, as pairs of name and credential. The oldest of them counts.
	age := func(where string, keys ...[2]string) string {
		var oldest time.Time
		var what string
		for _, k := range keys {
			if at := res.Stored(ctx, k[1]); !at.IsZero() && (oldest.IsZero() || at.Before(oldest)) {
				oldest, what = at, k[0]
			}
		}
		return keyAge(what, where, oldest, time.Now())
	}
	var questions []func() checked
	for _, d := range cfg.FortiGate {
		questions = append(questions, func() checked { return checkFortiGate(ctx, conn.fortigate, d.Name) })
	}
	for _, d := range cfg.Switches {
		questions = append(questions, func() checked { return checkSwitch(ctx, conn.switches, "switch", d.Name) })
	}
	for _, d := range cfg.SNMPDevices {
		questions = append(questions, func() checked { return checkSwitch(ctx, conn.snmp, "device", d.Name) })
	}
	for _, d := range cfg.ActiveDirectory {
		questions = append(questions, func() checked { return checkDomain(ctx, conn.directory, d.Name) })
	}
	for _, d := range cfg.OPNsense {
		questions = append(questions, func() checked { return checkOPNsense(ctx, conn.opnsense, d.Name) })
	}
	for _, d := range cfg.Veeam {
		questions = append(questions, func() checked { return checkVeeam(ctx, conn.veeam, d.Name) })
	}
	for _, d := range cfg.UniFi {
		questions = append(questions, func() checked { return checkUniFi(ctx, conn.unifi, d.Name) })
	}
	for _, d := range cfg.APIDevices {
		questions = append(questions, func() checked { return checkAPIDevice(ctx, conn.api, d.Name) })
	}
	for _, d := range cfg.Entra {
		questions = append(questions, func() checked { return checkEntra(ctx, conn.entra, d.Name) })
	}
	for _, d := range cfg.Azure {
		questions = append(questions, func() checked { return checkAzure(ctx, conn.azure, d.Name) })
	}
	next := askAll(questions)
	var failed []string
	report := func(name, key string) {
		a, found := next(), wrong.devices[0]
		wrong.devices = wrong.devices[1:]
		if a.err != nil {
			if why := reason(a.err); !says(found, why) { // such as a key that is not there
				found = slices.DeleteFunc(found, func(f error) bool { return says([]error{why}, cmp.Or(errors.Unwrap(f), f)) })
				found = append(found, why)
			}
			failed = append(failed, shown(name))
			for _, err := range found {
				fmt.Fprintf(stdout, "  %s: FAILED: %v\n", shown(name), shownError(err))
			}
			fmt.Fprint(stdout, key)
			return
		}
		fmt.Fprintf(stdout, "  %s: ok, %s\n", shown(name), a.what)
		if a.note != "" {
			fmt.Fprintf(stdout, "    %s\n", shown(a.note))
		}
		fmt.Fprint(stdout, key)
	}
	for _, d := range cfg.FortiGate {
		report(d.Name, age("on the device", [2]string{"Key", d.Credential}))
	}
	for _, d := range slices.Concat(cfg.Switches, cfg.SNMPDevices) {
		report(d.Name, age("on the device", [2]string{"Password for the sign-in", d.AuthCredential},
			[2]string{"Password for the encryption", d.PrivCredential}, [2]string{"Community", d.CommunityCredential}))
	}
	for _, d := range cfg.ActiveDirectory {
		report(d.Name, age("in the domain", [2]string{"Password", d.Credential}))
	}
	for _, d := range cfg.OPNsense {
		report(d.Name, age("on the device", [2]string{"API key", d.Credential}))
	}
	for _, d := range cfg.Veeam {
		report(d.Name, age("in Veeam", [2]string{"Secret", d.Credential}))
	}
	for _, d := range cfg.UniFi {
		report(d.Name, age("on the device", [2]string{"API key", d.Credential}))
	}
	for _, d := range cfg.APIDevices {
		report(d.Name, age("on the device", [2]string{"Key", d.Credential}))
	}
	for _, d := range slices.Concat(cfg.Entra, cfg.Azure) {
		report(d.Name, "") // its certificate has an end, which stands there already
	}
	if c, noFile := loadConnection(cfgPath); noFile == nil {
		if _, stopped := readState(cfg, c); stopped == nil {
			fmt.Fprintln(stdout, "A relay is running. It read the config when it started: start it again after a change.")
		}
	}
	if len(failed) > 0 {
		err = fmt.Errorf("%d of %d devices failed: %s", len(failed), cfg.Devices(), strings.Join(failed, ", "))
	}
	return errors.Join(withoutRecord(unwritable), err)
}

// wholeRecord checks the record as the start of the relay does. One that isn't there yet is in order. The relay also
// writes into a pipe or a device, and there is nothing to read back from one.
func wholeRecord(ctx context.Context, path string) error {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || err == nil && !st.Mode().IsRegular() {
		return nil
	}
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := audit.Whole(f)
	if err != nil {
		return err
	}
	return audit.Read(untilStopped{ctx, r}, func(audit.Event) {})
}

// withoutRecord says what it means for the relay that the audit file can't be written, or was changed.
func withoutRecord(unwritable error) error {
	switch {
	case unwritable == nil:
		return nil
	case errors.Is(unwritable, audit.ErrNoRoom):
		return errors.New("there is no room, or almost none, to write down calls. The relay answers nothing that it can't write down. A running relay goes on by itself as soon as there is room again")
	case errors.Is(unwritable, audit.ErrChanged):
		return errors.New("the record of calls was changed, and with it the relay does not start")
	default:
		return errors.New("this user cannot write the audit file, and without it the relay does not start")
	}
}

func cmdReview(ctx context.Context, cfgPath string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	device := fs.String("device", "", "review only this device, by its name in the config (default: every device)")
	backup := fs.String("backup", "", "review this backup file of a FortiGate instead of a device")
	all := fs.Bool("all", false, "review every device in the config, in one report")
	asJSON := fs.Bool("json", false, "print JSON instead of Markdown")
	since := fs.String("since", "", "with --all: say too what is new since the report in this file, from --all --json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var old *allReports
	switch {
	case *all && (*device != "" || *backup != "" || fs.NArg() > 0):
		return errors.New("--all reviews every device in the config, so it takes no device and no file")
	case !given["backup"] && fs.NArg() > 0: // without this, a forgotten --device would mean every device
		return errors.New("review takes only options behind it, so nothing was done. For one device: besfort review --device NAME. For a backup file: besfort review --backup FILE")
	case given["since"] && !*all:
		return errors.New("--since goes with --all: besfort review --all --since FILE")
	case given["since"] && *asJSON:
		return errors.New("--since and --json don't go together: what is new stands only in the report for people")
	case given["since"]:
		var err error
		if old, err = readReports(*since); err != nil {
			return err
		}
	}
	if given["backup"] {
		switch {
		case *backup == "" || fs.NArg() > 0:
			return errors.New("--backup takes the name of one file")
		case *device != "":
			return errors.New("--backup and --device don't go together")
		}
		return reviewBackup(ctx, *backup, *asJSON, stdout)
	}
	cfg, loaded, err := loadDevices(ctx, cfgPath)
	if err != nil {
		return err
	}
	log, err := audit.OpenContext(ctx, cfg.AuditFile)
	if errors.Is(err, context.Canceled) {
		return errStopped
	}
	if err != nil {
		return err
	}
	defer log.Close()
	// Without a name, several devices get one report, also when only one of them has a review: it names the others.
	// An empty name, for example from a variable that isn't set, doesn't count as none.
	if *all || !given["device"] && len(loaded.reviews())+len(loaded.withoutReview()) > 1 {
		return reviewAll(ctx, log, loaded, *asJSON, old, stdout)
	}
	chosen, err := loaded.review(*device)
	if err != nil {
		return shownError(reason(err))
	}
	found, gaps, err := chosen.reviewed(ctx, log)
	if err != nil {
		return err
	}
	if err := printReview(found, chosen.empty, *asJSON, stdout); err != nil {
		return err
	}
	if gaps > 0 {
		return errGaps
	}
	return nil
}

// errGaps is the note for a report that lacks something.
var errGaps = gapsError{errors.New("the report is there, but some checks have no answer or one with gaps; the report says which and why")}

// reviewed asks the device, and writes one audit line about it. The report has been through the guard.
func (chosen *review) reviewed(ctx context.Context, log *audit.Log) (found []byte, gaps int, err error) {
	start := time.Now()
	argJSON, _ := json.Marshal(map[string]string{"device": chosen.device})
	ev := audit.Event{RelayVersion: version, Client: "command line", Tool: chosen.tool, Access: "read", Args: guard.Arguments(argJSON), Device: guard.Cut(chosen.device, 120), Decision: audit.Allowed}
	rep, gaps, err := chosen.run(ctx)
	if err != nil {
		return nil, 0, failReview(log, ev, start, reason(err))
	}
	// The size limit is there for an AI. A person gets all findings.
	checked, err := guard.CheckContext(ctx, rep, math.MaxInt)
	if err != nil {
		return nil, 0, failReview(log, ev, start, err)
	}
	ev.Outcome, ev.ResultBytes, ev.Removed = audit.OK, len(checked.JSON), len(checked.Warnings)
	ev.DurationMS = time.Since(start).Milliseconds()
	if _, err := log.Append(ev); err != nil {
		return nil, 0, noRecord{err}
	}
	return checked.JSON, gaps, nil
}

var errNoFile = errors.New("it is no ordinary file, but for example a folder")

// openRegular opens a file that the person named.
func openRegular(path string) (*os.File, error) {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no file %s: write the whole path when it is in another folder", path)
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() { // opening a pipe that nobody writes to would wait for ever
		return nil, errNoFile
	}
	return os.Open(path)
}

// reviewBackup asks no device, so it needs no settings and writes no audit line.
func reviewBackup(ctx context.Context, path string, asJSON bool, stdout io.Writer) error {
	file, err := openRegular(path)
	if errors.Is(err, errNoFile) {
		return incompleteError{fmt.Errorf("%w: %w. There is no report", fortigate.ErrBackup, err)}
	}
	if err != nil {
		return err
	}
	defer file.Close()
	d, err := fortigate.ReadBackup("backup file", file)
	if err != nil {
		return incompleteError{fmt.Errorf("%w. There is no report", err)}
	}
	conn, err := fortigate.New(d)
	if err != nil {
		return err
	}
	rep, err := conn.Review(ctx, d)
	if ctx.Err() != nil {
		return errStopped
	}
	if err != nil {
		msg, _ := guard.Error(err)
		return incompleteError{errors.New(msg + ". There is no report")}
	}
	checked, err := guard.CheckContext(ctx, rep, math.MaxInt)
	if ctx.Err() != nil {
		return errStopped
	}
	if err != nil {
		return err
	}
	return printReview(checked.JSON, &fortigate.Report{}, asJSON, stdout)
}

// writtenBy is the last line of a report for people.
func writtenBy() string { return "\nWritten by besfort " + shownVersion(version) + ".\n" }

func printReview(checked []byte, empty report, asJSON bool, stdout io.Writer) error {
	text := append(checked, '\n')
	if !asJSON {
		if err := json.Unmarshal(checked, empty); err != nil {
			return err
		}
		text = []byte(empty.Markdown() + writtenBy())
	}
	return writeReport(text, stdout)
}

func writeReport(text []byte, stdout io.Writer) error {
	if _, err := stdout.Write(text); err != nil {
		return incompleteError{fmt.Errorf("the report could not be written completely: %w", err)}
	}
	return nil
}

// report is what a review gives, whatever kind of device it is about.
type report interface{ Markdown() string }

// review is one device with the review that fits it.
type review struct {
	device, tool string
	kind         string
	checks       []*checks.Check // all that this version of the relay does for it
	run          func(context.Context) (rep report, gaps int, err error)
	empty        report // to read the checked report into
}

// reviews are all devices that have a review.
func (d devices) reviews() (all []*review) {
	for _, f := range d.fortigate.Devices() {
		all = append(all, &review{f.Name, "review_firewall", "FortiGate", fortigate.Checks.Checks, func(ctx context.Context) (report, int, error) {
			c, err := d.fortigate.Device(f.Name)
			if err != nil {
				return nil, 0, err
			}
			r, err := d.fortigate.Review(ctx, c)
			return r, 0, err
		}, &fortigate.Report{}})
	}
	for _, o := range d.opnsense.Devices() {
		all = append(all, &review{o.Name, "review_firewall", "OPNsense", opnsense.Checks.Checks, func(ctx context.Context) (report, int, error) {
			r, err := d.opnsense.Review(ctx, o.Name)
			if err != nil {
				return nil, 0, err
			}
			return r, len(r.NotChecked), nil
		}, &opnsense.Report{}})
	}
	for _, s := range d.switches.Devices() {
		all = append(all, &review{s.Name, "review_switch", "Switch", switches.Checks.Checks, func(ctx context.Context) (report, int, error) {
			r, err := d.switches.Review(ctx, s.Name)
			if err != nil {
				return nil, 0, err
			}
			return r, len(r.NotChecked), nil
		}, &switches.Report{}})
	}
	for _, a := range d.directory.Devices() {
		all = append(all, &review{a.Name, "review_directory", "Active Directory", activedirectory.Checks.Checks, func(ctx context.Context) (report, int, error) {
			r, err := d.directory.Review(ctx, a.Name)
			if err != nil {
				return nil, 0, err
			}
			return r, len(r.NotChecked), nil
		}, &activedirectory.Report{}})
	}
	for _, u := range d.unifi.Devices() {
		all = append(all, &review{u.Name, "review_wifi", "UniFi", unifi.Checks.Checks, func(ctx context.Context) (report, int, error) {
			r, err := d.unifi.Review(ctx, u.Name)
			if err != nil {
				return nil, 0, err
			}
			return r, len(r.NotChecked), nil
		}, &unifi.Report{}})
	}
	for _, v := range d.veeam.Devices() {
		all = append(all, &review{v.Name, "review_backups", "Veeam", veeam.Checks.Checks, func(ctx context.Context) (report, int, error) {
			r, err := d.veeam.Review(ctx, v.Name)
			if err != nil {
				return nil, 0, err
			}
			return r, len(r.NotChecked), nil
		}, &veeam.Report{}})
	}
	for _, a := range d.azure.Devices() {
		all = append(all, &review{a.Name, "review_firewall", "Microsoft Azure", azure.Checks.Checks, func(ctx context.Context) (report, int, error) {
			r, err := d.azure.Review(ctx, a.Name)
			if err != nil {
				return nil, 0, err
			}
			return r, len(r.NotChecked), nil
		}, &azure.Report{}})
	}
	for _, e := range d.entra.Devices() {
		all = append(all, &review{e.Name, "review_entra", "Microsoft Entra ID", entra.Checks.Checks, func(ctx context.Context) (report, int, error) {
			r, err := d.entra.Review(ctx, e.Name)
			if err != nil {
				return nil, 0, err
			}
			return r, len(r.NotChecked), nil
		}, &entra.Report{}})
	}
	return all
}

var errNoReview = errors.New("the config has nothing to review: the review is for a FortiGate, an OPNsense, a switch, an Active Directory, a UniFi console, a Veeam backup server, Microsoft Azure and Microsoft Entra ID")

// markdown is the report for people.
func (chosen *review) markdown(found []byte) (string, error) {
	if err := json.Unmarshal(found, chosen.empty); err != nil {
		return "", err
	}
	return chosen.empty.Markdown(), nil
}

// withoutReview are the devices with general support only. The relay has no review for them.
func (d devices) withoutReview() (names []string) {
	for _, one := range append(d.snmp.Devices(), d.api.Devices()...) {
		names = append(names, one.Name)
	}
	return names
}

// review finds the device. Names are unique in the config. Without a name there must be only
// one device with a review.
func (d devices) review(name string) (*review, error) {
	all := d.reviews()
	var names []string
	for _, r := range all {
		names = append(names, r.device)
	}
	if name == "" && len(all) == 1 {
		return all[0], nil
	}
	if i := slices.Index(names, name); i >= 0 {
		return all[i], nil
	}
	if len(all) == 0 {
		return nil, errNoReview
	}
	return nil, fmt.Errorf("unknown device %q; these can be reviewed: %s", name, strings.Join(names, ", "))
}

// gapsError says that there is a report, and that some of its checks could not be done, or not completely.
type gapsError struct{ error }

// noRecord says that the audit line of a review could not be written.
type noRecord struct{ error }

func (e noRecord) Unwrap() error { return e.error }

// incompleteError is an error of a review that would have gaps.
type incompleteError struct{ error }

// errStopped is the answer to Ctrl+C.
var errStopped = incompleteError{errors.New("stopped, so there is no report")}

// failReview writes the audit line of a review that did not work out. It
// returns the error to show, checked like the line, because it can quote the device.
func failReview(log *audit.Log, ev audit.Event, start time.Time, err error) error {
	msg, removed := guard.Error(err)
	ev.Outcome, ev.Error, ev.Removed = audit.Failed, msg, removed
	if errors.Is(err, context.Canceled) {
		msg = errStopped.Error()
		ev.Outcome, ev.Error, ev.Removed = audit.Canceled, "", 0
	}
	ev.DurationMS = time.Since(start).Milliseconds()
	if _, aerr := log.Append(ev); aerr != nil {
		return noRecord{fmt.Errorf("%s. The audit line could not be written either: %w", msg, aerr)}
	}
	if ev.Outcome == audit.Canceled {
		return errStopped
	}
	if errors.Is(err, fortigate.ErrIncomplete) || errors.Is(err, activedirectory.ErrIncomplete) || errors.Is(err, opnsense.ErrIncomplete) || errors.Is(err, snmp.ErrIncomplete) {
		return incompleteError{errors.New(msg + ". There is no report, because it would have gaps")}
	}
	return errors.New(msg)
}

func cmdMCP(ctx context.Context, cfgPath, listen string, stderr io.Writer) error {
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, conn, err := loadDevices(ctx, cfgPath)
	if err != nil {
		return err
	}
	if err := conn.serve(cfg, logger); err != nil {
		return err
	}
	return serveMCP(ctx, cfg, listen, logger, conn.all()...)
}

func serveMCP(ctx context.Context, cfg *config.Config, listen string, logger *slog.Logger, connectors ...sdk.Connector) error {
	log, err := audit.OpenContext(ctx, cfg.AuditFile)
	if errors.Is(err, context.Canceled) {
		return nil // stopped while it read a long file
	}
	if err != nil {
		return err
	}
	defer log.Close()
	tools, err := mcpserver.NewTools(mcpserver.Options{
		Version:        version,
		Audit:          log,
		MaxResultBytes: cfg.MaxResultBytes(),
		CallsPerMinute: cfg.CallsPerMinute,
		Logger:         logger,
	}, connectors...)
	if err != nil {
		return err
	}
	defer tools.Flush() // before the audit log is closed
	if listen != "" {
		logger.Info("besfort serving MCP on a socket", "version", version, "devices", cfg.Devices(), "audit_file", cfg.AuditFile)
		return serveSocket(ctx, listen, tools, logger)
	}
	logger.Info("besfort serving MCP on stdio", "version", version, "devices", cfg.Devices(), "audit_file", cfg.AuditFile)
	return serveStdio(ctx, tools)
}

// serveStdio offers the tools to the AI client that started this program.
func serveStdio(ctx context.Context, tools *mcpserver.Tools) error {
	err := tools.Server().Run(ctx, &mcp.StdioTransport{})
	if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
