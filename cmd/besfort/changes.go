// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change"
	fortichange "github.com/besfort-ai/besfort/internal/change/fortigate"
	opnchange "github.com/besfort-ai/besfort/internal/change/opnsense"
	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/internal/nextcall"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// docs are the guides on the web.
const docs = "https://github.com/besfort-ai/besfort/blob/main/docs/"

var errOff = errors.New("changes are off on this relay. The guide says how to turn them on: " + docs + "change-rules.md")

// unreadError is a changes.json that this relay doesn't understand, or one that names no second key. Then nothing can be changed, and reading goes on.
type unreadError string

func (e unreadError) Error() string { return string(e) }

// changeClock is another one in tests.
var changeClock = time.Now

// changesConfig is the file changes.json next to the config. Without it, or without a device in it, nothing can be changed.
type changesConfig struct {
	FortiGate []fortiKey  `json:"fortigate,omitempty"`
	OPNsense  []secondKey `json:"opnsense,omitempty"`
	// App is the address of the Besfort server in the browser. There, a person reads a change. A passkey without a page of its
	// own counts only there.
	App string `json:"app,omitempty"`
	// Here says that every change is approved at the relay's own computer, and a passkey is not enough.
	Here bool `json:"only_at_the_relay,omitempty"`
	// AppUntil is the last day, in UTC, of the passkeys without a page of their own.
	AppUntil *string `json:"app_passkeys_until,omitempty"`
	// Passkeys are the people who can approve there. The file has to belong to root.
	Passkeys []passkeyConfig `json:"passkeys,omitempty"`
}

type fortiKey struct {
	Name string `json:"name"`
	// Credential is where the second key is, the one that may change firewall rules.
	Credential string `json:"credential"`
	// Any lets a change be about any other setting, too. A file without it doesn't.
	Any bool `json:"any_setting,omitempty"`
}

type passkeyConfig struct {
	Person    string `json:"person"`
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	// Page is the only address where this passkey counts. Without it, that is App.
	Page *string `json:"page,omitempty"`
}

// appEnds is when the passkeys without a page of their own stop to count. Zero is never.
func (c changesConfig) appEnds() (time.Time, error) {
	if c.AppUntil == nil {
		return time.Time{}, nil
	}
	day, err := time.Parse(time.DateOnly, *c.AppUntil)
	if err != nil {
		return day, errors.New("app_passkeys_until has to be a day such as 2027-01-31")
	}
	return day.AddDate(0, 0, 1), nil
}

// readChanges reads changes.json. An unknown part is an error: it could be one that says when a change is not allowed.
// settings are those of the check that this build adds, if it has one and they are there. An error shows nothing from the file.
func readChanges(b []byte) (file changesConfig, settings json.RawMessage, err error) {
	text := b
	if x := change.Extra; x != nil {
		var parts map[string]json.RawMessage
		if json.Unmarshal(b, &parts) != nil {
			return file, nil, mistake(text)
		}
		if settings = parts[x.Setting]; settings != nil {
			if string(settings) == "null" {
				return file, nil, fmt.Errorf("%s has no value", x.Setting)
			}
			delete(parts, x.Setting)
			if b, err = json.Marshal(parts); err != nil {
				return file, nil, err
			}
		}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&file) != nil {
		return file, nil, mistake(text)
	}
	if d.Decode(new(json.RawMessage)) != io.EOF { // what stands behind the last bracket could be a part, too
		return file, nil, mistake(text)
	}
	if err := nullSetting(b); err != nil {
		return file, nil, err
	}
	return file, settings, nil
}

// nullSetting refuses JSON null for settings where null would silently turn a restriction off.
func nullSetting(b []byte) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(b, &top) != nil {
		return nil
	}
	isNull := func(v json.RawMessage) bool { return string(bytes.TrimSpace(v)) == "null" }
	for k, v := range top {
		switch {
		case strings.EqualFold(k, "only_at_the_relay") && isNull(v):
			return errors.New("only_at_the_relay has no value")
		case strings.EqualFold(k, "app_passkeys_until") && isNull(v):
			return errors.New("app_passkeys_until has no value")
		case strings.EqualFold(k, "passkeys"):
			var list []map[string]json.RawMessage
			if json.Unmarshal(v, &list) != nil {
				continue
			}
			for i, p := range list {
				for pk, pv := range p {
					if strings.EqualFold(pk, "page") && isNull(pv) {
						return fmt.Errorf("passkeys number %d: page has no value", i+1)
					}
				}
			}
		}
	}
	return nil
}

// mistake says what is wrong in a changes.json that can't be read, and where. It shows nothing that stands there, also no
// name: somebody may have put a key in the wrong place.
func mistake(text []byte) error {
	as := []jsonv2.Options{json.DefaultOptionsV1(), json.ReportErrorsWithLegacySemantics(false)}
	line := func(at int64) int { return 1 + bytes.Count(text[:at], []byte("\n")) }
	err := jsonv2.Unmarshal(text, new(changesConfig), as...)
	if form, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		at := form.ByteOffset
		why := "this is no JSON"
		if at >= int64(len(text)) {
			why = "the end of the file is missing"
		} else if json.Valid(text[:at]) {
			why = "something stands behind the last bracket"
		}
		column := 1 + utf8.RuneCount(text[1+bytes.LastIndexByte(text[:at], '\n'):at])
		return fmt.Errorf("line %d, column %d: %s", line(at), column, why)
	}
	if meaning, ok := errors.AsType[*jsonv2.SemanticError](err); ok {
		return fmt.Errorf("line %d: %s", line(meaning.ByteOffset), needs(meaning))
	}
	const unknown = "a part that this relay doesn't know"
	err = jsonv2.Unmarshal(text, new(changesConfig), append(as, jsonv2.RejectUnknownMembers(true))...)
	meaning, ok := errors.AsType[*jsonv2.SemanticError](err)
	if !ok || change.Extra != nil && meaning.JSONPointer == jsontext.Pointer("").AppendToken(change.Extra.Setting) {
		return errors.New(unknown) // the one that this build knows stands in front of it
	}
	return fmt.Errorf("line %d: %s", line(meaning.ByteOffset), unknown)
}

// settingNames are the names in changes.json that an error can show.
var settingNames = []string{"fortigate", "opnsense", "name", "user", "credential", "app", "only_at_the_relay", "app_passkeys_until", "passkeys", "person", "id", "public_key", "page", "any_setting"}

// needs says which setting has a value of the wrong kind, and what it needs.
func needs(err *jsonv2.SemanticError) string {
	where := ""
	for part := range err.JSONPointer.Tokens() {
		if n, err := strconv.Atoi(part); err == nil {
			where += fmt.Sprintf(" number %d", n+1)
		} else if i := slices.IndexFunc(settingNames, func(name string) bool { return strings.EqualFold(name, part) }); i >= 0 {
			if where != "" {
				where += ": "
			}
			where += settingNames[i]
		}
	}
	if where == "" {
		return "the file has to begin with {"
	}
	if err.GoType != nil {
		switch err.GoType.Kind() {
		case reflect.String:
			return where + " needs a text in quotation marks"
		case reflect.Bool:
			return where + " needs true or false, without quotation marks"
		case reflect.Slice:
			return where + " needs a list in [ ]"
		case reflect.Struct:
			return where + " needs settings in { }"
		}
	}
	return where + " has a value of the wrong kind"
}

// changesDir is where the relay keeps its changes.
func changesDir(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(cfg.AuditFile), "changes")
}

// loadChanges makes the part that changes devices. log is the audit file of the relay.
func loadChanges(ctx context.Context, cfgPath string, cfg *config.Config, log *audit.Log) (*change.Relay, error) {
	folder := filepath.Dir(cfgPath)
	b, err := os.ReadFile(filepath.Join(folder, "changes.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errOff
	}
	if err != nil {
		return nil, err
	}
	if err := onlyForAdmins(cfgPath); err != nil {
		return nil, err
	}
	file, settings, err := readChanges(b)
	if err != nil {
		return nil, unreadError(fmt.Sprintf("changes.json can't be read: %v. It looks like this: {\"fortigate\": [{\"name\": \"fw1\", \"credential\": \"env:FGT_CHANGE_KEY\"}]}", err))
	}
	stores, err := storesFor(cfgPath, cfg)
	if err != nil {
		return nil, err
	}
	name, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	own, server := "", ""
	if c, err := loadConnection(cfgPath); err == nil {
		if c.Name != "" {
			name = c.Name // as people see it on the page
		}
		own, server = c.Relay, c.Server
	} else if !errors.Is(err, errNotConnected) && !errors.Is(err, os.ErrNotExist) {
		return nil, unreadError(fmt.Sprintf("server.json can't be read: %v", err))
	}
	live := liveChanges{cfgPath, file, settings}
	r := &change.Relay{Name: name, ID: own, Here: live.here, On: live.on, Current: live.approvers, Version: version, Dir: changesDir(cfg), Log: log, Devices: map[string]change.Device{}, Now: func() time.Time { return changeClock() }, Settings: live.anySetting}
	if settings != nil {
		if r.Added, err = change.Extra.New(settings); err != nil {
			return nil, unreadError(fmt.Sprintf("changes.json: %s: %v", change.Extra.Setting, err))
		}
		if r.Added != nil && r.Added.Here == nil && file.Here {
			return nil, unreadError(fmt.Sprintf("changes.json: with %s and only_at_the_relay together, nobody can approve a change", change.Extra.Setting))
		}
	}
	r.Hides = func(device string) bool {
		if i := slices.IndexFunc(cfg.FortiGate, func(f config.FortiGate) bool { return f.Name == device }); i >= 0 {
			return cfg.FortiGate[i].HideUsersAndPublicAddresses
		}
		i := slices.IndexFunc(cfg.OPNsense, func(o config.OPNsense) bool { return o.Name == device })
		return i < 0 // an OPNsense has no such setting
	}
	if _, err := file.approvers(); err != nil {
		return nil, err
	}
	r.Expected = func() string { return expectedPage(folder) }
	var same, short []string // the FortiGates that have one key for both, or devices with a key too short to look for
	for _, c := range file.FortiGate {
		i := slices.IndexFunc(cfg.FortiGate, func(f config.FortiGate) bool { return f.Name == c.Name })
		if i < 0 {
			return nil, fmt.Errorf("changes.json: %q is no FortiGate in the config", c.Name)
		}
		f := cfg.FortiGate[i]
		if c.Credential == f.Credential {
			return nil, fmt.Errorf("changes.json: %s needs a second key for changes. The key for reading stays as it is", c.Name)
		}
		key, err := stores.Resolve(ctx, c.Credential)
		if err != nil {
			return nil, err
		}
		reads, err := stores.Resolve(ctx, f.Credential)
		if err != nil {
			return nil, err
		}
		if fortichange.SameKey(reads, key) {
			same = append(same, fmt.Sprintf("changes.json: %s has the same key for reading and for changes. Changes are off until it has a second one.", c.Name))
			continue
		}
		if !guard.Watchable(key) || !guard.Watchable(reads) {
			short = append(short, fmt.Sprintf("changes.json: %s has a key that is too short or too simple for the relay to look for (at least 8 characters, not one character repeated). Changes are off until it has a longer one.", c.Name))
			continue
		}
		reader, err := changeReader(f, reads)
		if err != nil {
			return nil, err
		}
		dev, err := fortichange.New(fortichange.Config{Name: f.Name, URL: f.URL, VDOM: f.VDOM, Read: reads, Change: key, CAFile: f.CAFile, PinSHA256: f.PinSHA256, Known: reader.ObjectNames, Inside: reader.Inside, Ways: waysThrough(reader, server), Objects: true,
			Reader: func() (*fortigate.Client, error) { return changeReader(f, reads) }, AnySetting: c.Any})
		if err != nil {
			return nil, err
		}
		r.Devices[f.Name] = dev
	}
	readers := map[string]*opnsense.Connector{}
	for _, c := range file.OPNsense {
		i := slices.IndexFunc(cfg.OPNsense, func(o config.OPNsense) bool { return o.Name == c.Name })
		if i < 0 {
			return nil, fmt.Errorf("changes.json: %q is no OPNsense in the config", c.Name)
		}
		o := cfg.OPNsense[i]
		if c.Credential == o.Credential || c.User == o.User {
			return nil, fmt.Errorf("changes.json: %s needs a second key for changes. The key for reading stays as it is", c.Name)
		}
		reads, err := stores.Resolve(ctx, o.Credential)
		if err != nil {
			return nil, err
		}
		secret, err := stores.Resolve(ctx, c.Credential)
		if err != nil {
			return nil, err
		}
		if !guard.Watchable(reads) || !guard.Watchable(secret) {
			short = append(short, fmt.Sprintf("changes.json: %s has a key that is too short or too simple for the relay to look for (at least 8 characters, not one character repeated). Changes are off until it has a longer one.", c.Name))
			continue
		}
		client, err := opnsense.NewClient(opnSense(o, reads))
		if err != nil {
			return nil, err
		}
		if readers[o.Name], err = opnsense.New(client); err != nil {
			return nil, err
		}
		dev, err := opnchange.New(opnchange.Config{Name: o.Name, URL: o.URL, CAFile: o.CAFile, PinSHA256: o.PinSHA256,
			Read: opnchange.Key{Key: o.User, Secret: reads}, Change: opnchange.Key{Key: c.User, Secret: secret}, Ports: readers[o.Name].Ports, Version: readers[o.Name].Version, Interfaces: readers[o.Name].Interfaces, Ways: waysAround(readers[o.Name], o.Name, o.URL, server)})
		if err != nil {
			return nil, err
		}
		r.Devices[o.Name] = dev
	}
	if len(same) != 0 {
		return nil, unreadError(strings.Join(same, " "))
	}
	if len(short) != 0 {
		return nil, unreadError(strings.Join(short, " "))
	}
	if stores.TooShort() > 0 {
		return nil, unreadError("the relay's own sign-in secret for OpenBao or Infisical is too short or too simple for the relay to look for (at least 8 characters, not one character repeated). Changes are off until it has a longer one.")
	}
	r.Finds = func(ctx context.Context, device, rule string) ([]string, error) {
		if c := readers[device]; c != nil {
			return c.Found(ctx, device, rule)
		}
		return nil, errors.New("the relay can't look for findings of one rule on this device")
	}
	return r, nil
}

// atTerminal says whether the input is a terminal.
var atTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// approvalCode makes a fresh confirmation code for one terminal approval. Another one in tests.
var approvalCode = func() string {
	return strings.ToLower(rand.Text()[:8])
}

// cmdApprove shows the relay's own text of a change and starts the change after the person typed the number of the rule.
func cmdApprove(ctx context.Context, cfgPath string, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	back := fs.Bool("back", false, "take this change back")
	show := fs.Bool("show", false, "show this change and what became of it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if args = fs.Args(); len(args) > 1 || *back && *show || (*back || *show) && len(args) == 0 {
		return errors.New("usage: besfort approve, besfort approve NUMBER, besfort approve --back NUMBER, or besfort approve --show NUMBER")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log, err := audit.OpenContext(ctx, cfg.AuditFile)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	r, err := loadChanges(ctx, cfgPath, cfg, log)
	if err != nil {
		return err
	}
	if err := r.Finish(ctx); err != nil {
		fmt.Fprintln(stdout, "note:", shownError(err))
	}
	if len(args) == 0 {
		return listOpen(r, stdout)
	}
	if *show {
		return showChange(r, args[0], stdout)
	}
	if !atTerminal(stdin) {
		return errors.New("a change can only be approved in a terminal. Nothing was done")
	}
	me, err := user.Current()
	if err != nil {
		return err
	}
	id := args[0]
	if *back {
		p, err := r.TakeBack(ctx, id, audit.Party{ID: "local:" + me.Uid, Name: me.Username})
		if err != nil {
			return shownError(err)
		}
		id = p.ID
	}
	s, err := r.State(id)
	if err != nil {
		return err
	}
	if s.Where != change.Prepared {
		fmt.Fprintf(stdout, "Change %s: %s. %s\n", s.ID, s.Where, s.Reason())
		return nil
	}
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if err := flushTerminal(f); err != nil {
			return errors.New("could not clear pending terminal input. Nothing was done")
		}
	}
	code := approvalCode()
	fmt.Fprintf(stdout, "%s\nTo do this, type %s. Anything else does nothing: ", s.Text(), code)
	line, _ := unlessStopped(ctx, func() (string, error) { return bufio.NewReader(stdin).ReadString('\n') })
	if strings.TrimSpace(line) != code || ctx.Err() != nil {
		fmt.Fprintln(stdout, "\nNothing was done.")
		return nil
	}
	hash := s.Hash()
	s, err = r.Approve(ctx, id, hash, "local:"+me.Username)
	if err != nil {
		return shownError(err)
	}
	switch s.Where {
	case change.Done:
		if s.Finding != "" {
			fmt.Fprintf(stdout, "Is the finding %s gone? %s.\n", s.Finding, s.Gone)
		}
		if err := r.CanTakeBack(s); err != nil {
			fmt.Fprintf(stdout, "Done. The relay can't undo it now: %s\n", shownError(err))
		} else {
			fmt.Fprintf(stdout, "Done. To take it back: besfort approve --back %s\n", s.ID)
		}
	case change.NotDone:
		return fmt.Errorf("not done. %s", s.Reason())
	case change.Different:
		why := "what this change touches looks different from both before and after. Look at the device. " + s.Reason()
		return errors.New(strings.TrimSpace(why))
	default:
		why := s.Reason()
		if why != "" {
			why += " "
		}
		return fmt.Errorf("not known yet: the change was sent and the device has not confirmed it. %sDon't ask for it again. Look at the device before you try again. In 6 minutes, besfort approve %s looks at the device", why, s.ID)
	}
	return nil
}

// showChange prints everything that the relay kept about a change.
func showChange(r *change.Relay, id string, stdout io.Writer) error {
	s, err := r.State(id)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s\nState: %s. %s\n", s.Text(), s.Where, s.Reason())
	if !s.At.IsZero() {
		fmt.Fprintf(stdout, "Approved by %q at %s\n", s.Approver, s.At.Format(time.RFC3339))
	}
	if s.Backup != "" {
		where := r.BackupFile(s.ID)
		if !s.Removed.IsZero() {
			where = "removed at " + s.Removed.Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "Backup: %s\nSHA-256 of the backup: %s\n", where, s.Backup)
	}
	if s.Gone != "" {
		fmt.Fprintf(stdout, "Is the finding %s gone? %s\n", s.Finding, s.Gone)
	}
	if s.InUse != "" {
		fmt.Fprintf(stdout, "Does the device do it, by its own counters? %s\n", s.InUse)
	}
	for i, e := range s.Exchanges {
		fmt.Fprintf(stdout, "\nSent %d: %s %s\n%s\nAnswer: HTTP %d\n%q\n", i+1, e.Method, e.Path, e.Sent, e.Status, e.Answer)
	}
	return nil
}

func listOpen(r *change.Relay, stdout io.Writer) error {
	open, err := r.Open()
	if err != nil {
		return err
	}
	if len(open) == 0 {
		fmt.Fprintln(stdout, "Nothing waits for an approval.")
	}
	for _, s := range open {
		fmt.Fprintf(stdout, "%s\n", s.Text())
	}
	return nil
}

// changer has two tools more for a connector. Neither changes anything on a device.
type changer struct{ relay *change.Relay }

type fortiChanger struct {
	*fortigate.Connector
	changer
}

type opnChanger struct {
	*opnsense.Connector
	changer
}

// Tools implements sdk.Connector.
func (c fortiChanger) Tools() []*sdk.Tool {
	return append(slices.Clone(c.Connector.Tools()), c.more()...)
}

// Tools implements sdk.Connector.
func (c opnChanger) Tools() []*sdk.Tool {
	return append(slices.Clone(c.Connector.Tools()), c.more()...)
}

// changeTools adds the tools for changes to a relay that runs as a service for a Besfort server. Without changes.json there are
// none. "besfort mcp" and the extension of Claude Desktop never have them: there the AI client can have the same rights as
// the relay.
func changeTools(ctx context.Context, cfgPath string, cfg *config.Config, log *audit.Log, logger *slog.Logger, connectors []sdk.Connector) ([]sdk.Connector, error) {
	r, err := loadChanges(ctx, cfgPath, cfg, log)
	if errors.Is(err, errOff) {
		return connectors, nil
	}
	if unread := unreadError(""); errors.As(err, &unread) {
		logger.Error("changes are off, and the relay only reads", "error", unread.Error())
		return connectors, nil
	}
	if err != nil {
		return nil, err
	}
	if err := r.Finish(ctx); err != nil {
		logger.Error("a change has no known end yet", "error", shownError(err).Error())
	}
	with := slices.Clone(connectors)
	for i, c := range with {
		switch c := c.(type) {
		case *fortigate.Connector:
			c.Proposes(possible(r))
			with[i] = fortiChanger{c, changer{r}}
		case *opnsense.Connector:
			c.Proposes(possible(r))
			with[i] = opnChanger{c, changer{r}}
		}
	}
	return with, nil
}

// possible says whether prepare_change takes this change. The device can still refuse it, or say that something is different by now.
func possible(r *change.Relay) checks.Possible {
	return func(ctx context.Context, c *checks.Change) bool {
		for _, one := range c.Steps {
			s := change.Step{Action: one.Action, Object: one.Object, ID: one.ID}
			for _, field := range slices.Sorted(maps.Keys(one.Fields)) {
				s.Values = append(s.Values, change.Value{Field: field, After: one.Fields[field]})
			}
			if !r.Possible(ctx, c.Device, s) {
				return false
			}
		}
		return len(c.Steps) != 0
	}
}

type prepareArgs struct {
	Device   string     `json:"device" jsonschema:"name of the device, as in list_devices"`
	Steps    []stepArgs `json:"steps,omitempty" jsonschema:"what to do, in this order. All of it is one change with one approval"`
	TakeBack string     `json:"take_back,omitempty" jsonschema:"number of a change that is done, to undo it. Then leave out steps"`
	Instead  string     `json:"instead_of,omitempty" jsonschema:"number of a change that still waits, when this is the corrected one. It takes that one's place"`
	Skip     string     `json:"skip,omitempty" jsonschema:"number of a change that still waits, to end it because the user doesn't want it any more. Then name only the device and this"`
	Finding  string     `json:"finding,omitempty" jsonschema:"id of the check, such as OPN-002, when this is to fix one of its findings on an OPNsense. The relay looks afterwards whether the finding is gone."`
}

type stepArgs struct {
	Action string               `json:"action" jsonschema:"add, edit, delete or move"`
	Object string               `json:"object" jsonschema:"what it is about, from change_options. Where that has any_setting, also a table of the FortiGate by its own name from list_settings, such as system/ntp. Such a step is a change of its own"`
	ID     string               `json:"id,omitempty" jsonschema:"the one to edit, delete or move. For a firewall rule: on a FortiGate its number (policy ID), on an OPNsense its id from list_firewall_rules, or its whole name when only one rule has it. For an entry of a table: its name or number from read_settings. Leave it out for a table that is a single page"`
	Name   string               `json:"name,omitempty" jsonschema:"only for add: the name of the new one. For a table: its name or number, the field that read_settings names in named_by"`
	Fields map[string]sdk.Words `json:"fields,omitempty" jsonschema:"for add and edit: each field from change_options with its whole new value. For a table: the FortiGate's own fields, as read_settings with describe names them, and each value as text. Leave out what stays"`
	Before string               `json:"right_before,omitempty" jsonschema:"for add and move: the id of the one that comes right after it. Without it, it goes to the end"`
}

// Unlisted are the six calls of the pages on the Besfort server where a person approves a change and makes a passkey for it.
// change_sign checks the signature of the person's passkey before anything begins.
func (c changer) Unlisted() []*sdk.Tool {
	sign := sdk.MustTool("change_sign", "Approve a change", "Starts a change that the person signed with their passkey.", sdk.Read, c.sign)
	sign.InputSchema.Properties["signed"].WriteOnly = true // a sign for the server not to keep it
	return []*sdk.Tool{
		sdk.MustTool("change_preview", "Show a change", "The change as the relay prepared it, for the page where the person approves it.", sdk.Read, c.preview),
		sign,
		sdk.MustTool("change_decline", "End a change that waits", "Ends a change that the person doesn't want. Nothing happens on the device.", sdk.Read, c.decline),
		sdk.MustTool("change_back", "Take a change back", "Prepares the change that undoes this one, for the page. Nothing happens on the device until the person approves that one.", sdk.Read, c.back),
		sdk.MustTool("approver_offer", "Offer a passkey", "Keeps the new passkey of the person for an hour, until an administrator adds it at the relay's own computer.", sdk.Read, c.offer),
		sdk.MustTool("approver_page", "Where to make a passkey", "The addresses of the pages from which approver_offer takes a new passkey now, the best one first.", sdk.Read, c.newPage),
	}
}

type offerArgs struct {
	App    string `json:"app" jsonschema:"address of the page in the browser where the passkey was made"`
	ID     string `json:"id" jsonschema:"ID of the passkey, in base64url"`
	Public string `json:"public" jsonschema:"public key of the passkey, in base64url"`
}

type offerAnswer struct {
	Code  string `json:"code"`
	Until string `json:"until"`
}

func (c changer) offer(ctx context.Context, in offerArgs) (any, error) {
	who, err := asker(ctx)
	if err != nil {
		return nil, err
	}
	o, err := c.relay.Offer(change.Offer{App: in.App, ID: in.ID, Public: in.Public, For: who})
	if err != nil {
		return nil, err
	}
	return offerAnswer{approverCode(o.App, o.For.ID, o.ID, o.Public), o.Until.Format(time.RFC3339)}, nil
}

// newPage says where the person makes a new passkey. It names addresses only, and nobody who has a passkey there.
func (c changer) newPage(ctx context.Context, _ struct{}) (any, error) {
	if who, err := asker(ctx); err != nil || who.ID == "" {
		return nil, errors.New("nobody says who asks, so the relay names no page")
	}
	return c.relay.Takes(), nil
}

type previewArgs struct {
	ID string `json:"id" jsonschema:"number of the change"`
}

type signArgs struct {
	ID     string         `json:"id" jsonschema:"number of the change"`
	Signed passkey.Signed `json:"signed" jsonschema:"what the browser gave back, each part in base64url"`
}

// page is what the page shows. Text is what the person reads, and SHA256 is of these bytes: that is what the passkey signs.
type page struct {
	changeAnswer
	Text   string `json:"text"`
	SHA256 string `json:"sha256"`
	// Here says that a passkey is not enough for this change.
	Here bool `json:"only_at_the_relay"`
	// Back says that change_back can prepare the way back, as far as the relay knows without the device, and that the person has a
	// passkey for it.
	Back bool `json:"can_go_back_here"`
	// On are the addresses where the passkeys of this person count for a change that waits. The person opens one of them to approve.
	On []string `json:"approve_on,omitempty"`
	// With are the passkeys behind these addresses, so that the page can ask the browser for the right one.
	With []signer `json:"approve_with,omitempty"`
	// Added is what the check that this build adds says about it.
	Added any `json:"added,omitempty"`
}

// signer is a passkey of the person who asks, and the only address where it counts.
type signer struct {
	Page string `json:"page"`
	ID   string `json:"id"` // in base64url
}

// own is a change whose page opens for the person who asks, and that person.
func (c changer) own(ctx context.Context, id string) (change.State, audit.Party, error) {
	who, err := asker(ctx)
	if err != nil {
		return change.State{}, who, err
	}
	s, err := c.relay.State(id)
	if err != nil || !c.relay.Shows(s.Preview, who.ID) {
		return change.State{}, who, errors.New("you have no change with this number")
	}
	sdk.Asks(ctx, s.Device)
	return s, who, ctx.Err()
}

func (c changer) pageOf(s change.State, who audit.Party) page {
	p := page{changeAnswer: c.answerFor(s), Text: s.Text(), SHA256: s.Hash(), Here: c.relay.Here(s.Preview), Back: len(c.relay.Pages(who.ID)) > 0 && c.relay.CanTakeBack(s) == nil}
	if s.Where == change.Prepared && !p.Here {
		p.On = c.relay.Pages(who.ID)
		for _, k := range c.relay.Counting(who.ID) {
			p.With = append(p.With, signer{k.Page, k.ID})
		}
	}
	p.Added = c.relay.Page(s)
	return p
}

func (c changer) back(ctx context.Context, in previewArgs) (any, error) {
	s, who, err := c.own(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	p, err := c.relay.TakeBack(ctx, s.ID, who)
	if err != nil {
		return nil, err
	}
	return c.pageOf(c.waiting(p), who), nil
}

// pageLook is how long a page waits for the devices. The server gives a page 15 seconds in all.
const pageLook = 6 * time.Second

func (c changer) preview(ctx context.Context, in previewArgs) (any, error) {
	s, who, err := c.own(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	look, stop := context.WithTimeout(ctx, pageLook)
	defer stop()
	if s, err = c.again(look, s); err != nil {
		return nil, err
	}
	return c.pageOf(s, who), nil
}

func (c changer) decline(ctx context.Context, in previewArgs) (any, error) {
	s, who, err := c.own(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	if err := c.relay.Decline(s.ID); err != nil {
		return nil, err
	}
	if s, err = c.relay.State(s.ID); err != nil {
		return nil, err
	}
	return c.pageOf(s, who), nil
}

func (c changer) sign(ctx context.Context, in signArgs) (any, error) {
	_, who, err := c.own(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	s, err := c.relay.Sign(ctx, in.ID, who.ID, in.Signed)
	if err != nil {
		return nil, err
	}
	return c.pageOf(s, who), nil
}

type changeArgs struct {
	Device string `json:"device,omitempty" jsonschema:"name of the device, as in list_devices. Without it, all devices"`
	Change string `json:"change,omitempty" jsonschema:"number of the change, from prepare_change. Without it, the list of the user's changes"`
}

// step is one step without what only the relay needs.
type step struct {
	Action string         `json:"action"`
	Object string         `json:"object"`
	ID     string         `json:"id,omitempty"`
	Name   string         `json:"name"`
	Values []change.Value `json:"values,omitempty"`
	Next   string         `json:"right_before,omitempty"`
}

type changeAnswer struct {
	Change  string `json:"change"`
	State   string `json:"state"`
	Why     string `json:"why,omitempty"`
	Device  string `json:"device"`
	Kind    string `json:"kind,omitempty"`
	Steps   []step `json:"steps"`
	Finding string `json:"finding,omitempty"`
	Gone    string `json:"finding_gone,omitempty"`
	InUse   string `json:"device_does_it,omitempty"` // by its own counters, minutes later
	Undone  string `json:"undone_by,omitempty"`
	Made    string `json:"prepared_at"`
	Until   string `json:"can_be_approved_until"`
	Next    string `json:"next"`
}

func (c changer) more() []*sdk.Tool {
	prepare := sdk.MustTool("prepare_change", "Prepare a change", "Writes down one change of a device, for a person to approve, such as a new firewall rule, another source, or a rule that goes off. It can also undo a change that is done. This changes nothing on the device. Only use it when the user asked for exactly this change. Several can wait at the same time. Does the user correct one that still waits, name it in instead_of. "+
		"A finding of review_firewall can have prepare_change: the exact values for this tool, for the one change that repairs it. When the user wants that, pass them on as they are, one finding at a time. When a finding has a question, ask the user first and guess nothing.", sdk.Read, c.prepare)
	prepare.WritesDown = true
	return []*sdk.Tool{
		sdk.MustTool("change_options", "What can be changed", "Says what prepare_change can do on a device: the objects, the actions, and each field with the values that it takes. Ask this first.", sdk.Read, c.options),
		prepare,
	}
}

// WorksFor implements mcpserver.Chooser: changes are possible only on the devices in changes.json.
func (c changer) WorksFor(tool, device string) bool {
	return tool != "prepare_change" && tool != "change_options" || c.relay.Devices[device] != nil
}

// Across implements mcpserver.Across: a person asks for all their changes, whatever device they are about.
func (c changer) Across() []*sdk.Tool {
	return []*sdk.Tool{sdk.MustTool("change_status", "What became of the changes", "Without a number: the changes that the user asked for, also in other chats. First those that wait for their approval, then what became of the others in the last 7 days. "+
		"Ask this first when the user asks about their changes. With a number: whether this change was approved and done. Only this answer counts, not what a page or a program said.", sdk.Read, c.status)}
}

type optionsArgs struct {
	Device string `json:"device" jsonschema:"name of the device, as in list_devices"`
}

type fieldOption struct {
	Field   string   `json:"field"`
	Takes   string   `json:"takes"`
	Of      []string `json:"of,omitempty"`
	Needed  bool     `json:"needed_for_a_new_one,omitempty"`
	OnlyNew bool     `json:"only_for_a_new_one,omitempty"`
	Note    string   `json:"note,omitempty"`
}

type objectOption struct {
	Object  string        `json:"object"`
	Actions []string      `json:"actions"`
	Fields  []fieldOption `json:"fields"`
}

func (c changer) options(ctx context.Context, in optionsArgs) (any, error) {
	d, err := c.device(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	all, table := []objectOption{}, d.Table()
	for _, name := range slices.Sorted(maps.Keys(table)) {
		one := objectOption{Object: name, Actions: table[name].Actions}
		for _, field := range slices.Sorted(maps.Keys(table[name].Fields)) {
			f := table[name].Fields[field]
			one.Fields = append(one.Fields, fieldOption{field, f.Is, f.Of, f.Needed, f.New, f.Note})
		}
		all = append(all, one)
	}
	answer := map[string]any{"device": in.Device, "objects": all}
	if _, ok := d.(change.Describer); ok && c.relay.Settings != nil && c.relay.Settings(in.Device) == nil {
		answer["any_setting"] = "object also takes the name of a table from list_settings, in exactly that spelling: add, edit or delete an entry, move one where the order counts, or edit a page. One entry for each change. read_settings with describe names the fields. What a new entry doesn't name gets the FortiGate's own default. An entry that is in use is not deleted. Some tables and fields are always refused, such as accounts, passwords, certificates, high availability, VPN tunnels and lists."
	}
	return answer, nil
}

// device is one that can be changed, when this AI client may read it.
func (c changer) device(ctx context.Context, name string) (change.Device, error) {
	d := c.relay.Devices[name]
	if d == nil {
		return nil, &nextcall.Error{
			Why:  "no change is allowed on this device. An administrator of the relay's computer can allow it in changes.json. How: " + docs + "change-rules.md",
			Call: nextcall.Call("list_devices", nil),
		}
	}
	if on := c.relay.On; on != nil {
		if err := on(name); err != nil {
			return nil, err
		}
	}
	sdk.Asks(ctx, name)
	return d, ctx.Err()
}

func (c changer) prepare(ctx context.Context, in prepareArgs) (any, error) {
	d, err := c.device(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	who, err := asker(ctx)
	if err != nil {
		return nil, err
	}
	if in.Skip != "" {
		return c.skip(in, who)
	}
	p, err := c.wish(ctx, d, in, who)
	if err != nil {
		return nil, err
	}
	return c.answerFor(c.waiting(p)), nil
}

// skip ends a change that waits, because the user says so.
func (c changer) skip(in prepareArgs, who audit.Party) (any, error) {
	if len(in.Steps) != 0 || in.Finding != "" || in.Instead != "" || in.TakeBack != "" {
		return nil, errors.New("to skip a change, name only the device and the change")
	}
	s, err := c.relay.State(in.Skip)
	if err != nil || s.For.ID != who.ID || s.Device != in.Device {
		return nil, errors.New("you have no change with this number")
	}
	if err := c.relay.Decline(s.ID); err != nil {
		return nil, err
	}
	if s, err = c.relay.State(s.ID); err != nil {
		return nil, err
	}
	return c.answerFor(s), nil
}

// aNumber is what a device gives a rule: a number, or an ID as on an OPNsense, where the one of a rule in the old form or of its own
// has no dashes. It is never taken for a name. Otherwise a change for rule 7, which is gone, would be one for the rule with the name 7.
var aNumber = regexp.MustCompile(`^([0-9]+|[0-9A-Fa-f]{32}|[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})$`)

// numberOf is the number or ID of the only rule with this name. From here on, the change has nothing but this number, so the
// person who approves reads which rule it is, and how that one is now.
func (c changer) numberOf(ctx context.Context, d change.Device, name string) (string, error) {
	refuse := func(why string, found ...string) (string, error) {
		return "", &nextcall.Error{Why: why, Call: nextcall.Call("list_firewall_rules", map[string]any{"device": d.Name()}), OnDevice: found}
	}
	if c.relay.Hides == nil || c.relay.Hides(d.Name()) { // the answer would say whether a guess is right
		return refuse("id takes only the number of a rule here, because a setting keeps names of this device in the relay")
	}
	all, err := d.RuleNames(ctx)
	if err != nil {
		return "", err
	}
	if clean, hidden := guard.Text(ctx, name); hidden != "" || clean != name {
		all = nil // the same for a name that the relay doesn't show
	}
	var named []change.RuleName
	var found []string
	for _, rule := range all {
		if rule.Name != name {
			continue
		}
		says := guard.Cut(rule.ID, 40) + " " + nextcall.Quote(rule.Name)
		if rule.Fixed { // it counts too: the person can mean just this one
			says += " (only on the device)"
		}
		named, found = append(named, rule), append(found, says)
	}
	switch {
	case len(named) == 0:
		return refuse("no rule has this name here. id takes the number or ID from list_firewall_rules")
	case len(named) > 1:
		return refuse(fmt.Sprintf("%d rules have this name, so name the right one by its number or ID in id", len(named)), found...)
	case named[0].Fixed:
		return refuse("the relay can't change the rule with this name. That only works on the device", found...)
	}
	return named[0].ID, nil
}

// known refuses a step with a word that the device's table doesn't have, and says which ones it has.
func known(device string, table change.Table, settings bool, one stepArgs) error {
	refuse := func(format string, args ...any) error {
		return &nextcall.Error{Why: fmt.Sprintf(format, args...), Call: nextcall.Call("change_options", map[string]any{"device": device})}
	}
	o, ok := table[one.Object]
	if !ok && settings && change.IsSetting(one.Object) { // the device says itself what it has
		if !slices.Contains([]string{change.Add, change.Edit, change.Delete, change.Move}, one.Action) {
			return refuse("the action has to be add, edit, delete or move")
		}
		return nil
	}
	if !ok {
		return refuse("object has to be one of these: %s", strings.Join(slices.Sorted(maps.Keys(table)), ", "))
	}
	if !slices.Contains(o.Actions, one.Action) {
		return refuse("the action for this object has to be one of these: %s", strings.Join(o.Actions, ", "))
	}
	for _, name := range slices.Sorted(maps.Keys(one.Fields)) {
		f, ok := o.Fields[name]
		if !ok {
			return refuse("fields has a field that a %s doesn't have. change_options names those that are there", one.Object)
		}
		if v := one.Fields[name]; f.Is == change.Choice && len(v) == 1 && !slices.Contains(f.Of, v[0]) {
			return refuse("%s takes one of these words: %s", name, strings.Join(f.Of, ", "))
		}
	}
	return nil
}

func (c changer) wish(ctx context.Context, d change.Device, in prepareArgs, who audit.Party) (change.Preview, error) {
	if in.TakeBack != "" {
		if len(in.Steps) != 0 || in.Finding != "" || in.Instead != "" {
			return change.Preview{}, errors.New("to undo a change, name only the device and the change")
		}
		s, err := c.relay.State(in.TakeBack)
		if err != nil || s.For.ID != who.ID || s.Device != in.Device {
			return change.Preview{}, errors.New("you have no change with this number")
		}
		return c.relay.TakeBack(ctx, s.ID, who)
	}
	w := change.Wish{Device: in.Device, Finding: in.Finding, Instead: in.Instead, For: who}
	for _, one := range in.Steps {
		_, settings := d.(change.Describer)
		if err := known(in.Device, d.Table(), settings, one); err != nil {
			return change.Preview{}, err
		}
		s := change.Step{Action: one.Action, Object: one.Object, ID: one.ID, Name: one.Name, Next: one.Before}
		if one.Name != "" && one.Action != change.Add {
			return change.Preview{}, errors.New("only a new object takes its name there. For another name, change the field name")
		}
		if one.Before != "" && one.Action != change.Add && one.Action != change.Move {
			return change.Preview{}, errors.New("only a new object and a move have a place")
		}
		if change.IsSetting(s.Object) && s.ID == "" && s.Action != change.Add {
			s.ID = s.Object // the only page of this table
		}
		if s.Object == change.RuleObject && s.Action != change.Add && s.ID != "" && !aNumber.MatchString(s.ID) {
			var err error
			if s.ID, err = c.numberOf(ctx, d, s.ID); err != nil {
				return change.Preview{}, err
			}
		}
		for _, field := range slices.Sorted(maps.Keys(one.Fields)) {
			s.Values = append(s.Values, change.Value{Field: field, After: one.Fields[field]})
		}
		w.Steps = append(w.Steps, s)
	}
	return c.relay.Prepare(ctx, w)
}

func (c changer) status(ctx context.Context, in changeArgs) (any, error) {
	who, err := asker(ctx)
	if err != nil {
		return nil, err
	}
	if in.Change == "" {
		return c.list(ctx, in.Device, who)
	}
	s, err := c.relay.State(in.Change)
	if err != nil || s.For.ID != who.ID || in.Device != "" && s.Device != in.Device {
		return nil, errors.New("you have no change with this number")
	}
	mcpserver.About(ctx, s.Device)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s, err = c.again(ctx, s); err != nil {
		return nil, err
	}
	return wholeChange{c.answerFor(s), s.Text()}, nil
}

// wholeChange is one change by its number. Text is what the person reads before the approval. The list leaves it out for a finished change.
type wholeChange struct {
	changeAnswer
	Text string `json:"text"`
}

// listed is one change in the list. One that waits has Text, what the person reads before the approval, and so has one of
// which nobody knows for sure how it ended: it says what to look for on the device. A finished one has only What.
type listed struct {
	Change string `json:"change"`
	Device string `json:"device"`
	State  string `json:"state"`
	Why    string `json:"why,omitempty"`
	Made   string `json:"prepared_at,omitempty"`
	Until  string `json:"can_be_approved_until,omitempty"`
	Signs  string `json:"has_to_sign,omitempty"` // only when the user alone is not enough
	Ended  string `json:"ended_at,omitempty"`
	Text   string `json:"text,omitempty"`
	What   string `json:"what,omitempty"`

	whole string // the text, while it is not known yet whether the answer has room for it
}

// listedOf is this change as it stands in the list.
func listedOf(s change.State) listed {
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	one := listed{Change: s.ID, Device: s.Device, State: s.Where, Why: s.Reason()}
	switch s.Where {
	case change.Prepared, change.Started, change.Different:
		one.Made, one.Text = at(s.Made), s.Text()
	default:
		one.What = what(s.Steps)
	}
	switch s.Where {
	case change.Prepared:
		one.Until = at(s.Until)
	case change.Started:
	default:
		one.Ended = at(s.End())
	}
	return one
}

// what names the first step of a change, and how many more there are.
func what(steps []change.Step) string {
	if len(steps) == 0 {
		return ""
	}
	s := steps[0]
	says := s.Action + " " + s.Object + " " + nextcall.Quote(cmp.Or(s.Name, s.ID))
	if len(steps) > 1 {
		says += fmt.Sprintf(" and %d more", len(steps)-1)
	}
	return says
}

type changeList struct {
	Waiting     []listed `json:"waiting"`
	WaitingLeft int      `json:"waiting_left_out,omitempty"`
	Others      []listed `json:"others"`
	Left        int      `json:"others_left_out,omitempty"`
	Next        string   `json:"next"`
}

const (
	mostListed = 20      // of those that don't wait any more
	aroundList = 1 << 10 // bytes for what stands around the changes in the list, mostly next
	besides    = 72      // bytes for the name of a field, and for a mark of the relay that is longer than the name it stands for
)

// room is how many bytes an answer still has.
type room int

// has takes the room for v, times over, when there is enough.
func (r *room) has(v any, times int) bool {
	raw, err := json.Marshal(v)
	size := room(times*len(raw) + besides)
	if err != nil || size > *r {
		return false
	}
	*r -= size
	return true
}

// addTexts gives the changes their text in place of the short form, from the first one on, until one doesn't fit any more.
func (r *room) addTexts(some []listed) {
	for i := range some {
		one := &some[i]
		if one.whole == "" {
			continue
		}
		if !r.has(one.whole, 2) { // twice, because the check of the answer can put something longer in place of a word
			return
		}
		one.Text, one.What = one.whole, ""
	}
}

func (c changer) list(ctx context.Context, device string, who audit.Party) (any, error) {
	shows := func(one string) bool { return (device == "" || one == device) && mcpserver.MayRead(ctx, one) }
	waiting, others, err := c.relay.Of(who.ID)
	open := map[string]bool{} // devices of which the list has a change without a known end
	for _, s := range others {
		if s.Where == change.Started && shows(s.Device) {
			open[s.Device] = true
		}
	}
	// A busy device isn't asked: the list comes without a new look at it.
	if err == nil && len(open) > 0 && c.relay.FinishOn(ctx, func(one string) bool { return open[one] && mcpserver.MayAsk(ctx, one) }) == nil {
		waiting, others, err = c.relay.Of(who.ID)
	}
	if err != nil {
		return nil, err
	}
	a := changeList{Waiting: []listed{}, Others: []listed{}, Next: "Nothing waits for an approval."}
	left := room(mcpserver.MostBytes(ctx) - aroundList)
	add := func(to *[]listed, leftOut *int, most int, some []change.State) {
		for _, s := range some {
			if !shows(s.Device) {
				continue
			}
			one := listedOf(s)
			one.whole, one.Text, one.What = one.Text, "", what(s.Steps)
			if s.Where == change.Prepared {
				one.Signs, _ = c.whoSigns(s)
			}
			if *leftOut > 0 || len(*to) == most || !left.has(one, 1) {
				*leftOut++
				continue
			}
			mcpserver.About(ctx, s.Device)
			*to = append(*to, one)
		}
	}
	// First each one in short, so that none is missing because of the text of another one.
	add(&a.Waiting, &a.WaitingLeft, len(waiting), waiting)
	add(&a.Others, &a.Left, mostListed, others)
	left.addTexts(a.Others) // of these, somebody has to look at the device
	left.addTexts(a.Waiting)
	if len(a.Waiting)+a.WaitingLeft != 0 {
		a.Next = "The user reads and approves each one that waits by themselves. Ask change_status with its number: next says where."
	}
	if slices.ContainsFunc(a.Waiting, func(one listed) bool { return one.Signs != "" }) {
		a.Next = "People read and approve each one that waits. has_to_sign says who still has to. Where it is missing, the user alone is enough. Ask change_status with its number: next says where, or why nobody can approve it now."
	}
	if slices.ContainsFunc(a.Others, func(one listed) bool { return one.whole == "" }) {
		a.Next += " A finished change stands here in short: change_status with its number also gives its text, its steps and when it was prepared."
	}
	if slices.ContainsFunc(slices.Concat(a.Waiting, a.Others), func(one listed) bool { return one.Text != one.whole }) {
		a.Next += " Not all texts fit into one answer. Where text is missing, change_status with the number gives it."
	}
	if a.WaitingLeft > 0 {
		a.Next += " More changes wait than fit into one answer: waiting_left_out says how many newer ones are missing here. Tell the user. change_status with a device lists only those of this device."
	}
	return a, ctx.Err()
}

// again looks at the device once more when nobody knows yet how the change ended, or whether the device does it. While the
// device is busy, the change stays as the relay knows it.
func (c changer) again(ctx context.Context, s change.State) (change.State, error) {
	if s.Where != change.Started && (s.Where != change.Done || s.InUse != "") {
		return s, nil
	}
	if c.relay.FinishOn(ctx, func(one string) bool { return one == s.Device && mcpserver.MayAsk(ctx, one) }) == nil {
		return c.relay.State(s.ID)
	}
	return s, nil
}

// asker is the person who asks, as the Besfort server names them.
func asker(ctx context.Context) (audit.Party, error) {
	if p := mcpserver.Person(ctx); p != nil {
		return *p, nil
	}
	return audit.Party{}, errors.New("nobody says who asks, so no change can be prepared")
}

// waiting is a change that was just prepared. The same one can wait already, and then somebody may have signed it.
func (c changer) waiting(p change.Preview) change.State {
	if s, err := c.relay.State(p.ID); err == nil {
		return s
	}
	return change.State{Preview: p, Where: change.Prepared}
}

// Whose signature a change that waits still needs, in the list.
const (
	signsNobody  = "nobody now"
	signsAdmin   = "an administrator at the relay's computer"
	signsBoth    = "the user and another person"
	signsAnother = "another person"
	signsUser    = "the user"
	signsAgain   = "one of the two again"
)

// whoSigns is empty when the approval of the user alone is enough. The error says why nobody can approve it now.
func (c changer) whoSigns(s change.State) (string, error) {
	asker, another, err := c.relay.Missing(s)
	switch {
	case err != nil:
		return signsNobody, err
	case c.relay.Added == nil || c.relay.Added.Missing == nil:
		return "", nil
	case c.relay.Here(s.Preview) || len(c.relay.Pages(s.For.ID)) == 0:
		return signsAdmin, nil
	case asker && another:
		return signsBoth, nil
	case another:
		return signsAnother, nil
	case asker:
		return signsUser, nil
	}
	return signsAgain, nil
}

// nextFor says what has to happen with a change that waits.
func (c changer) nextFor(s change.State) string {
	const dont, then = " You can't do this for them.", " Then ask change_status."
	app, pages := c.relay.Who().App, c.relay.Pages(s.For.ID)
	link, on := app+"/changes/"+s.ID, ""
	if !slices.Contains(pages, app) {
		on = " on " + strings.Join(pages, " or ")
	}
	who, err := c.whoSigns(s)
	switch who {
	case signsNobody:
		return "Nothing is changed yet, and nobody can approve it now: " + err.Error() + ". Ask the user first whether they still want it. If so, end this one with skip, and prepare it again."
	case signsBoth:
		return "Nothing is changed yet. Two people have to sign it in Besfort, in any order: the user who asked for it, and another person who has a passkey at this relay. " + link + " Give the user this link. It is the same for both. Each of them reads it there and signs it with their own passkey, the user" + cmp.Or(on, " there") + "." + dont + then
	case signsAnother:
		return "Nothing is changed yet. The user who asked for it signed it already, so don't send them to sign again. Now another person has to sign it, one who has a passkey of their own at this relay: " + link + " This person reads it there and signs it." + dont + then
	case signsUser:
		return "Nothing is changed yet. Another person signed it already. Now the user who asked for it has to sign it: " + link + " Give them this link. They read it there and sign it with their passkey" + on + "." + dont + then
	case signsAgain:
		return "Nothing is changed yet. Two people signed it, and it did not start, for example because another change of this device had no end yet. Now one of the two signs it once more: " + link + dont + then
	}
	if c.relay.Here(s.Preview) || len(pages) == 0 {
		return "Nothing is changed yet. Tell the user that an administrator of the computer of the relay has to read and approve it there, in a terminal: besfort approve " + s.ID + "." + dont + then
	}
	return "Nothing is changed yet. It is waiting for the user in Besfort: " + link + " Give them this link. They read it there and approve it with their passkey" + on + "." + dont + then
}

func (c changer) answerFor(s change.State) changeAnswer {
	a := changeAnswer{Change: s.ID, State: s.Where, Why: s.Reason(), Device: s.Device, Kind: s.Kind, Finding: s.Finding, Gone: s.Gone, InUse: s.InUse, Undone: s.UndoneBy, Made: s.Made.UTC().Format(time.RFC3339), Until: s.Until.UTC().Format(time.RFC3339)}
	for i, one := range s.Steps {
		id := one.ID
		if i < len(s.Got) {
			id = cmp.Or(s.Got[i].ID, id)
		}
		a.Steps = append(a.Steps, step{one.Action, one.Object, id, one.Name, one.Values, one.Next})
	}
	switch s.Where {
	case change.Prepared:
		a.Next = c.nextFor(s)
	case change.Started:
		a.Next = "It was approved, and nobody knows yet whether the device did it. Don't prepare it again. Ask change_status in 6 minutes. Tell the user to look at the device before anybody tries it again."
	case change.Done:
		a.Next = "The change is done. The relay read it again after the change. "
		if err := c.relay.CanTakeBack(s); err != nil {
			a.Next += "The relay can't undo it now: " + err.Error()
		} else {
			a.Next += "To undo it: prepare_change with take_back " + s.ID
		}
	case change.TakenBack:
		a.Next = "This change was done, and a later change took it back."
	case change.Different:
		a.Next = "The device is not for sure as before, and not for sure as approved. Tell the user to look at the device."
	default:
		a.Next = "Nothing was changed. If the user still wants it, prepare it again."
	}
	return a
}
