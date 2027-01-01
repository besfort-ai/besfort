// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/internal/secrets"
	"github.com/besfort-ai/besfort/pkg/link"
)

// openStores is where the relay keeps its secrets. Tests replace it.
var openStores = secrets.NewResolver

// readConnection reads server.json. Tests replace it.
var readConnection = secrets.ReadFile

// serviceOnly has a text when the person who asks can't see the relay's service. Tests replace it.
var serviceOnly = secrets.ServiceOnly

// ordinaryUser says whether somebody else than root runs this program. Tests replace it.
var ordinaryUser = func() bool { return os.Getuid() != 0 }

// onlyRoot reports whether err is there because only root may look into the place for keys on Linux.
func onlyRoot(backend string, err error) bool {
	return backend == "systemd" && ordinaryUser() && errors.Is(err, os.ErrPermission)
}

// errStay means that starting again does not help: somebody has to do something first.
// A service that sees its exit code does not start again.
type errStay struct{ error }

func (e errStay) Unwrap() error { return e.error }

var errNotConnected = errors.New("this relay is not connected to a server: get a code there and run besfort connect")

// connection is what the relay remembers about its server. The key is not in it, only
// the reference to it.
type connection struct {
	Server string `json:"server"`
	CA     string `json:"ca,omitempty"` // certificates of its own authority in PEM form
	Relay  string `json:"relay"`
	Name   string `json:"name"`
	Key    string `json:"key"`
	// CAFile comes from an older relay, which kept only the path of the authority's file.
	CAFile string `json:"ca_file,omitempty"`
}

func connectionPath(cfgPath string) string {
	return filepath.Join(filepath.Dir(cfgPath), "server.json")
}

func loadConnection(cfgPath string) (c connection, err error) {
	b, err := readConnection(connectionPath(cfgPath))
	if errors.Is(err, os.ErrNotExist) {
		return c, notConnected(cfgPath)
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", connectionPath(cfgPath), err)
	}
	return c, nil
}

// notConnected is errNotConnected for the person who asks, who can't see every relay on this computer.
func notConnected(cfgPath string) error {
	if note := secrets.ServiceOnly(); note != "" {
		return fmt.Errorf("%w. %s", errNotConnected, note)
	}
	if runtime.GOOS != "windows" && ordinaryUser() && cfgPath == config.DefaultPath() {
		return fmt.Errorf("%w. A relay that was set up as root shows only for root", errNotConnected)
	}
	return errNotConnected
}

// asRoot adds what to do when somebody else than root may not look into the folder of the config.
func asRoot(err error) error {
	if runtime.GOOS != "windows" && ordinaryUser() && errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w. If the relay was set up as root, run this command as root too, for example with sudo", err)
	}
	return err
}

// authority reads the certificates of a PEM file. The relay keeps them itself, because whoever can
// change the file later could pretend to be the server. A private key in the file stays there.
func authority(file string) (string, error) {
	rest, err := secrets.ReadFile(file)
	if errors.Is(err, secrets.ErrForeign) {
		return "", fmt.Errorf("%s: %w, so the relay does not use it. Check what is in it. Then copy it under a new name into a folder in your own profile, and pass the copy", file, secrets.ErrForeign)
	}
	if err != nil {
		return "", err
	}
	var certs []byte
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if _, err := x509.ParseCertificate(block.Bytes); err == nil && block.Type == "CERTIFICATE" {
			certs = append(certs, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})...)
		}
	}
	if certs == nil {
		return "", fmt.Errorf("%s holds no certificate in PEM form", file)
	}
	return string(certs), nil
}

func (c connection) network() (n link.Network, err error) {
	if c.CA == "" {
		if c.CAFile != "" { // the file may be another one by now
			return n, errors.New("an older version of the relay connected this computer and kept no copy of the server's certificate authority: run besfort disconnect and connect it with a new code and --ca-file")
		}
		return n, nil
	}
	n.RootCAs = x509.NewCertPool()
	if !n.RootCAs.AppendCertsFromPEM([]byte(c.CA)) {
		return n, errors.New("the certificate authority of the server is damaged in server.json: run besfort disconnect and connect it with a new code")
	}
	return n, nil
}

// explain adds the next step to a problem that comes from the kept copy of the authority. Without it
// people look at the server, where everything is fine.
func (c connection) explain(problem error) string {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	if c.CA != "" && (errors.As(problem, &unknown) || errors.As(problem, &invalid) && c.keeps(invalid.Cert)) {
		return problem.Error() + ". The relay checks this with its own copy of the server's certificate authority, made when it was connected. If the authority is a new one now, run besfort disconnect and connect it with a new code and --ca-file"
	}
	return problem.Error()
}

func (c connection) keeps(cert *x509.Certificate) bool {
	return cert != nil && strings.Contains(c.CA, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})))
}

// replaceFile leaves either the old or the new content, also when the power goes.
func replaceFile(path string, content any) error {
	b, err := json.MarshalIndent(content, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // gone after the rename
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Chmod(0o640), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ownStore is the place for keys that each system brings along.
var ownStore = map[string]string{"darwin": "keychain", "windows": "dpapi", "linux": "systemd"}

// keyStore is the place for a key that the relay makes itself.
func keyStore(backend string) (secrets.Keeper, error) {
	s, _ := openStores().Store(backend)
	store, ok := s.(secrets.Keeper)
	if !ok {
		return nil, fmt.Errorf("there is no safe place for the relay's key on %s", runtime.GOOS)
	}
	return store, nil
}

func cmdConnect(ctx context.Context, cfgPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	host, _ := os.Hostname()
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", host, "what people see on the server")
	caFile := fs.String("ca-file", "", "PEM file with your own certificate authority, if the server's certificate comes from one")
	inFile := fs.Bool("key-in-file", false, "for a container: keep the relay's own key as a file in "+secrets.FileFolder()+", which nothing encrypts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 && fs.NArg() != 2 {
		return errors.New("usage: besfort connect [--name NAME] [--ca-file FILE] [--key-in-file] https://SERVER [CODE]")
	}
	if old, err := loadConnection(cfgPath); err == nil {
		return fmt.Errorf("this relay is already connected to %s: run besfort disconnect first", old.Server)
	} else if !errors.Is(err, errNotConnected) {
		return fmt.Errorf("the code was not used: %w", asRoot(err))
	}
	// The code works once. So find out before whether besfort run could start with this config. The
	// keys of the devices stay out of it: on Linux only the service can read them.
	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the code was not used, because there is no config at %s yet: run besfort init, enter your devices, then run this command again", cfgPath)
	}
	if err := checkConfig(cfgPath); err != nil {
		return fmt.Errorf("the code was not used: %w", err)
	}
	address, err := link.Address(fs.Arg(0))
	if err != nil {
		return err
	}
	c := connection{Server: address, Name: *name}
	if *caFile != "" {
		if c.CA, err = authority(*caFile); err != nil {
			return err
		}
	}
	network, err := c.network()
	if err != nil {
		return err
	}
	backend := ownStore[runtime.GOOS]
	if *inFile {
		backend = "file"
	}
	store, err := keyStore(backend)
	if err != nil {
		return err
	}
	// A name that is taken belongs to a relay with another config, or to a device.
	key := secrets.RelayKey
	if taken, err := store.Has(ctx, key); onlyRoot(backend, err) {
		return errors.New("the code was not used, because on Linux only root can keep the relay's key. Run this command as root, for example with sudo. The code is still good, as long as its time isn't over. In a container, use the option --key-in-file instead")
	} else if err != nil {
		return fmt.Errorf("the code was not used, because the place for the relay's key cannot be read: %w", err)
	} else if taken {
		key += "-" + strings.ToLower(rand.Text())
	}
	c.Key = backend + ":" + key
	// Can both places be written?
	if err := secrets.MakeFolder(filepath.Dir(cfgPath)); err != nil {
		return err
	}
	probe := connectionPath(cfgPath) + ".new"
	if err := errors.Join(replaceFile(probe, c), os.Remove(probe), store.Set(ctx, key, "empty"), store.Delete(ctx, key)); err != nil {
		if backend == "systemd" && ordinaryUser() {
			err = fmt.Errorf("%w. In a container, use the option --key-in-file", err)
		}
		return fmt.Errorf("the code was not used, because this computer cannot keep the connection: %w", err)
	}

	code := fs.Arg(1)
	if fs.NArg() == 1 {
		if code, err = readSecret(ctx, `Code from the page "Relay"`, stdin, stderr); errors.Is(err, errNoAnswer) {
			return err
		} else if err != nil {
			return fmt.Errorf("the code cannot be read: %w", err)
		} else if code == "" {
			return errors.New("there was no code, so this relay is not connected. Run this command again and paste the code when it asks")
		}
	}
	relay, private, err := link.Enroll(ctx, address, network, code, *name)
	if err != nil {
		return err
	}
	c.Relay = relay
	if err := store.Set(ctx, key, base64.StdEncoding.EncodeToString(private.Seed())); err != nil {
		return fmt.Errorf("the relay's key could not be kept, so get a new code: %w", err)
	}
	if err := replaceFile(connectionPath(cfgPath), c); err != nil {
		return errors.Join(fmt.Errorf("the connection could not be kept, so get a new code: %w", err), store.Delete(ctx, key))
	}
	fmt.Fprintf(stdout, "This relay is now known to %s as %q.\n", address, *name)
	if backend == "systemd" && key != secrets.RelayKey {
		fmt.Fprintf(stdout, "Its service needs the line LoadCredentialEncrypted=%s, because %s is taken.\n", key, secrets.RelayKey)
	}
	fmt.Fprintln(stdout, nextStep(backend, cfgPath, key))
	if *inFile {
		fmt.Fprintf(stdout, "Its key is in the file %s, and nothing encrypts it. Give nobody else access to this file or to a backup of it. From now on the relay only reads there, so mount the folder read-only.\n", filepath.Join(secrets.FileFolder(), key))
	}
	return nil
}

func cmdDisconnect(ctx context.Context, cfgPath string, stdout io.Writer) error {
	c, err := loadConnection(cfgPath)
	if err != nil {
		return asRoot(err)
	}
	backend, key, err := secrets.Parse(c.Key)
	if err != nil {
		return err
	}
	// The key goes first: without it nothing can connect any more. Somebody may have copied server.json
	// from a computer with another system. Then there is no such place here, and nothing to delete.
	about := "The relay's key is deleted, and a running relay stops within seconds.\nDisconnect it on the page \"Relay\" of the server too."
	if store, err := keyStore(backend); err != nil {
		about = "Its key is kept in " + backend + ", which this system doesn't have, so it is on another computer. The relay there keeps working. Disconnect it there, and on the page \"Relay\" of the server, only if you no longer need it."
	} else {
		there, err := store.Has(ctx, key)
		if err := store.Delete(ctx, key); onlyRoot(backend, err) {
			return errors.New("this relay is still connected, because on Linux only root can delete its key. Run this command as root, for example with sudo")
		} else if err != nil {
			return fmt.Errorf("the relay's key is still there: %w", err)
		}
		switch {
		case there || err != nil:
		case backend == "file":
			about = "But there was no key " + key + " in the folder " + secrets.FileFolder() + ". Is it in another folder? Then delete that file, because it still works.\nDisconnect it on the page \"Relay\" of the server too: then no copy of its key works any more."
		default:
			about = "But there was no key " + key + " in " + backend + " here.\nDisconnect it on the page \"Relay\" of the server too: then no copy of its key works any more."
		}
	}
	if err := os.Remove(connectionPath(cfgPath)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Disconnected from %s. %s\n", c.Server, about)
	return nil
}

// state is what a running relay writes down for besfort status.
type state struct {
	Connected bool      `json:"connected"`
	Since     time.Time `json:"since"`
	Problem   string    `json:"problem,omitempty"`
	Written   time.Time `json:"written"`
	Changes   bool      `json:"changes,omitempty"` // they are on, and the relay looks at changes.json by itself
}

// A running relay writes its state this often. After three times without news it counts as stopped.
var beat = 5 * time.Second

// statePath is a file of its own for every relay, because two can share an audit file. The
// server chose the relay's id, so the id itself is no part of a file name. On Windows it is in the
// relay's own folder, which nobody else can change, wherever the audit file is.
func statePath(cfg *config.Config, relay string) string {
	dir := filepath.Dir(cfg.AuditFile)
	if runtime.GOOS == "windows" {
		dir = filepath.Dir(config.DefaultPath())
	}
	sum := sha256.Sum256([]byte(relay))
	return filepath.Join(dir, fmt.Sprintf("status-%x.json", sum[:8]))
}

func cmdStatus(cfgPath string, stdout io.Writer) error {
	c, err := loadConnection(cfgPath)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	// Without the relay's id: people post this text when they ask for help.
	fmt.Fprintf(stdout, "Server: %s\nRelay:  %q\n", c.Server, c.Name)
	s, err := readState(cfg, c)
	if err != nil {
		return err
	}
	if !s.Connected {
		return fmt.Errorf("not connected since %s, trying again: %q", s.Since.Local().Format(time.DateTime), s.Problem)
	}
	// A relay that just crashed can't take this back, so the age of the news stands beside it.
	fmt.Fprintf(stdout, "Connected since %s. Last sign of the relay: %d s ago.\n", s.Since.Local().Format(time.DateTime), int(time.Since(s.Written).Abs().Seconds()))
	return nil
}

// readState returns what a running relay wrote down last. An error says why there is nothing.
func readState(cfg *config.Config, c connection) (s state, err error) {
	b, err := os.ReadFile(statePath(cfg, c.Relay))
	// Windows gives nobody a file that is just being replaced.
	for tries := 0; runtime.GOOS == "windows" && err != nil && !errors.Is(err, os.ErrNotExist) && tries < 20; tries++ {
		time.Sleep(50 * time.Millisecond)
		b, err = os.ReadFile(statePath(cfg, c.Relay))
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return s, err
	}
	// The file is replaced in one step, so a broken one means the same as none.
	if err != nil || json.Unmarshal(b, &s) != nil || time.Since(s.Written).Abs() > 3*beat {
		if note := serviceOnly(); note != "" {
			return s, errors.New(note)
		}
		return s, errors.New("the relay is not running: start it with besfort run, or start its service")
	}
	return s, nil
}

// logPath is the file for "besfort run --log". It is always in the relay's own folder, which on
// Windows nobody else can change. Tests replace it.
var logPath = func() string { return filepath.Join(filepath.Dir(config.DefaultPath()), "relay.log") }

// withLog hands do a log file for its messages. Why it ended stands there too.
func withLog(path string, stderr io.Writer, do func(messages io.Writer) error) error {
	f, err := openLog(path)
	if err != nil {
		return fmt.Errorf("the relay's log: %w", err)
	}
	defer f.Close()
	messages := newPlainWriter(f)
	log.SetOutput(quietLog{messages})
	defer log.SetOutput(quietLog{stderr})
	err = do(messages)
	switch log := slog.New(slog.NewJSONHandler(messages, nil)); {
	case err == nil:
		log.Info("the relay was stopped")
	case errors.Is(err, errDisconnected):
		log.Info("the relay ended", "why", err.Error())
	default:
		log.Error("the relay ended", "error", err.Error())
	}
	return err
}

// errDisconnected ends a relay whose connection somebody took away on this computer.
var errDisconnected = errors.New("this relay was disconnected or connected anew on this computer")

// maxLog is the size at which the next start begins a new log file.
const maxLog = 10 << 20

// cmdRun is keepConnected, with its messages in a file if somebody asks for that.
func cmdRun(ctx context.Context, cfgPath string, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	toFile := fs.Bool("log", false, "write the messages to "+logPath())
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("usage: besfort run [--log]")
	}
	if !*toFile {
		return keepConnected(ctx, cfgPath, stderr)
	}
	return withLog(logPath(), stderr, func(messages io.Writer) error { return keepConnected(ctx, cfgPath, messages) })
}

// openLog opens the log file. A long one is kept once, under another name. When that isn't possible,
// for example because another program reads it on Windows, it gets longer: the relay has to start.
func openLog(path string) (*os.File, error) {
	if err := secrets.MakeFolder(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil && info.Size() > maxLog {
		_ = os.Rename(path, path+".old")
	}
	return secrets.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

// findingKey is the secret behind the fingerprints of findings. It comes from the relay's own key, so
// that there is no second secret to store. A relay that is connected anew has another one.
func findingKey(own []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, own, nil, "besfort fingerprints of findings", sha256.Size)
}

// keepConnected keeps the relay connected until it is stopped, disconnected or refused for good.
func keepConnected(ctx context.Context, cfgPath string, stderr io.Writer) error {
	c, err := loadConnection(cfgPath)
	if err != nil {
		return errStay{err}
	}
	before, err := os.ReadFile(connectionPath(cfgPath))
	if err != nil {
		return err
	}
	cfg, loaded, err := loadDevices(ctx, cfgPath)
	if err != nil {
		return err
	}
	seed, err := openStores().Resolve(ctx, c.Key)
	if err != nil {
		return fmt.Errorf("the relay's own key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(seed)
	if err != nil || len(raw) != ed25519.SeedSize {
		return errStay{errors.New("the relay's own key is damaged: run besfort disconnect and connect it with a new code")}
	}
	network, err := c.network()
	if err != nil {
		return errStay{err}
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	if err := loaded.serve(cfg, logger); err != nil {
		return err
	}
	log, err := audit.OpenContext(ctx, cfg.AuditFile)
	if errors.Is(err, context.Canceled) {
		return nil // stopped while it read a long file
	}
	if err != nil {
		return err
	}
	defer log.Close() // after Connect has returned, so that stopped calls still get their line
	findings, err := findingKey(raw)
	if err != nil {
		return err
	}
	connectors, err := changeTools(ctx, cfgPath, cfg, log, logger, loaded.all())
	if err != nil {
		return err
	}
	tools, err := mcpserver.NewTools(mcpserver.Options{
		Version: version, Audit: log, MaxResultBytes: cfg.MaxResultBytes(), CallsPerMinute: cfg.CallsPerMinute, Logger: logger, FindingKey: findings,
	}, connectors...)
	if err != nil {
		return err
	}
	defer tools.Flush() // before the audit log is closed
	offered, err := tools.Link()
	if err != nil {
		return err
	}

	path := statePath(cfg, c.Relay)
	if err := secrets.MakeFolder(filepath.Dir(path)); err != nil {
		return err
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	changes := make(chan error)
	relay := link.Relay{
		Server: c.Server, Network: network, ID: c.Relay, Key: ed25519.NewKeyFromSeed(raw), Version: version,
		Tools: offered, Run: tools.RunLink, Limits: true, Refused: tools.RefusedLink, Devices: tools.Devices, Log: logger,
		Changed: func(problem error) {
			select {
			case changes <- problem:
			case <-ctx.Done():
			}
		},
	}
	logger.Info("besfort started", "version", version, "server", c.Server)
	done := make(chan error, 1)
	go func() { done <- relay.Connect(ctx) }()

	now := state{Since: time.Now(), Problem: "still connecting", Changes: withChanges(connectors)}
	defer os.Remove(path) // an old one counts as stopped anyway
	tick := time.NewTicker(beat)
	defer tick.Stop()
	for {
		now.Written = time.Now()
		if err := replaceFile(path, now); err != nil {
			logger.Warn("besfort status cannot see this relay", "err", err)
		}
		select {
		case problem := <-changes:
			if (problem == nil) != now.Connected {
				now.Connected, now.Since = problem == nil, time.Now()
			}
			now.Problem = ""
			if problem != nil {
				now.Problem = c.explain(problem)
			}
		case <-tick.C:
			if after, err := os.ReadFile(connectionPath(cfgPath)); err != nil || !bytes.Equal(before, after) {
				stop(errDisconnected)
			}
		case err := <-done:
			if ctx.Err() == nil {
				return errStay{err} // Connect only gives up when trying again cannot help
			}
			if cause := context.Cause(ctx); !errors.Is(cause, context.Canceled) {
				return cause
			}
			return nil
		}
	}
}
