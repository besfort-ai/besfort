// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/directory"
	"github.com/besfort-ai/besfort/mock/entra"
	"github.com/besfort-ai/besfort/mock/opnsense"
	"github.com/besfort-ai/besfort/mock/unifi"
	"github.com/besfort-ai/besfort/mock/veeam"
)

func init() { watch = watchConnections }

const cannotWatch = 75

// follow also takes in every program that the relay starts.
const follow = unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACEVFORK | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_EXITKILL

// watchConnections runs this test program once more, as the relay, and writes every address to path
// that it connects to, sends to, or opens a port on. It sees what the program asks the system for, so also what
// a library does without telling anybody.
func watchConnections(path string) int {
	runtime.LockOSThread() // the system lets only this thread look
	env := slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "BESFORT_TEST_WATCH=") })
	p, err := os.StartProcess(os.Args[0], os.Args, &os.ProcAttr{Env: env, Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}, Sys: &syscall.SysProcAttr{Ptrace: true}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "watch:", err)
		return cannotWatch
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	var status unix.WaitStatus
	if _, err := unix.Wait4(p.Pid, &status, 0, nil); err != nil {
		panic(err)
	}
	if err := unix.PtraceSetOptions(p.Pid, follow); err != nil {
		panic(err)
	}
	inside := map[int]bool{} // threads that are in a call to the system
	for thread, signal := p.Pid, 0; ; {
		if err := unix.PtraceSyscall(thread, signal); err != nil && !errors.Is(err, unix.ESRCH) {
			panic(err)
		}
		for {
			if thread, err = unix.Wait4(-1, &status, unix.WALL, nil); !errors.Is(err, unix.EINTR) {
				break
			}
		}
		if err != nil {
			panic(err)
		}
		signal = 0
		switch {
		case status.Exited() || status.Signaled():
			delete(inside, thread) // the system can give the number again
			if thread == p.Pid {
				if goesOn() {
					fmt.Fprintln(out, "a program that goes on")
				}
				return status.ExitStatus()
			}
			continue
		case status.StopSignal() == unix.SIGTRAP|0x80:
			if inside[thread] = !inside[thread]; inside[thread] {
				if where := opens(thread); where != "" {
					fmt.Fprintln(out, where)
				}
			}
		case status.StopSignal() == unix.SIGTRAP || status.StopSignal() == unix.SIGSTOP: // a new thread or program
		default:
			signal = int(status.StopSignal())
		}
	}
}

// goesOn reports whether a program that the relay started is still there after it. Nobody would see what that one does.
func goesOn() bool {
	for {
		var status unix.WaitStatus
		_, err := unix.Wait4(-1, &status, unix.WALL|unix.WNOHANG, nil)
		switch {
		case errors.Is(err, unix.EINTR):
		case err != nil: // nobody is left
			return false
		case !status.Exited() && !status.Signaled(): // it runs, or has just stopped for the watcher
			return true
		}
	}
}

// opens reads the address out of a call that a thread is just making.
func opens(thread int) string {
	var r unix.PtraceRegs
	if err := unix.PtraceGetRegs(thread, &r); err != nil {
		return ""
	}
	// Besides those of today's programs there are the calls of 32-bit programs, with other numbers. Any program can make them.
	info := make([]byte, 64)
	_, _, failed := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GET_SYSCALL_INFO, uintptr(thread), uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0)
	if errors.Is(failed, unix.ESRCH) { // the program has just ended, and this call with it
		return ""
	}
	if kind := binary.LittleEndian.Uint32(info[4:]); failed != 0 || kind != unix.AUDIT_ARCH_X86_64 {
		return fmt.Sprintf("a call of kind %x that nobody can read (%d)", kind, failed)
	}
	var what string
	var at uint64
	switch r.Orig_rax {
	case unix.SYS_IO_URING_SETUP: // a second way for every call, past this function
		return "io_uring"
	case unix.SYS_CLONE:
		if r.Rdi&unix.CLONE_UNTRACED != 0 {
			return "a program that nobody can watch"
		}
		return ""
	case unix.SYS_CLONE3:
		flags := make([]byte, 8)
		if _, err := unix.PtracePeekData(thread, uintptr(r.Rdi), flags); err != nil || binary.LittleEndian.Uint64(flags)&unix.CLONE_UNTRACED != 0 {
			return "a program that nobody can watch"
		}
		return ""
	case unix.SYS_CONNECT:
		what, at = "connect", r.Rsi
	case unix.SYS_SENDTO:
		what, at = "send", r.R8
	case unix.SYS_SENDMSG:
		b := make([]byte, 8) // the message begins with the place of its address
		if _, err := unix.PtracePeekData(thread, uintptr(r.Rsi), b); err != nil {
			return "send ?"
		}
		what, at = "send", binary.LittleEndian.Uint64(b)
	case unix.SYS_SENDMMSG:
		return "send many"
	case unix.SYS_LISTEN:
		return "listen"
	case unix.SYS_BIND: // all that an open UDP port needs
		what, at = "open", r.Rsi
	}
	if at == 0 { // on a connection that is open already
		return ""
	}
	b := make([]byte, 28)
	if n, _ := unix.PtracePeekData(thread, uintptr(at), b); n < 16 {
		return what + " ?"
	}
	port := binary.BigEndian.Uint16(b[2:])
	switch family := binary.LittleEndian.Uint16(b); family {
	case unix.AF_INET:
		return fmt.Sprintf("%s %s", what, netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port))
	case unix.AF_INET6:
		return fmt.Sprintf("%s %s", what, netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])), port))
	default:
		return fmt.Sprintf("%s in the computer, kind %d", what, family)
	}
}

// watched is the command of a relay that writes down its connections, and what it wrote.
func watched(t *testing.T, args ...string) (*exec.Cmd, func() []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "connections")
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1", "BESFORT_TEST_WATCH="+path)
	return cmd, func() []string {
		t.Helper()
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == cannotWatch {
			if os.Getenv("GITHUB_ACTIONS") != "" {
				t.Fatal("nobody can watch a program here, and a skipped test wouldn't be noticed")
			}
			t.Skip("this system lets nobody watch a program")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		found := strings.Split(strings.TrimSpace(string(b)), "\n")
		slices.Sort(found)
		return slices.DeleteFunc(slices.Compact(found), func(s string) bool { return s == "" })
	}
}

func hostOf(t *testing.T, address string) string {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// addDomain puts a simulated domain into the config, and returns the address of its controller.
func addDomain(t *testing.T, cfg string) string {
	t.Helper()
	web := httptest.NewUnstartedServer(http.NotFoundHandler())
	web.StartTLS() // only for its certificate
	t.Cleanup(web.Close)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	t.Setenv("BESFORT_AD", "made-up")
	go directory.Serve(l, directory.New("made-up", time.Now(), 30))
	sum := sha256.Sum256(web.Certificate().Raw)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b = fmt.Appendf(b[:len(b)-1], `,"active_directory":[{"name":"office","url":"ldaps://%s","user":%q,"credential":"env:BESFORT_AD","pin_sha256":%q}]}`,
		l.Addr(), directory.User, devicetls.FormatPin(sum[:]))
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return l.Addr().String()
}

// addOPNsense adds a simulated OPNsense firewall to the config, and gives its address.
func addOPNsense(t *testing.T, cfg string) string {
	t.Helper()
	const secret = "right-7Hs2kW9c"
	srv := httptest.NewTLSServer(opnsense.New(secret, 0))
	t.Cleanup(srv.Close)
	t.Setenv("BESFORT_OPN", secret)
	pin := sha256.Sum256(srv.Certificate().Raw)
	edit(t, cfg, "]}", fmt.Sprintf(`],"opnsense":[{"name":"edge","url":%q,"user":%q,"credential":"env:BESFORT_OPN","pin_sha256":%q}]}`, srv.URL, opnsense.Key, devicetls.FormatPin(pin[:])))
	return srv.Listener.Addr().String()
}

// addVeeam adds a simulated backup server to the config, and gives its address. several is for more than one relay at the
// same time. Otherwise a new sign-in ends the token of the one before.
func addVeeam(t *testing.T, cfg string, several bool) string {
	t.Helper()
	const secret = "right-7Hs2kW9c"
	sim := veeam.New(secret)
	sim.Several = several
	srv := httptest.NewTLSServer(sim)
	t.Cleanup(srv.Close)
	t.Setenv("BESFORT_VEEAM", secret)
	pin := sha256.Sum256(srv.Certificate().Raw)
	edit(t, cfg, "]}", fmt.Sprintf(`],"veeam":[{"name":"backup","url":%q,"user":%q,"credential":"env:BESFORT_VEEAM","pin_sha256":%q}]}`, srv.URL, veeam.ID, devicetls.FormatPin(pin[:])))
	return srv.Listener.Addr().String()
}

// addUniFi adds a simulated UniFi console to the config, and gives its address.
func addUniFi(t *testing.T, cfg string) string {
	t.Helper()
	const key = "right-4Tq8kW9c"
	srv := httptest.NewTLSServer(unifi.New(key))
	t.Cleanup(srv.Close)
	t.Setenv("BESFORT_UNIFI", key)
	pin := sha256.Sum256(srv.Certificate().Raw)
	edit(t, cfg, "]}", fmt.Sprintf(`],"unifi":[{"name":"home","url":%q,"credential":"env:BESFORT_UNIFI","pin_sha256":%q}]}`, srv.URL, devicetls.FormatPin(pin[:])))
	return srv.Listener.Addr().String()
}

// addEntra adds a directory of Microsoft Entra to the config, with a key from besfort entra-key, and gives the address of the simulation.
func addEntra(t *testing.T, cfg, keys string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "--config", cfg, "entra-key", "cloud")
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1", "BESFORT_TEST_KEYS="+keys)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	stored, err := os.ReadFile(filepath.Join(keys, "entra-cloud"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_ENTRA", string(stored)) // not every relay below gets the folder of the keys
	_, address := microsoft(t, string(stored), filepath.Join(filepath.Dir(cfg), "entra-cloud.cer"))
	edit(t, cfg, "]}", fmt.Sprintf(`],"entra":[{"name":"cloud","directory_id":%q,"application_id":%q,"credential":"env:BESFORT_ENTRA","certificate_file":"entra-cloud.cer"}]}`, entra.Directory, entra.App))
	return address
}

// tooMany reports whether the relay refused a call because of its limit.
func tooMany(res *mcp.CallToolResult) bool {
	return res.IsError && len(res.Content) == 1 && strings.HasPrefix(res.Content[0].(*mcp.TextContent).Text, "Too many calls")
}

// The page docs/network.md says that the relay opens these connections and no other one.
func TestNoOtherConnection(t *testing.T) {
	s := newBesfortServer(t)
	text, err := os.ReadFile(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(text), `"url":"`)
	address, _, _ := strings.Cut(rest, `"`)
	fortigate := "connect " + hostOf(t, address)
	edit(t, s.cfg, `{"fortigate"`, `{"calls_per_minute":600,"fortigate"`) // or it stops most of the calls below
	addSwitches(t, s.cfg)
	addSNMPDevice(t, s.cfg)
	_, hall := addAPIDevice(t, s.cfg)
	domain := "connect " + addDomain(t, s.cfg)
	devices := []string{fortigate, domain}
	cfg, err := config.Load(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range slices.Concat(cfg.Switches, cfg.SNMPDevices) {
		devices = append(devices, "connect "+d.Address)
	}
	devices = append(devices, "connect "+hall, "connect "+addOPNsense(t, s.cfg), "connect "+addVeeam(t, s.cfg, true), "connect "+addUniFi(t, s.cfg), "connect "+addEntra(t, s.cfg, s.keys))
	slices.Sort(devices)
	backup := filepath.Join(t.TempDir(), "backup.conf")
	if err := os.WriteFile(backup, []byte("#config-version=FGT60F-7.4.14-FW-build2829-260101:opmode=0:vdom=0:user=admin\nconfig system global\n    set hostname \"fw\"\nend\nconfig system interface\nend\nconfig firewall policy\nend\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	type command struct {
		args []string
		want []string
		code int
	}
	try := func(c command) {
		t.Helper()
		cmd, found := watched(t, c.args...)
		cmd.Env = append(cmd.Env, "BESFORT_TEST_KEYS="+s.keys)
		cmd.Dir = t.TempDir() // support writes its file there
		out, err := cmd.CombinedOutput()
		got := found()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != c.code {
			t.Errorf("besfort %s: %v\n%s", strings.Join(c.args, " "), err, out)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("besfort %s: %q, want %q\n%s", strings.Join(c.args, " "), got, c.want, out)
		}
	}
	for _, c := range []command{
		{[]string{"version"}, nil, 0},
		{[]string{"--config", filepath.Join(t.TempDir(), "config.json"), "init"}, nil, 0},
		{[]string{"--config", s.cfg, "entra-key", "shop"}, nil, 0},
		{[]string{"review", "--backup", backup}, nil, 0},
		{[]string{"compare", backup, backup}, nil, 0},
		{[]string{"fingerprint", address}, []string{fortigate}, 0},
		{[]string{"--config", s.cfg, "check"}, devices, 0},
		{[]string{"--config", s.cfg, "review", "--device", "lab"}, []string{fortigate}, 0},
		{[]string{"--config", s.cfg, "review", "--device", "office"}, []string{domain}, 3}, // not complete: the made-up domain leaves some groups out
		{[]string{"--config", s.cfg, "support"}, devices, 0},
	} {
		try(c)
	}

	// AI clients on the same computer, with every tool and every device. Each has a relay of its own and takes a part of
	// the tools, because one relay takes only 600 calls a minute.
	const relays = 5
	var clients []*mcp.ClientSession
	var founds []func() []string
	for range relays {
		cmd, found := watched(t, "--config", s.cfg, "mcp")
		client, err := mcp.NewClient(&mcp.Implementation{Name: "network-test", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		clients, founds = append(clients, client), append(founds, found)
	}
	tools, err := clients[0].ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) < 5 {
		t.Fatalf("tools: %v, %v", tools, err)
	}
	callAll := func(client *mcp.ClientSession, tool *mcp.Tool) {
		answered := false
		for _, device := range []string{"lab", "sw1", "sw2", "nas-1", "office", "edge", "backup", "home", "hall-1", "cloud"} {
			args := map[string]any{"device": device}
			switch tool.Name {
			case "find_machines_without_backup":
				args["names"] = []string{"mail"}
			case "list_devices", "list_end_dates":
				args = nil
			case "get_directory_group_members":
				args["group"] = "Administrators"
			case "get_entra_group_members":
				args["group"] = "VPN Users"
			case "read_api_path":
				args["path"] = "/api/v1/status"
			case "find_object_uses":
				args["name"] = "all"
			case "read_settings":
				args["kind"] = "system/ntp"
			case "explain_vpn_tunnel":
				args["tunnel"] = "to_branch"
			case "find_hardware_address":
				args["ip_address"] = "192.168.10.47"
			case "find_deciding_rule":
				args = map[string]any{"device": device, "source_ip": "10.0.10.5", "destination_ip": "10.0.20.5", "port": 443, "from_interface": "port1", "to_interface": "port2"}
			case "find_device_port": // asks every switch at once
				args = map[string]any{"mac": "00:1b:21:aa:bb:cc"}
			}
			res, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: tool.Name, Arguments: args})
			for end := time.Now().Add(time.Minute); err == nil && tooMany(res) && time.Now().Before(end); { // a fast computer gets to the limit
				time.Sleep(50 * time.Millisecond)
				res, err = client.CallTool(t.Context(), &mcp.CallToolParams{Name: tool.Name, Arguments: args})
			}
			if err != nil || tooMany(res) {
				t.Errorf("%s for %s: %v %v", tool.Name, device, res, err)
			} else if !res.IsError {
				answered = true
			}
			if tool.Name == "list_end_dates" && err == nil {
				b, _ := json.Marshal(res.Content[0])
				if days, none := strings.Count(string(b), `\"ends\":\"20`), strings.Count(string(b), `\"reason\":`); days != 10 || none != 3 {
					t.Errorf("%d days and %d devices without one, want 7 certificates, 3 days inside the FortiGate the 2 switches and the storage system: %s", days, none, b)
				}
			}
		}
		if !answered {
			t.Errorf("%s: no device answered, so nobody knows where it connects", tool.Name)
		}
	}
	var calls sync.WaitGroup
	for i, client := range clients {
		calls.Go(func() {
			for n := i; n < len(tools.Tools); n += relays {
				callAll(client, tools.Tools[n])
			}
			_ = client.Close()
		})
	}
	calls.Wait()
	var got []string
	for _, found := range founds {
		got = append(got, found()...)
	}
	slices.Sort(got)
	if got = slices.Compact(got); !slices.Equal(got, devices) {
		t.Errorf("besfort mcp: %q, want %q", got, devices)
	}

	// Connected to a server.
	server := "connect " + hostOf(t, s.url)
	try(command{[]string{"--config", s.cfg, "connect", "--ca-file", s.ca, s.url, "good-code"}, []string{server}, 0})
	cmd, found := watched(t, "--config", s.cfg, "run")
	cmd.Env = append(cmd.Env, "BESFORT_TEST_KEYS="+s.keys)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := s.next()
	// The server knows of the connection a moment before the relay has written it down.
	for end := time.Now().Add(20 * time.Second); cmdStatus(s.cfg, io.Discard) != nil && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	try(command{[]string{"--config", s.cfg, "status"}, nil, 0})
	if res, err := ask(c, t.Context(), "get_device_status", `{"device":"sw1"}`); err != nil || res.Failed {
		t.Errorf("a call: %v %+v", err, res)
	}
	told, _ := c.Devices() // the first list comes when the relay has asked every device
	for end := time.Now().Add(20 * time.Second); len(told) == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		told, _ = c.Devices()
	}
	if len(told) != 10 {
		t.Errorf("the server hears of %d devices, want 10", len(told))
	}
	if err := cmd.Process.Kill(); err != nil { // the relay ends with it
		t.Fatal(err)
	}
	_ = cmd.Wait()
	want := append(devices, server)
	slices.Sort(want)
	if got := found(); !slices.Equal(got, want) {
		t.Errorf("besfort run: %q, want %q", got, want)
	}
	try(command{[]string{"--config", s.cfg, "disconnect"}, nil, 0})
}

// All kinds of devices next to each other.
func TestReviewAllKinds(t *testing.T) {
	cfg := labConfig(t)
	addDomain(t, cfg)
	addOPNsense(t, cfg)
	addVeeam(t, cfg, false)
	addUniFi(t, cfg)
	addEntra(t, cfg, t.TempDir())
	out, errOut, code := runCLI(t, "--config", cfg, "review", "--all")
	if code != 3 || !strings.HasPrefix(errOut, "note: the report is there, but some checks have no answer") {
		t.Errorf("%d %s", code, errOut)
	}
	if !regexp.MustCompile(`\n\| edge \| OPNsense \|( \d+ \|){4} [1-9]\d* \|\n`).MatchString(out) {
		t.Errorf("the checks without an answer aren't counted in\n%.900s", out)
	}
	for _, want := range []string{" 6 of 6 devices have a report.", "| lab | FortiGate | ", "| edge | OPNsense | ", "| office | Active Directory | ", "| backup | Veeam | ", "\n# Veeam review: backup\n", "| cloud | Microsoft Entra ID | ", "\n# Directory review: cloud\n",
		"\n# Firewall review: lab\n", "\n# Firewall review: edge\n", "\n# Active Directory review: office\n", "| home | UniFi | ", "\n# UniFi review: home\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in\n%.2500s", want, out)
		}
	}
}
