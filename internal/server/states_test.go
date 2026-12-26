package server

import (
	"context"
	"html"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/store"
)

// Without a relay, with one that has nothing to read, and with one that is away, each page says what is true then and
// where to go on. What only an admin can do, only an admin is told to do.
func TestThePagesSayWhatIsTrueNow(t *testing.T) {
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	bob := p.viewer(t)
	p.past(t, bob, `INSERT INTO ai_connections (id, tenant_id, user_id, name, client_id, client_name, resource, connected_at)
		SELECT gen_random_uuid(), tenant_id, id, 'laptop', 'c', 'C', '`+publicAddress+`/mcp', now() FROM users;
		INSERT INTO ai_tokens (token_hash, tenant_id, connection_id, kind, request, expires_at)
		SELECT id::text::bytea, tenant_id, id, 'access', '{}', now() + interval '1 hour' FROM ai_connections`)
	// Each one is the page, then what it says, and then what it must not say, after a "!".
	is := func(state string, u store.User, page string, want ...string) {
		t.Helper()
		wrong := ""
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			status, text := p.get(t, &u, page)
			text, wrong = html.UnescapeString(text), ""
			for _, w := range want {
				if not, ok := strings.CutPrefix(w, "!"); status != http.StatusOK || strings.Contains(text, not) == ok {
					wrong = w
				}
			}
			if wrong == "" {
				return
			}
		}
		t.Errorf("%s, %s for %s: %q", state, page, u.Role, wrong)
	}

	const (
		works    = "It works only while a relay is connected."
		toRelay  = `<a href="/relay" class="underline underline-offset-4">See the relay</a>`
		install  = "Install the relay on your network"
		examples = "Examples for the devices of your relay."
		stays    = "The relay stays connected, and nobody has to sign in again."
		reads    = "AI clients can read your devices through it, and they cannot change them."
	)
	is("no relay", p.alice, "/relay", install, "Nobody has to sign in again after that.", "!"+stays, "!Ask an admin")
	is("no relay", bob, "/relay", "Ask an admin of your organization to connect one.", "!"+install, "!Only an admin")
	is("no relay", bob, "/clients", works, "No relay is connected right now, so an AI client gets no answers yet.", toRelay)
	is("no relay", p.alice, "/questions", "No relay is connected", ">Go to the relay</a>", "!Ask an admin", "!"+examples)
	is("no relay", bob, "/questions", "No relay is connected", "Ask an admin of your organization to connect one.", "!"+examples)

	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	connect := func(told bool, list ...link.Device) (stop func()) {
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: offer("review_firewall"), Run: func(context.Context, link.Call) link.Result { return link.Result{} },
			Devices: func(ctx context.Context) []link.Device {
				if !told {
					<-ctx.Done()
				}
				return list
			}}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _ = r.Connect(ctx) }()
		return cancel
	}
	device := func(name string, reads bool) link.Device {
		return link.Device{Name: name, Type: "FortiGate", Reachable: reads, Since: time.Now()}
	}
	const (
		noDevice = "It has no device yet. Whoever runs the relay's computer adds one there."
		nothing  = "The relay office has no device yet, so there is nothing to ask about."
		away     = "The relay office has no connection to Besfort right now"
		silent   = "The relay office is connected, but it can't read your devices right now. So AI clients get no answers from them."
	)

	stop := connect(false)
	is("not told yet", p.alice, "/relay", ">Connected<", stays, "!"+noDevice, "!"+install)
	is("not told yet", bob, "/clients", works, "!"+toRelay)
	is("not told yet", bob, "/questions", "Waiting for the relay", "!"+examples)
	stop()
	is("away", p.alice, "/relay", ">Not connected<", "Nobody has to sign in again after that.", "!"+stays, "!"+noDevice)
	is("away", bob, "/relay", "Only an admin can connect or disconnect the relay.", "!Ask an admin")
	is("away", bob, "/clients", away+", so AI clients get no answers until it is back.", toRelay)
	is("away", p.alice, "/questions", away, ">See the relay</a>", "!No relay is connected", "!"+examples)
	is("away", p.carol, "/questions", "No relay is connected", "!office")

	stop = connect(true)
	is("no device", p.alice, "/relay", noDevice+` <a id="to-guide" href="https://github.com/besfort-ai/besfort/blob/main/docs/setup.md#5-connect-a-relay"`, stays)
	is("no device", bob, "/clients", nothing, toRelay)
	is("no device", bob, "/questions", "No devices yet", "!"+examples)
	stop()
	is("away", bob, "/questions", away)

	stop = connect(true, device("fw1", false))
	is("one device, not read", p.alice, "/", silent, "The relay can't read the device fw1.", "!"+reads)
	is("one device, not read", p.alice, "/relay", "It can't read its device.", "!"+noDevice)
	stop()
	is("away", bob, "/questions", away)

	stop = connect(true, device("fw1", false), device("fw2", false))
	is("none read", p.alice, "/", silent, "The relay can't read any of its 2 devices.", ">See why</a>", "!"+reads, "!Tell an admin")
	is("none read", bob, "/", silent, "The relay can't read any of its 2 devices. Tell an admin.", "!"+reads)
	is("none read", bob, "/relay", "It can't read any of its 2 devices.")
	is("none read", bob, "/clients", works, "!"+toRelay)
	is("none read", bob, "/questions", examples, "None of them can be read right now.")
	is("none read", bob, "/devices", "Tell an admin.", "The devices of your relay, and whether it can read them.")
	is("none read", p.alice, "/devices", "What to do about it", "!Tell an admin")
	stop()
	is("away", bob, "/questions", away)

	stop = connect(true, device("fw1", true), device("fw2", false), device("fw3", false))
	defer stop()
	is("one of three read", bob, "/", "The relay office is connected.", reads, "The relay can't read 2 of its 3 devices. Tell an admin.", "!"+silent)
	is("one of three read", bob, "/relay", "It can't read 2 of its 3 devices.", "!any of")
	if err := hub.Disconnect(t.Context(), p.alice); err != nil {
		t.Fatal(err)
	}
	is("disconnected", bob, "/clients", "No relay is connected right now", toRelay)
	is("disconnected", bob, "/questions", "No relay is connected", "!"+away)
}
