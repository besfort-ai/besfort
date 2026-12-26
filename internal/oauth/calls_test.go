package oauth_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/mock/fortios"
	"github.com/besfort-ai/relay/pkg/link"
	"github.com/besfort-ai/relay/pkg/sdk"
)

func (p *person) page(path string, form url.Values) string {
	p.t.Helper()
	res, err := p.http.Get(p.app + path)
	if form != nil {
		res, err = p.http.PostForm(p.app+path, form)
	}
	if err != nil {
		p.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

// relay connects a relay that reads a simulated FortiGate.
func (p *person) relay(ctx context.Context) (waiting chan struct{}) {
	p.t.Helper()
	waiting = make(chan struct{}, 2)
	device, err := fortios.New("token")
	if err != nil {
		p.t.Fatal(err)
	}
	ts := httptest.NewTLSServer(device)
	p.t.Cleanup(ts.Close)
	pin := sha256.Sum256(ts.Certificate().Raw)
	client, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, Token: "token", PinSHA256: fmt.Sprintf("%x", pin)})
	if err != nil {
		p.t.Fatal(err)
	}
	connector, err := fortigate.New(client)
	if err != nil {
		p.t.Fatal(err)
	}
	tools := map[string]*sdk.Tool{}
	r := &link.Relay{Server: p.app, Version: "v1", Run: func(ctx context.Context, c link.Call) link.Result {
		if c.Tool == "wait" {
			waiting <- struct{}{}
			<-ctx.Done()
			waiting <- struct{}{}
			return link.Result{}
		}
		out, err := tools[c.Tool].Call(ctx, c.Args)
		if err != nil {
			return link.Result{Texts: []string{err.Error()}, Failed: true}
		}
		b, _ := json.Marshal(out)
		return link.Result{Texts: []string{string(b)}}
	}}
	r.Tools = append(r.Tools, link.Tool{Name: "wait", Description: "Waits.", Access: link.ReadOnly, InputSchema: json.RawMessage(`{"type":"object"}`)})
	for _, t := range connector.Tools() {
		schema, err := json.Marshal(t.InputSchema)
		if err != nil {
			p.t.Fatal(err)
		}
		tools[t.Name] = t
		r.Tools = append(r.Tools, link.Tool{Name: t.Name, Description: t.Description, Access: t.Access.String(), InputSchema: schema})
	}
	line := regexp.MustCompile(`besfort connect \S+ ([^\s<]+)`).FindStringSubmatch(html.UnescapeString(p.page("/relay/code", url.Values{})))
	if line == nil {
		p.t.Fatal("the page shows no line for the relay")
	}
	if r.ID, r.Key, err = link.Enroll(ctx, p.app, link.Network{}, line[1], "office"); err != nil {
		p.t.Fatal(err)
	}
	go func() { _ = r.Connect(ctx) }()
	for end := time.Now().Add(10 * time.Second); !strings.Contains(p.page("/relay", nil), ">Connected<"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			p.t.Fatal("the relay does not connect")
		}
	}
	return waiting
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func (w *world) client(token string) *mcp.ClientSession {
	w.t.Helper()
	c, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(w.t.Context(),
		&mcp.StreamableClientTransport{Endpoint: w.app + "/mcp", HTTPClient: &http.Client{Transport: bearer(token)}}, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	return c
}

// From the person's agreement to the firewall and back, and into the audit trail.
func TestAnAIClientReadsAFirewall(t *testing.T) {
	w := newWorld(t, nil)
	pat, other := w.signIn("pat@example.com"), w.signIn("otto@other.example")
	pat.relay(t.Context())
	c := w.client(pat.connect("Claude on my laptop").Access)

	const tool = "list_firewall_rules"
	list, err := c.ListTools(t.Context(), nil)
	if err != nil || len(list.Tools) != 11 {
		t.Fatalf("tools: %+v %v", list, err)
	}
	res, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"device": "lab"}})
	if err != nil || res.IsError || !strings.Contains(res.Content[len(res.Content)-1].(*mcp.TextContent).Text, "LAN to Internet") { // first it says where that is from
		t.Fatalf("the firewall's rules: %+v %v", res, err)
	}
	_, page, _ := strings.Cut(pat.page("/audit/2", nil), "<main") // the top of the page shows a role too
	for _, want := range []string{tool, "Claude on my laptop", "office", "lab", "Admin"} {
		if !strings.Contains(page, want) {
			t.Errorf("the record does not show %q", want)
		}
	}

	// Another organization's client gets nothing of it.
	stranger := w.client(other.connect("Claude").Access)
	if list, err := stranger.ListTools(t.Context(), nil); err != nil || len(list.Tools) != 0 {
		t.Errorf("another organization sees %+v %v", list, err)
	}
	if res, err := stranger.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"device": "lab"}}); err != nil || !res.IsError {
		t.Errorf("another organization reads the firewall: %+v %v", res, err)
	}
	w.noSecretsIn("log", w.log.String(), "AI client let in", w.secrets)
}

// A client that a person removes, that signs out, whose refresh token was used twice, or whose person
// was removed also loses the call that runs. A call that starts just now finds the connection gone.
func TestTheEndOfAnAccessStopsItsCall(t *testing.T) {
	w := newWorld(t, nil)
	pat := w.signIn("pat@example.com")
	sam := w.signIn("sam@example.com")
	waiting := pat.relay(t.Context())
	person := ""
	for _, c := range []struct {
		name, says string
		end        func(tokens)
	}{
		{"removed on the page", "has ended", func(tokens) {
			sam.page(regexp.MustCompile(`/clients/[^/"]+/remove`).FindString(sam.page("/clients", nil)), url.Values{})
		}},
		{"signed out", "has ended", func(got tokens) {
			w.post(w.revoke, url.Values{"token": {got.Refresh}, "client_id": {w.clientID}})
		}},
		{"used twice", "has ended", func(got tokens) { w.refresh(got.Refresh); w.refresh(got.Refresh) }},
		{"person removed", "this person was removed", func(got tokens) {
			access, err := w.oauth.Check(t.Context(), got.Access)
			if err != nil {
				t.Fatal(err)
			}
			person = access.User.ID
			pat.page("/users/"+person+"/remove", url.Values{})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			says, end := c.says, c.end
			got := sam.connect("Claude")
			c := w.client(got.Access)
			answer := make(chan *mcp.CallToolResult, 1)
			go func() {
				res, _ := c.CallTool(t.Context(), &mcp.CallToolParams{Name: "wait"}) // nil after an error
				answer <- res
			}()
			<-waiting
			connected := w.look.Load().(func(context.Context) (bool, error))
			if there, err := connected(t.Context()); !there || err != nil {
				t.Errorf("before the end: %v %v", there, err)
			}
			end(got)
			if there, err := connected(t.Context()); there || err != nil {
				t.Errorf("after the end: %v %v", there, err)
			}
			select {
			case res := <-answer:
				if res == nil || !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, says) {
					t.Errorf("the answer: %+v", res)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the call goes on")
			}
			<-waiting // the relay stopped too
			if person != "" {
				if text := w.finishSignIn(sam, w.app+"/signin", "sam@example.com"); !strings.Contains(text, "removed your access to Besfort") || !strings.Contains(text, ">Sign in with another account</a>") {
					t.Errorf("a removed person signs in: %s", text)
				}
				pat.page("/users/"+person+"/restore", url.Values{}) // that gives back no client
			}
			if w.works(got.Access) {
				t.Error("the client still gets in")
			}
		})
	}
}

// The pages about AI clients say it too when all of them are paused.
func TestThePagesOfAIClientsShowThePause(t *testing.T) {
	w := newWorld(t, nil)
	pat := w.signIn("pat@example.com")
	pages := []string{"/clients", strings.TrimPrefix(w.authorize, w.app) + "?" + w.ask("a verifier").Encode()}
	for _, paused := range []bool{false, true} {
		if paused {
			pat.page("/relay/pause", url.Values{})
		}
		for _, path := range pages {
			if page := pat.page(path, nil); strings.Contains(page, "All AI access is paused.") != paused || !strings.Contains(page, "AI client") {
				t.Errorf("paused %v: %s", paused, page)
			}
		}
	}
}

// AI clients on the web ask for many people from few addresses, so what is let in does not count.
func TestManyCallsFromOneAddress(t *testing.T) {
	w := newWorld(t, nil)
	token := w.signIn("pat@example.com").connect("Claude").Access
	for i := range 101 {
		c, err := net.Dial("tcp", strings.TrimPrefix(w.app, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		fmt.Fprintf(c, "POST /mcp HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 192.0.2.1\r\nAuthorization: Bearer %s\r\nContent-Length: 9\r\nExpect: 100-continue\r\n\r\n", token)
		// The server says so when it waits for the rest.
		if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.Contains(line, "100 Continue") {
			t.Fatalf("request %d: %q %v", i+1, line, err)
		}
	}
}
