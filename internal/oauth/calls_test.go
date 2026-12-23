package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"io"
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
func (p *person) relay(ctx context.Context) {
	p.t.Helper()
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
		out, err := tools[c.Tool].Call(ctx, c.Args)
		if err != nil {
			return link.Result{Texts: []string{err.Error()}, Failed: true}
		}
		b, _ := json.Marshal(out)
		return link.Result{Texts: []string{string(b)}}
	}}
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

	const tool = "fortigate_list_policies"
	list, err := c.ListTools(t.Context(), nil)
	if err != nil || len(list.Tools) != 9 {
		t.Fatalf("tools: %+v %v", list, err)
	}
	res, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"device": "lab"}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "LAN to Internet") {
		t.Fatalf("the firewall's rules: %+v %v", res, err)
	}
	_, page, _ := strings.Cut(pat.page("/audit/1", nil), "<main") // the top of the page shows a role too
	for _, want := range []string{tool, "Claude on my laptop", "office", "lab", "Owner"} {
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
	w.noSecretsIn("log", w.log.b.String(), "AI client let in", w.secrets)
}
