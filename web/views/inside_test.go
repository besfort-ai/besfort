package views

import (
	"strings"
	"testing"
	"time"
)

// A server that the internet can't reach says which AI clients can't reach it either, and how a computer comes to trust it.
func TestPagesOfAServerInTheOwnNetwork(t *testing.T) {
	for _, inside := range []bool{false, true} {
		p := Page{Title: "x", Inside: inside}
		var clients, relay, users strings.Builder
		if err := UsersPage(p, User{}, Users{Address: "https://192.168.1.20"}).Render(t.Context(), &users); err != nil {
			t.Fatal(err)
		}
		if err := Clients(p, User{}, "https://192.168.1.20/mcp", false, MostCalls{}, RelayNow{}, nil).Render(t.Context(), &clients); err != nil {
			t.Fatal(err)
		}
		if err := Relay(p, User{}, RelayStatus{MayChange: true, Command: "besfort connect https://192.168.1.20 code", CodeUntil: time.Now()}).Render(t.Context(), &relay); err != nil {
			t.Fatal(err)
		}
		for what, there := range map[string]bool{
			"on the web, on the phone": strings.Contains(clients.String(), "Claude on the web, on the phone and in the chat of the desktop app connects from the internet"),
			"verify the certificate":   strings.Contains(clients.String(), "docs/own-network.md#let-each-computer-trust-the-server"),
			"only on your own network": strings.Contains(users.String(), "It works only on your own network. Does their browser warn about the certificate?"),
			"--ca-file":                strings.Contains(relay.String(), "--ca-file authority.pem"),
		} {
			if there != inside {
				t.Errorf("inside is %v, and %q is there: %v", inside, what, there)
			}
		}
	}
}
