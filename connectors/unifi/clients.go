// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// ConnectedClient is somebody or something in the network now.
type ConnectedClient struct {
	Name        string     `json:"name"`
	Site        string     `json:"site,omitempty"`
	Connection  string     `json:"connection"` // wired, wireless, vpn or teleport
	Address     string     `json:"address,omitempty"`
	MAC         string     `json:"mac_address,omitempty"`
	ConnectedTo string     `json:"connected_to,omitempty"`           // name of the switch or access point
	NotKnown    bool       `json:"connected_to_not_known,omitempty"` // UniFi names a device that is not in its list
	Guest       bool       `json:"guest,omitempty"`
	Since       *time.Time `json:"connected_since,omitempty"`
}

type clientRow struct {
	ID      string  `json:"id"`
	Name    *string `json:"name"`
	Type    string  `json:"type"`
	Address string  `json:"ipAddress"`
	MAC     string  `json:"macAddress"`
	Uplink  string  `json:"uplinkDeviceId"`
	Access  struct {
		Type string `json:"type"`
	} `json:"access"`
	Since *time.Time `json:"connectedAt"`
}

func (r clientRow) id() string {
	if r.Name == nil || r.Type == "" {
		return ""
	}
	return r.ID
}

func (c *session) connected(ctx context.Context, name string) ([]ConnectedClient, error) {
	return each(ctx, c, name, "clients", func(s site, shown string, all []clientRow) (out []ConnectedClient, _ error) {
		var devices []deviceRow
		if slices.ContainsFunc(all, func(r clientRow) bool { return r.Uplink != "" }) {
			var err error
			if devices, err = list[deviceRow](ctx, c, "sites/"+s.ID+"/devices"); err != nil {
				return nil, err
			}
		}
		names, same := map[string]string{}, map[string]int{}
		for _, d := range devices {
			same[*d.Name]++
		}
		for _, d := range devices {
			if names[d.ID] = *d.Name; same[*d.Name] > 1 || *d.Name == "" { // the name alone doesn't say which one it is
				names[d.ID] = strings.TrimSpace(fmt.Sprintf("%s (%s)", *d.Name, cmp.Or(d.MAC, d.Address, "address "+unknown)))
			}
		}
		if c.hide != nil { // UniFi's order can depend on the names
			slices.SortFunc(all, func(a, b clientRow) int { return strings.Compare(a.ID, b.ID) })
		}
		for _, r := range all {
			to, found := names[r.Uplink]
			out = append(out, ConnectedClient{Name: c.person(ctx, r), Site: shown, Connection: words(r.Type), Address: r.Address, MAC: r.MAC, ConnectedTo: to,
				NotKnown: r.Uplink != "" && !found, Guest: r.Access.Type == "GUEST", Since: r.Since})
		}
		return out, nil
	})
}

// ClientArgs filter the connected clients.
type ClientArgs struct {
	PageArgs
	Search string `json:"search,omitempty" jsonschema:"Only clients with this text in the name, the IP address, the MAC address or the name of the switch or access point, upper or lower case. A name that the relay hides can't be found."`
}

const (
	namesHidden = "This console hides the names of connected clients. The search finds one by its address, by the switch or access point, or by the whole text that stands for its name, such as user-abc-1."
	oldStandIn  = "the question has a text like user-abc-1 that this relay didn't give since it started. After a restart all of them are different, so ask for the list again"
	notShown    = "(name not shown)"
)

// shown is a text the way an answer shows it. ok: the guard doesn't remove it.
func (c *Client) shown(ctx context.Context, text string) (shown string, ok bool) {
	clean, reason := guard.Text(ctx, text)
	return guard.HideIn(ctx, c.hide).Text(clean), reason == ""
}

// person is what an answer shows as the name of a client. A name can be the one of a person, so where names are hidden,
// a text stands for it. A client without a name has its own address as its name. That one stays: it is no person, and it
// stands beside the name anyway.
func (c *Client) person(ctx context.Context, r clientRow) string {
	name := *r.Name
	if c.hide == nil || strings.EqualFold(name, r.Address) || hardware(name) != "" && hardware(name) == hardware(r.MAC) {
		return name
	}
	clean, reason := guard.Text(ctx, name)
	switch h := guard.HideIn(ctx, c.hide); {
	case reason != "":
		return name // the guard takes it out, and says so
	case h == nil:
		return notShown // nobody could say what stands for it
	default:
		return h.User(clean)
	}
}

var hardwareForm = regexp.MustCompile(`^[0-9a-f]{12}$`)

// hardware is a hardware address without the signs between its parts, or nothing.
func hardware(text string) string {
	plain := strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.ToLower(text))
	if !hardwareForm.MatchString(plain) {
		return ""
	}
	return plain
}

// has reports whether one of the texts holds what somebody looks for. A text that the relay hides holds nothing.
func (c *Client) has(ctx context.Context, search string, one ConnectedClient) bool {
	texts := []string{one.Address, one.MAC, one.ConnectedTo}
	if c.hide == nil {
		texts = append(texts, one.Name)
	} else if h := guard.HideIn(ctx, c.hide); h != nil && h.StandIns.In([]byte(strings.ToLower(search))) && strings.EqualFold(one.Name, search) {
		return true // the whole one: user-abc-1 is not user-abc-10
	}
	return slices.ContainsFunc(texts, func(t string) bool {
		shown, ok := c.shown(ctx, t)
		return ok && strings.Contains(strings.ToLower(shown), strings.ToLower(search))
	})
}

func (c *Connector) clientsTool() *sdk.Tool {
	return sdk.MustTool("list_connected_clients", "List connected clients",
		forUniFi+"Computers, phones and other things that are connected now, by cable, by WiFi or over a VPN. connected_to is the switch or access point; UniFi doesn't say here which port. "+
			"guest: a visitor in the guest network. One that is switched off or away is missing, and one behind a switch of another maker can be missing. The name can be one that the thing gave itself."+siteHint,
		sdk.Read, func(ctx context.Context, a ClientArgs) (any, error) {
			maybe, hidden := 0, false
			out, err := page(ctx, c, a.PageArgs, func(cl *session) ([]ConnectedClient, error) {
				hidden = cl.hide != nil
				if guard.HideIn(ctx, cl.hide).Unknown(a.Search) {
					return nil, &sdk.ArgError{Err: errors.New(oldStandIn)}
				}
				all, err := cl.connected(ctx, a.Site)
				return slices.DeleteFunc(all, func(one ConnectedClient) bool {
					no := a.Search != "" && !cl.has(ctx, a.Search, one)
					if no && one.NotKnown {
						maybe++
					}
					return no
				}), err
			})
			if err != nil {
				return nil, err
			}
			if hidden && a.Search != "" { // whatever it finds, so that it says nothing about one of them
				out.Notes = append(out.Notes, namesHidden)
			}
			if maybe > 0 {
				out.Notes = append(out.Notes, fmt.Sprintf("Clients that don't fit, and where UniFi doesn't say the name of the switch or access point: %d. If you looked for one of those, they can be behind it.", maybe))
			}
			return out, nil
		})
}
