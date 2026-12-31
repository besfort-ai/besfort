// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// AddressArgs adds a search to list_address_objects.
type AddressArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Search string `json:"search,omitempty" jsonschema:"Only objects and groups with this text in the name, value, members, interface or comment, in upper or lower case. Or one IPv4 address: then those that hold it."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// foundObjects is a page of the objects that fit, and what somebody has to know about them.
type foundObjects struct {
	*Page[Address]
	OnDevice int    `json:"objects_on_device"`
	Unsure   int    `json:"unsure_objects"` // how many of total may not fit
	Note     string `json:"search_note"`
}

// search is what somebody looks for: a text, or one address.
type search struct {
	text  string // in lower case
	ip    netip.Addr
	known map[string]bool // many entries can name the same thing
	hide  *guard.Hide     // of the device
	whole bool            // text ends with the number of a stand-in
}

func newSearch(text string, h *guard.Hide) (*search, error) {
	text = h.Address(strings.TrimSpace(guard.Visible(text)))
	s := &search{text: strings.ToLower(text), known: map[string]bool{}, hide: h}
	if n := utf8.RuneCountInString(s.text); n < 2 || n > 200 {
		return nil, &sdk.ArgError{Err: errors.New("search needs a text of 2 to 200 characters")}
	}
	// The relay shows one address as 10.0.0.5/32, so somebody can ask for it like that too.
	if ip, err := netip.ParsePrefix(s.text); err == nil && ip.IsSingleIP() {
		s.ip = ip.Addr().Unmap()
	} else if ip, err := netip.ParseAddr(s.text); err == nil {
		s.ip = ip.Unmap()
	}
	s.text = strings.ToLower(h.Text(text))
	s.whole = h != nil && endsInStandIn.MatchString(s.text)
	return s, nil
}

var endsInStandIn = regexp.MustCompile(`(?:user|mail|public|hidden)-[a-z2-7]{3}-[0-9]+$`)

// hit says whether shown has the text. public-abc-1 is not in public-abc-12.
func (s *search) hit(shown string) bool {
	for shown = strings.ToLower(shown); ; {
		_, rest, ok := strings.Cut(shown, s.text)
		if !ok || !s.whole || rest == "" || rest[0] < '0' || rest[0] > '9' {
			return ok
		}
		shown = rest
	}
}

// in says whether one of the texts has the one that somebody looks for. It looks at them as they are
// shown: a hit in a text that the output check hides would tell what is in it.
func (s *search) in(ctx context.Context, texts ...string) bool {
	return slices.ContainsFunc(texts, func(t string) bool {
		hit, ok := s.known[t]
		if !ok {
			clean, hidden := guard.Text(ctx, t)
			hit = hidden == "" && s.hit(s.hide.Text(clean))
			s.known[t] = hit
		}
		return hit
	})
}

// inUsers is in for the users of a rule.
func (s *search) inUsers(ctx context.Context, users []string) bool {
	if s.hide == nil {
		return s.in(ctx, users...)
	}
	return slices.ContainsFunc(users, func(u string) bool {
		clean, hidden := guard.Text(ctx, u)
		return hidden == "" && s.hit(s.hide.User(clean))
	})
}

// comment returns what an answer shows of a comment.
func (s *search) comment(text string) string {
	if s.hide != nil {
		return ""
	}
	return text
}

// check refuses what can't be asked, before the FortiGate is asked anything.
func (a AddressArgs) check(h *guard.Hide) error {
	if a.Search == "" {
		return nil
	}
	s, err := newSearch(a.Search, h)
	if err == nil && s.ip.Is6() {
		return &sdk.ArgError{Err: errors.New("list_address_objects shows only IPv4 objects; to find the rules for an IPv6 address, use source_ip and destination_ip of list_firewall_rules")}
	}
	return err
}

// objectsFor answers list_address_objects with a search.
func (c *Client) objectsFor(ctx context.Context, all []Address, a AddressArgs) (any, error) {
	h := c.shown(ctx)
	s, err := newSearch(a.Search, h)
	if err != nil {
		return nil, err
	}
	fits := func(o *Address) answer {
		switch {
		case s.in(ctx, append(slices.Concat(o.Members, o.Excluded), o.Name, o.Value, o.Interface, s.comment(o.Comment))...):
			return yes
		case o.textLeftOut, slices.ContainsFunc(o.NotSent, func(f string) bool { return f != "exclude" }):
			return cantTell
		}
		return no
	}
	if !slices.ContainsFunc(all, func(o Address) bool { return o.Kind != "group" }) {
		return nil, c.noAddresses(PathAddresses)
	}
	if s.ip.IsValid() {
		objects, err := c.AddressObjects(ctx, false)
		if err != nil {
			return nil, err
		}
		book := newAddressBook(objects, false, 0)
		fits = func(o *Address) answer { return book.has(ctx, o.Name, s.ip) }
	}
	// The object with only this address comes first, then what holds it, and last what may hold it.
	var single, sure, unsure []Address
	valueless := 0
	for _, o := range all {
		if o.Kind != "group" && o.Value == "" && len(o.NotSent) == 0 {
			valueless++
		}
		switch fits(&o) {
		case yes:
			if ip := s.ip.String(); o.Value == ip+"/32" || o.Value == ip+"-"+ip {
				single = append(single, o)
			} else {
				sure = append(sure, o)
			}
		case cantTell:
			o.Unsure = true
			unsure = append(unsure, o)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fit := slices.Concat(single, sure, unsure)
	p, err := notedPage(c, fit, a.Offset, a.Limit)
	if err != nil {
		return nil, err
	}
	out := &foundObjects{Page: p, OnDevice: len(all), Unsure: len(unsure)}
	var say []string
	if s.ip.IsValid() {
		if len(fit) == 0 {
			say = append(say, "No object or group holds this address. A rule can still count for it, for example one for all addresses.")
		} else if len(unsure) > 0 {
			say = append(say, "With unsure, nobody can tell from here whether it holds the address, for example because of a DNS name or a country.")
		}
	} else {
		if len(fit) == 0 {
			say = append(say, "No object or group has this text where the search looks. Try a shorter part or another spelling.")
			if h.Unknown(a.Search) {
				say = append(say, unknownNote)
			}
		} else if len(unsure) > 0 {
			say = append(say, "With unsure, the FortiGate left something out, so the text could be there.")
		}
		say = append(say, "The search looks at names, values, interfaces, members"+ifShown(h, " and comments")+", not at the kind.", noteFor(h))
		if valueless > 0 {
			say = append(say, fmt.Sprintf("Of %d objects the relay shows no value, for example of those for a MAC address, so the search could not look at it.", valueless))
		}
		say = append(say, "To find the rules for an object without a fixed address, such as a DNS name, search here for the name of each group found until no new one comes. Then search list_firewall_rules for each of these names. That finds the rules that name it or its groups. A group that has it in excluded_members leaves it out, so the rules of that group are not for it. Rules for all, or for a network that it is in, count for it too: ask for its current address and use source_ip and destination_ip.")
	}
	say = append(say, "Virtual IPs are not in this list: list_nat_rules shows them.",
		"To find the rules for an address, ask list_firewall_rules with source_ip, and again with destination_ip: it looks into groups and ranges too.",
		fmt.Sprintf("%s has %d objects and groups in all.", c.Name(), len(all)))
	out.Note = strings.Join(say, " ")
	return out, nil
}

// hiddenNote stands in every answer to a text, so that it says nothing about one of the entries.
const hiddenNote = "A text that the relay hides can't be found."

// noteFor is hiddenNote for a device that shows no users and no public addresses.
func noteFor(h *guard.Hide) string {
	if h == nil {
		return hiddenNote
	}
	return hiddenNote + " This device hides users, e-mail addresses, public IP addresses and comments. The search finds the first three only by the whole text that stands for them, such as public-abc-1, or by a whole real address. It never looks into a comment."
}

// ifShown returns text, or nothing for a device that shows no comments.
func ifShown(h *guard.Hide, text string) string {
	if h != nil {
		return ""
	}
	return text
}

const unknownNote = "The question has a text like public-abc-1 that this relay didn't give since it started. After a restart all of them are different, so ask for the lists again."

// shown says how answers show the texts of this FortiGate, or nil when they show them as they are.
func (c *Client) shown(ctx context.Context) *guard.Hide { return guard.HideIn(ctx, c.hide) }

// asShown returns the name that somebody asks for. When that is only what an answer shows of a name, it returns
// the real one. names are those that the FortiGate has. Two of them can look the same in an answer, such as
// a-198.51.100.7 and a-198-51-100-7. Then it returns an error, because the answer for one of them would look like the
// answer for both. A name without a text from an answer is a real one, and none that only looks like it takes its place.
func asShown(h *guard.Hide, asked string, names iter.Seq[string]) (string, error) {
	if h == nil || !h.StandIns.In([]byte(asked)) {
		return asked, nil
	}
	want, found, seen := h.Text(strings.TrimSpace(asked)), "", map[string]bool{}
	several := false
	for name := range names {
		if name == asked {
			return asked, nil
		}
		if !seen[name] && h.Text(name) == want {
			found, several = name, found != ""
		}
		seen[name] = true
	}
	if several {
		return "", errors.New("several names on this device look the same in the answers, because the relay hides the public address in them. Ask with the real name")
	}
	return cmp.Or(found, asked), nil
}

// withoutText are the fields of a rule that hold no text to look for.
var withoutText = []string{"policyid", "status", "action", "nat", "logtraffic", "inspection-mode", "policy-expiry"}

// texts are the names that a rule has itself, without its users and its comment.
func (p *Policy) texts() []string {
	return append(slices.Concat(p.From, p.To, p.Sources, p.Destinations, p.Sources6, p.Destinations6, p.InternetServices, p.SourceServices,
		p.Services, p.SecurityProfiles, p.OtherLimits), p.Name, p.Schedule, p.ProfileGroup, p.SSLInspection)
}
