// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/versions"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// shownNames is how many names one sentence has.
const shownNames = 20

// shownNetworks is how many networks with their WiFis one finding names.
const shownNetworks = 5

// away are the states of a device that UniFi can't reach, or that is cut off. soon are those that pass by themselves or
// wait for somebody. Everything else but online is a state that the relay doesn't know.
var (
	away = []string{"OFFLINE", "CONNECTION_INTERRUPTED", "ISOLATED"}
	soon = []string{"UPDATING", "GETTING_READY", "ADOPTING", "PENDING_ADOPTION", "DELETING"}
)

// Report is the result of the review. The relay computes it; the model only explains it.
type Report struct {
	Summary     string         `json:"summary,omitempty"` // how bad it is, about the whole review
	Device      string         `json:"device"`
	Version     string         `json:"version"`
	GeneratedAt time.Time      `json:"generated_at"`
	Sites       int            `json:"sites_reviewed"`
	Devices     *int           `json:"devices_reviewed"` // nil when not all could be read, like WiFis
	WiFis       *int           `json:"wifi_networks_on"`
	VersionNote string         `json:"version_note,omitempty"` // the relay doesn't know this version
	Counts      map[string]int `json:"counts"`
	CountsByID  map[string]int `json:"counts_by_id"`
	// NotChecked are checks without an answer, or with one that has gaps.
	NotChecked []checks.Gap     `json:"not_checked"`
	Findings   []checks.Finding `json:"findings"`
	Checks     []*checks.Check  `json:"checks"`
	Notes      []string         `json:"notes"`
	Total      int              `json:"total"`
	Offset     int              `json:"offset"`
	More       bool             `json:"more"`

	unread []string // what could not be judged and stands only in the notes, for the summary
}

// Review runs all checks on one console and returns every finding.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	cl, err := c.ask(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.review(ctx)
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	heading := fmt.Sprintf("# UniFi review: %s\n\nUniFi Network %s. Generated %s. Sites: %d. Devices: %s. WiFi networks that are on: %s.",
		r.Device, r.Version, r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Sites, number(r.Devices), number(r.WiFis))
	if r.VersionNote != "" {
		heading += "\n\n**Read this first:** " + r.VersionNote
	}
	return checks.Report{
		Heading: heading,
		Counts:  r.Counts, NotChecked: r.NotChecked, Findings: r.Findings, Checks: r.Checks, Notes: r.Notes,
	}.Markdown()
}

func number(n *int) string {
	if n == nil {
		return "not known, because not all could be read"
	}
	return strconv.Itoa(*n)
}

// WithoutObjects is the same page without them, for when it gets too large.
func (r *Report) WithoutObjects() any {
	page := *r
	page.Findings = checks.WithoutObjects(r.Findings)
	return &page
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		r.NotChecked = append(r.NotChecked, checks.Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

func (c *session) review(ctx context.Context) (*Report, error) {
	c.whole = true
	version, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	sites, err := list[site](ctx, c, "sites")
	if err != nil {
		return nil, err
	}
	r := &Report{VersionNote: noteOf(version), Devices: new(int), WiFis: new(int), Device: c.name, Version: cmp.Or(version, versions.Unknown), GeneratedAt: time.Now().UTC(), Counts: map[string]int{}, CountsByID: map[string]int{}, NotChecked: []checks.Gap{}, Findings: []checks.Finding{}, Notes: []string{}}
	many := len(sites) > 1
	if n := len(sites) - maxSites; n > 0 {
		sites = sites[:maxSites]
		r.gap(fmt.Sprintf("Only in part: the review looks at the first %d sites, and %d more are not in it.", maxSites, n), Checks.Checks...)
	}
	r.Sites = len(sites)
	w := &walk{Report: r, many: many, labels: map[string]int{}}
	read := false // whether there is anything to report
	for _, s := range sites {
		all, err := list[deviceRow](ctx, c, "sites/"+s.ID+"/devices")
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			r.Devices = nil
			r.gap("The devices of "+w.site(s)+" could not be read, so those of the sites after it were not looked at either: "+err.Error(), checkAway, checkFirmware, checkUnsupported)
			break
		}
		w.devices(s, all)
		read = true
	}
	for _, s := range sites {
		wifis, err := list[wifiRow](ctx, c, "sites/"+s.ID+"/wifi/broadcasts")
		var networks []networkRow
		if err == nil && len(wifis) > 0 {
			networks, err = list[networkRow](ctx, c, "sites/"+s.ID+"/networks")
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			if !read {
				return nil, err
			}
			r.gap("The WiFi networks of "+w.site(s)+" could not be read, so those of the sites after it were not looked at either: "+err.Error(), checkOpen, checkGuests)
			r.WiFis = nil
			break
		}
		read = true
		if err := w.wifis(ctx, s, wifis, networks); err != nil {
			return nil, err
		}
	}
	if r.Sites == 0 {
		r.gap("The console lists no site.", Checks.Checks...)
	} else if r.Devices != nil && *r.Devices == 0 {
		r.gap("The console lists no device.", checkAway, checkFirmware, checkUnsupported)
	}
	w.end()

	slices.SortStableFunc(r.Findings, func(a, b checks.Finding) int {
		return cmp.Or(cmp.Compare(slices.Index(checks.Severities, a.Severity), slices.Index(checks.Severities, b.Severity)), cmp.Compare(a.ID, b.ID))
	})
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByID[f.ID]++
	}
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f checks.Finding) string { return f.ID })
	r.Total = len(r.Findings)
	if err := checks.Sentences(ctx, r.Findings, r.NotChecked, r.Notes); err != nil {
		return nil, err
	}
	r.Summary = checks.Summary(r.Checks, append(checks.GapTitles(r.NotChecked), r.unread...), r.Findings)
	return r, nil
}

// walk goes through the sites and keeps what only a sentence at the end says.
type walk struct {
	*Report
	many   bool           // more than one site, so each name needs its site
	labels map[string]int // how many things have this name in an answer

	passing, unknownState, unknownSupport, unknownProtection, unknownPage, besideNoKind, unknownNetwork, noDefault, nearAccessPoints, nearNoKind, onlyWPA2 []string
}

func (w *walk) site(s site) string { return "site " + checks.Name(*s.Name) }

// at is the name of a thing as it stands in a sentence, such as "AP shop (site Shop)".
func (w *walk) at(s site, name string) string {
	label := cmp.Or(checks.Name(name), "without a name")
	if w.many {
		label += " (" + w.site(s) + ")"
	}
	return label
}

func (w *walk) found(c *checks.Check, severity checks.Severity, object, title, detail string) *checks.Finding {
	f := c.Found(object, title, detail)
	f.Severity = severity
	w.labels[c.ID+checks.ObjectName(object)]++
	w.Findings = append(w.Findings, f)
	return &w.Findings[len(w.Findings)-1]
}

func (w *walk) devices(s site, all []deviceRow) {
	*w.Devices += len(all)
	var old []deviceRow
	for _, d := range all {
		label := w.at(s, *d.Name)
		switch {
		case d.State == "ONLINE":
		case slices.Contains(away, d.State):
			w.found(checkAway, checkAway.Severity, "device "+label, "The device "+label+" is not online", "UniFi gives its state as \""+words(d.State)+"\". Model: "+cmp.Or(checks.Name(d.Model), unknown)+".").
				About("device "+label, d.ID, d.State)
		case slices.Contains(soon, d.State):
			w.passing = append(w.passing, label+": "+words(d.State))
		default:
			w.unknownState = append(w.unknownState, label)
		}
		if *d.Newer && d.State != "UPDATING" && d.State != "DELETING" {
			old = append(old, d)
		}
		switch {
		case d.Supported == nil:
			w.unknownSupport = append(w.unknownSupport, label)
		case !*d.Supported:
			w.found(checkUnsupported, checkUnsupported.Severity, "device "+label, "UniFi doesn't support the device "+label, "Model: "+cmp.Or(checks.Name(d.Model), unknown)+". Firmware: "+cmp.Or(checks.Name(d.Firmware), unknown)+".").
				About("device "+label, d.ID)
		}
	}
	if len(old) == 0 {
		return
	}
	// One finding for each site, because a site with sixty access points has one update to do and not sixty.
	var texts []string
	for _, d := range old {
		texts = append(texts, cmp.Or(checks.Name(*d.Name), "without a name")+" (now "+cmp.Or(checks.Name(d.Firmware), "a firmware that UniFi doesn't name")+")")
	}
	object, where := "devices", ""
	if w.many {
		object, where = "devices of "+w.site(s), " in "+w.site(s)
	}
	f := w.found(checkFirmware, checkFirmware.Severity, object, fmt.Sprintf("Newer firmware for %s%s", count(len(old), "device"), where), "UniFi offers newer firmware for: "+names(texts)+".")
	for _, d := range old {
		f.About("device "+w.at(s, *d.Name), d.ID, d.Firmware)
	}
}

// place is a network that WiFis lead into.
type place struct {
	noKind int      // hotspots that lead here and whose kind UniFi doesn't name
	others []string // the WiFis in it that aren't for guests
	ids    []string
	doubt  bool   // a WiFi is in it of which the relay can't tell whether it is for guests
	with   string // who is in it apart from guests, for a sentence
	print  string // the same for a fingerprint, short, because many WiFis can lead into one network
}

// nativeID stands for the network that the access points are in. UniFi doesn't say which one of the others it is.
const nativeID = "the network of the access point itself"

func (w *walk) wifis(ctx context.Context, s site, all []wifiRow, networks []networkRow) error {
	all = slices.DeleteFunc(slices.Clone(all), func(one wifiRow) bool { return !*one.Enabled })
	*w.WiFis += len(all)
	byID := map[string]networkRow{}
	var home []string // the default network, where the devices are when nobody chose another one
	for _, n := range networks {
		byID[n.ID] = n
		if n.Default {
			home = append(home, n.ID)
		}
	}
	// leads are the IDs of the networks behind a WiFi, in an order that stays. sure is false when there can be one more.
	leads := func(one wifiRow) (ids []string, sure bool) {
		to := one.Security.Networks
		if one.Network != nil {
			to = append([]networkOf{*one.Network}, to...)
		}
		sure = len(to) > 0
		for _, n := range to {
			_, known := byID[n.ID]
			switch {
			case n.Type == "NATIVE":
				ids = append(ids, nativeID)
			case n.Type == "SPECIFIC" && known:
				ids = append(ids, n.ID)
			default:
				sure = false
			}
		}
		slices.Sort(ids)
		return slices.Compact(ids), sure
	}
	places := map[string]*place{}
	at := func(id string) *place {
		if places[id] == nil {
			places[id] = &place{}
		}
		return places[id]
	}
	unsure, named := false, false // of those that may not be for guests: one leads nobody knows where; one leads into a network with a name
	for _, one := range all {
		if one.forGuests() {
			if ids, sure := leads(one); one.noKind() { // it may be for others too
				unsure = unsure || !sure
				for _, id := range ids {
					named = named || id != nativeID
					at(id).noKind++
				}
			}
			continue
		}
		ids, sure := leads(one)
		unsure = unsure || !sure
		for _, id := range ids {
			named = named || id != nativeID
			if protections[one.Security.Type] == "" || one.strangePage() {
				at(id).doubt = true
				continue
			}
			at(id).others = append(at(id).others, "WiFi "+cmp.Or(checks.Name(*one.Name), "without a name"))
			at(id).ids = append(at(id).ids, one.ID)
		}
	}
	for _, id := range home {
		at(id)
	}
	at(nativeID)
	for id, p := range places {
		if err := ctx.Err(); err != nil {
			return err
		}
		with := p.others
		if id == nativeID {
			with = append([]string{"the access point"}, with...)
		}
		if len(with) > 0 {
			p.with = names(with)
		}
		if id != nativeID && slices.Contains(home, id) {
			if p.with != "" {
				p.with += ", and "
			}
			p.with += "whatever has no other network, because it is the default one"
		}
		slices.Sort(p.ids)
		p.print = fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(p.ids, "\n"))))
	}
	native := places[nativeID]
	for _, one := range all {
		if err := ctx.Err(); err != nil {
			return err
		}
		label := w.at(s, *one.Name)
		object := "WiFi " + label
		if one.strangePage() {
			w.unknownPage = append(w.unknownPage, label)
		}
		if protections[one.Security.Type] == "" {
			w.unknownProtection = append(w.unknownProtection, label)
		}
		switch {
		case one.Security.Type == "OPEN" && one.page():
			w.found(checkOpen, checks.Low, object, "The WiFi "+label+" has no password", "A page comes first where a guest signs in. What goes through the air isn't encrypted.").About(object, one.ID, "page")
		case one.Security.Type == "OPEN" && one.noKind():
			w.found(checkOpen, checkOpen.Severity, object, "The WiFi "+label+" has no password", "It is a hotspot, and UniFi doesn't name its kind. Look there whether a page comes first where a guest signs in.").About(object, one.ID, "no kind")
		case one.Security.Type == "OPEN" && one.strangePage():
			w.found(checkOpen, checkOpen.Severity, object, "The WiFi "+label+" has no password", "UniFi names something that comes first, and the relay doesn't know what it is.").Unclear(true)
		case one.Security.Type == "OPEN":
			w.found(checkOpen, checkOpen.Severity, object, "The WiFi "+label+" has no password", "There is no page where a guest signs in either, so everybody near enough can join.").About(object, one.ID, "open")
		case one.Security.Type == "WPA2_PERSONAL":
			w.onlyWPA2 = append(w.onlyWPA2, label)
		}
		if !one.forGuests() {
			continue
		}
		ids, sure := leads(one)
		if !sure {
			w.unknownNetwork = append(w.unknownNetwork, label)
		}
		if len(home) != 1 {
			w.noDefault = append(w.noDefault, label)
		}
		nearby := len(native.others) + native.noKind // WiFis at the access points that may not be for guests, without this one
		if one.noKind() && slices.Contains(ids, nativeID) {
			nearby--
		}
		if nearby > 0 && slices.ContainsFunc(ids, func(id string) bool { return id != nativeID }) {
			if one.noKind() {
				w.nearNoKind = append(w.nearNoKind, label)
			} else {
				w.nearAccessPoints = append(w.nearAccessPoints, label)
			}
		}
		shared, looked := []string{}, []any{}
		doubt := !sure || unsure || len(home) != 1 // one more network, or one more WiFi in there, could stay unseen
		for _, id := range ids {
			p := at(id)
			if p.noKind > 1 || p.noKind == 1 && !one.noKind() { // one in there that may not be for guests
				doubt = true
				w.besideNoKind = append(w.besideNoKind, label)
			}
			doubt = doubt || p.doubt || id == nativeID && named || id != nativeID && (nearby > 0 || native.doubt)
			if p.with == "" {
				if unsure {
					w.unknownNetwork = append(w.unknownNetwork, label)
				}
				continue
			}
			name := nativeID
			if id != nativeID {
				name = "the network " + cmp.Or(checks.Name(*byID[id].Name), "without a name") + fmt.Sprintf(" (VLAN %d)", *byID[id].VLAN)
			}
			shared, looked = append(shared, name+", with "+p.with), append(looked, id, slices.Contains(home, id), p.print)
		}
		if len(shared) == 0 {
			continue
		}
		severity := checkGuests.Severity
		if one.Security.Type == "OPEN" && !one.page() && !one.noKind() && !one.strangePage() {
			severity = checks.High
		}
		if n := len(shared) - shownNetworks; n > 0 {
			shared = append(shared[:shownNetworks:shownNetworks], count(n, "more network"))
		}
		title := "Guests in the WiFi " + label + " are in a network with others"
		detail := "It leads into " + strings.Join(shared, "; and into ") + "."
		if one.noKind() {
			title = "The hotspot " + label + " is in a network with others"
			detail += " This WiFi is a hotspot, and UniFi doesn't name its kind. If only your own people sign in there, that is fine."
			looked = append(looked, "no kind")
		}
		w.found(checkGuests, severity, object, title, detail).
			About(object, one.ID, append([]any{string(severity)}, looked...)...).
			Unclear(doubt)
	}
	return nil
}

func (w *walk) end() {
	for i := range w.Findings {
		f := &w.Findings[i]
		f.Unclear(w.labels[f.ID+checks.ObjectName(f.Object)] > 1) // two with one name, and a server would keep only the last
	}
	if len(w.unknownState) > 0 {
		w.gap("UniFi gives a state that the relay doesn't know for: "+names(w.unknownState)+".", checkAway)
	}
	if len(w.unknownSupport) > 0 {
		w.gap("UniFi doesn't say whether it still supports: "+names(w.unknownSupport)+".", checkUnsupported)
	}
	if len(w.unknownPage) > 0 {
		w.gap("UniFi names something that comes first when somebody joins these, and the relay doesn't know what it is or whether they are for guests: "+names(w.unknownPage)+".", checkOpen, checkGuests)
	}
	if len(w.besideNoKind) > 0 {
		w.gap("These are in one network with a hotspot whose kind UniFi doesn't name, so the relay doesn't know whether only guests are in there: "+names(slices.Compact(w.besideNoKind))+".", checkGuests)
	}
	if len(w.unknownProtection) > 0 {
		w.gap("The relay doesn't know how these are protected: "+names(w.unknownProtection)+".", checkOpen, checkGuests)
	}
	if all := slices.Compact(w.unknownNetwork); len(all) > 0 {
		w.gap("UniFi doesn't name every network that matters here, so the relay can't tell whether others are in the same one: "+names(all)+".", checkGuests)
	}
	if len(w.noDefault) > 0 {
		w.gap("UniFi doesn't name exactly one default network, and whatever has no other network is there. So the relay can't tell whether these lead into it: "+names(w.noDefault)+".", checkGuests)
	}
	if len(w.nearNoKind) > 0 {
		w.Notes = append(w.Notes, "UniFi doesn't name the kind of these hotspots, so the review treats each like one for guests: "+names(w.nearNoKind)+". Other WiFis lead into the network of the access points, and UniFi doesn't say which one that is. If guests sign in at the hotspot, look whether the hotspot leads into the network of the access points, too.")
	}
	if len(w.nearAccessPoints) > 0 {
		w.Notes = append(w.Notes, "Other WiFis lead into the network of the access points, and UniFi doesn't say which one that is. So look whether it is the one that these WiFis for guests lead into: "+names(w.nearAccessPoints)+".")
	}
	if len(w.nearNoKind)+len(w.nearAccessPoints) > 0 {
		w.unread = append(w.unread, "whether some guests share the network of the access points")
	}
	if len(w.passing) > 0 {
		w.Notes = append(w.Notes, "Not online now, but busy or waiting for somebody: "+names(w.passing)+".")
	}
	if len(w.onlyWPA2) > 0 {
		w.Notes = append(w.Notes, "Protected with WPA2 only: "+names(w.onlyWPA2)+". That is fine with a long password. UniFi can offer WPA2 and WPA3 at the same time.")
	}
	w.Notes = append(w.Notes, "The relay only read what UniFi says about itself. No finding does not mean that everything is fine.")
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func names(all []string) string {
	if n := len(all) - shownNames; n > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(all[:shownNames], ", "), n)
	}
	return strings.Join(all, ", ")
}

func (c *Connector) reviewTool() *sdk.Tool {
	return sdk.MustTool("review_wifi", "Review WiFi and its devices",
		forUniFi+"What should worry me? Looks for WiFi networks without a password, guests in a network that others use too, devices that are not online or that UniFi doesn't support any more, and newer firmware. "+
			"Findings come worst first; why each matters and how to fix it stands once for each check. not_checked names what could not be looked at: tell the user, and also what notes says about guests. The rules of the gateway are not in it.",
		sdk.Read, func(ctx context.Context, a ReviewArgs) (any, error) {
			if a.Offset < 0 || a.Limit < 0 {
				return nil, errNegative
			}
			r, err := c.Review(ctx, a.Device)
			if err != nil {
				return nil, err
			}
			from, to := part(len(r.Findings), a.Offset, a.Limit)
			r.Offset, r.More = a.Offset, to < len(r.Findings)
			r.Findings = r.Findings[from:to]
			if fingerprint := sdk.Fingerprint(ctx); fingerprint != nil {
				r.Findings = checks.WithObjects(ctx, r.Device, r.Findings, fingerprint)
			}
			return r, nil
		})
}

// ReviewArgs are the arguments of the review.
type ReviewArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many findings. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many findings. Default 100, at most 500."`
}
