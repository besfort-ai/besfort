// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Looked is what the relay found for one name.
type Looked struct {
	Name          string   `json:"name"`
	Result        string   `json:"result"`
	Veeam         []string `json:"names_in_veeam,omitempty"`
	More          int      `json:"more_names_in_veeam,omitempty"`
	LastRunFailed bool     `json:"last_run_failed,omitempty"`

	oneSide  bool // only one of the two names has a domain
	noNumber bool // Veeam names no number of copies
}

// Lookup is the answer for all names.
type Lookup struct {
	Device  string         `json:"device"`
	Results map[string]int `json:"results"`
	Items   []Looked       `json:"items"`
	Notes   []string       `json:"notes"`
}

// What the relay can say about a name, with what to look at first.
const (
	notFound   = "not found"
	withNoCopy = "in a backup, but without a copy"
	maybe      = "maybe"
	inABackup  = "in a backup"
)

var worst = []string{notFound, withNoCopy, maybe, inABackup}

const (
	// mostNames is how many names one question can have. They all stand in the record of the call.
	mostNames = 100
	// longestName is more than any computer or DNS name has.
	longestName = 255
	// alike is how many names from Veeam stand beside one that is only maybe the same.
	alike = 5
)

var (
	errNames    = &sdk.ArgError{Err: fmt.Errorf("names must hold from 1 to %d names. Ask again for the others", mostNames)}
	errOddNames = &sdk.ArgError{Err: errors.New("each of the names must have a letter or a digit, and at most 255 characters")}
)

// spelled is a name, ready to be compared. host and domain are its parts, and domain is empty when nothing in the name is
// surely one: names in Veeam are free text, and "dc01.old" is not the computer dc01.
type spelled struct {
	whole, host, domain string
	first               string // everything in front of the first dot
}

var (
	hostRE   = regexp.MustCompile(`^[a-z0-9_-]+$`)
	domainRE = regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z0-9-]*[a-z][a-z0-9-]*$`)
)

func spell(name string) spelled {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	out := spelled{whole: name, host: name, first: name}
	if _, err := netip.ParseAddr(name); err == nil {
		return out
	}
	first, rest, _ := strings.Cut(name, ".")
	if out.first = cmp.Or(first, name); hostRE.MatchString(first) && domainRE.MatchString(rest) {
		out.host, out.domain = first, rest
	}
	return out
}

// words are the parts of a name, such as "dc01" and "old" in "DC01 (old)".
func words(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// holds reports whether these words stand in the others, one after the other.
func holds(all, part []string) bool {
	for i := 0; len(part) > 0 && i+len(part) <= len(all); i++ {
		if slices.Equal(all[i:i+len(part)], part) {
			return true
		}
	}
	return false
}

// Only these platforms of Veeam are machines. It also has some for databases, tapes, file shares, directories in a cloud and
// so on, and one that the relay doesn't know can be anything.
var (
	virtual = []string{
		"VMware", "HyperV", "CloudDirector", "AWS", "AzureCompute", "GCE", "Nutanix", "Proxmox", "Xen", "HpeVme", "ScaleComputing", "OVirtKvm", "SangforHci",
		"KubeVirt", "OpenNebula", "Platform9", "VergeIo", "RedHatOpenStack", "Virtuozzo",
	}
	physical = []string{"WindowsPhysical", "LinuxPhysical", "LinuxPhysicalPpc", "MacPhysical", "UnixPhysical", "IbmAix", "SolarisIntel", "SolarisSparc"}
)

// machine reports whether this is surely one. On a virtual platform there are also templates, and groups of machines.
func (o object) machine() bool {
	return slices.Contains(physical, o.Platform) || slices.Contains(virtual, o.Platform) && o.Type == "VM"
}

// known is a machine in Veeam's backups, ready to be compared.
type known struct {
	object
	spelled
	shown string
	words []string
}

// count adds up what Veeam says about the machines that are a hit.
type count struct {
	names                    []string
	copies, noNumber, failed bool
}

func (c *count) add(k known) {
	if !slices.Contains(c.names, k.whole) {
		c.names = append(c.names, k.whole)
	}
	c.copies = c.copies || k.Copies != nil && *k.Copies > 0
	c.noNumber = c.noNumber || k.Copies == nil
	c.failed = c.failed || k.Failed != nil && *k.Failed
}

// compare looks for one name. A hit is the same name, or the only one with the same host where one side has no domain. All the
// rest that is alike is only maybe the same machine, and so is what isn't surely a machine, such as a file share or a
// template: only a person can tell. asked are all the names of the question.
func compare(name string, n spelled, asked []spelled, all []known) Looked {
	out := Looked{Name: name, Result: notFound}
	parts := words(n.first)
	var same, half count      // machines with the same name, and those where only one side has a domain
	var near, longer []string // names in Veeam with the same host, and those that only hold the name
	put := func(to *[]string, k known) {
		if !slices.Contains(near, k.shown) && !slices.Contains(*to, k.shown) {
			*to = append(*to, k.shown)
		}
	}
	// One name in Veeam can't be two computers.
	unsure := slices.ContainsFunc(asked, func(a spelled) bool {
		return a.host == n.host && a.domain != n.domain && a.domain != "" && n.domain != ""
	})
	for _, k := range all {
		switch {
		case k.whole == n.whole && k.machine():
			same.add(k)
		case k.first == n.first:
			put(&near, k)
			if k.host == n.host && k.domain != n.domain {
				if k.domain != "" && n.domain != "" {
					unsure = true
				} else if k.machine() {
					half.add(k)
				}
			}
		}
	}
	for _, k := range all {
		if k.first != n.first && holds(k.words, parts) {
			put(&longer, k)
		}
	}
	if len(same.names) > 0 { // a template with the very same name says nothing new
		near = slices.DeleteFunc(near, func(s string) bool { return spell(s).whole == n.whole })
	}
	slices.Sort(near)
	slices.Sort(longer)
	hit := same
	if len(same.names) == 0 && len(half.names) == 1 && !unsure {
		hit, out.oneSide = half, true
	}
	switch {
	case len(hit.names) > 0:
		if out.Result, out.LastRunFailed, longer = inABackup, hit.failed, nil; !hit.copies {
			if out.noNumber = hit.noNumber; !hit.noNumber {
				out.Result = withNoCopy
			}
		}
	case len(near)+len(longer) > 0:
		out.Result = maybe
	}
	names := append(near, longer...)
	out.Veeam = names[:min(len(names), alike)]
	out.More = len(names) - len(out.Veeam)
	return out
}

// lookup says for each name whether Veeam has a machine with it in a backup. It compares names and nothing else.
func (c *Client) lookup(ctx context.Context, names []string) (*Lookup, error) {
	if len(names) == 0 || len(names) > mostNames {
		return nil, errNames
	}
	hide := guard.HideIn(ctx, c.hide)
	asked, forms := []string{}, []spelled{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if len(words(name)) == 0 || len(name) > longestName {
			return nil, errOddNames
		}
		// Veeam's names are compared as the answers show them, so this one has to look the same.
		if form := spell(hide.Text(name)); !slices.Contains(forms, form) {
			asked, forms = append(asked, name), append(forms, form)
		}
	}
	objects, err := list[object](ctx, c, objectsPath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return nil, err
	}
	all, hidden := []known{}, 0
	for _, o := range objects {
		// A hidden name can't be found, because a hit would tell what is in it.
		clean, reason := guard.Text(ctx, o.Name)
		if reason != "" || strings.TrimSpace(clean) == "" {
			hidden++
			continue
		}
		clean = strings.TrimSpace(hide.Text(clean))
		all = append(all, known{object: o, spelled: spell(clean), shown: clean, words: words(clean)})
	}
	out := &Lookup{Device: c.name, Results: map[string]int{}, Items: []Looked{}}
	oneSide, noNumber := 0, 0
	for i, name := range asked {
		one := compare(name, forms[i], forms, all)
		out.Results[one.Result]++
		if one.oneSide {
			oneSide++
		}
		if one.noNumber {
			noNumber++
		}
		out.Items = append(out.Items, one)
	}
	slices.SortStableFunc(out.Items, func(a, b Looked) int {
		return cmp.Or(slices.Index(worst, a.Result)-slices.Index(worst, b.Result), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	if len(objects) == 0 {
		out.Notes = append(out.Notes, "The server names no machine with a backup. That doesn't prove that there is none: maybe the application of the relay may not see it.")
	}
	if n := out.Results[notFound]; n > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Not found: %d. That doesn't prove that they have no backup: they can have another name in Veeam, or be in the backup of another program or server. Ask the person before you say so.", n))
	}
	if n := out.Results[maybe]; n > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Maybe: %d. Veeam has a name that is alike, or something with this name that isn't surely a machine, such as a file share, a template or a database. Don't say that they have a backup: show the names and let the person decide.", n))
	}
	if oneSide > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Same name, but only one side has a domain: %d. It can be another computer, so show the name in Veeam, too.", oneSide))
	}
	if noNumber > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("In a backup, but Veeam doesn't say how many copies there are: %d. Maybe there is none.", noNumber))
	}
	if hidden > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Names in Veeam that are empty or that the relay hides: %d. It compared none of them, so one of these machines can be there.", hidden))
	}
	out.Notes = append(out.Notes, "The relay compared names and nothing else. \"in a backup\" doesn't say how old the newest copy is, whether it is a good one, or whether the whole machine is in it: list_backed_up_machines says more.")
	return out, nil
}
