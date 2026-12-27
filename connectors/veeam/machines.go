// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/guard"
)

// Machine is a machine, a share or the like in one backup, and its newest copy that Veeam calls neither corrupted nor
// incomplete. State says whether it is a good one.
type Machine struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Platform      string `json:"platform"`
	State         string `json:"state"`
	Copies        *int   `json:"copies,omitempty"`
	Newest        string `json:"newest_copy,omitempty"`
	NewestSent    string `json:"newest_copy_as_sent,omitempty"`
	AgeHours      *int   `json:"age_hours,omitempty"`
	Malware       string `json:"malware_mark,omitempty"`
	LastRunFailed *bool  `json:"last_run_failed,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// Machines is a part of the list of machines.
type Machines struct {
	Device     string         `json:"device"`
	ServerTime string         `json:"server_time"`
	States     map[string]int `json:"states"`
	Page
	Items []Machine `json:"items"`
	Notes []string  `json:"notes,omitempty"`
}

// What a machine has. Good is only a copy that is a backup by its type, that Veeam calls neither corrupted nor incomplete,
// and marks as clean.
const (
	goodCopy    = "good copy"
	markedCopy  = "copy with a malware mark"
	brokenCopy  = "copy that Veeam calls corrupted or incomplete"
	snapshot    = "snapshot or the like, not a backup"
	noCheck     = "copy, not checked for corruption"
	noGoodCopy  = "no good copy"
	noCopy      = "no copy"
	notComplete = "not complete"
)

// shares is the platform of file shares and the like. Veeam doesn't look there for corrupted copies when the relay asks
// for good ones.
const shares = "UnstructuredData"

// object is a machine in one backup, as Veeam sends it.
type object struct {
	ID       string `json:"id"`
	Backup   string `json:"backupId"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Platform string `json:"platformName"`
	Copies   *int   `json:"restorePointsCount"`
	// What the machine is on its platform. It is the same in each backup.
	PlatformID string `json:"platformId"`
	ObjectID   string `json:"objectId"`
	Failed     *bool  `json:"lastRunFailed"`
}

// id is for one entry of the list. Veeam gives a machine the same ID in each backup that holds it.
func (o object) id() string {
	if o.ID == "" {
		return ""
	}
	return o.ID + " " + o.Backup
}

// maybeShare is also true when nobody knows the platform.
func (o object) maybeShare() bool { return o.Platform == shares || o.Platform == "" }

// urgent puts first what has no copy at all, and then what failed last time. That stands in the list without a question
// for each machine.
func (o object) urgent() int {
	switch {
	case o.Copies != nil && *o.Copies == 0:
		return 0
	case o.Failed != nil && *o.Failed:
		return 1
	}
	return 2
}

const (
	// usualMachines and mostMachines are how many machines are in one answer. Each one is a question to the server.
	usualMachines = 50
	mostMachines  = 200
	// askTime is how long the relay asks for machines. The rest of them is then not complete.
	askTime = 45 * time.Second
	// noUse is after how many refused questions, with no answer before, the relay gives up.
	noUse = 10
)

// uuid is the form of the IDs that go into a question.
var uuid = regexp.MustCompile(`^` + uuidForm + `$`)

const uuidForm = `[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`

// hiddenName is in every answer to a search, so that it says nothing about one of the entries.
const hiddenName = "A name that the relay hides can't be found."

// named says whether a name has this text in it. A hidden name can't be found, because a hit would tell what is in it.
func (c *Client) named(ctx context.Context, name, search string) bool {
	clean, reason := guard.Text(ctx, name)
	return reason == "" && strings.Contains(strings.ToLower(guard.HideIn(ctx, c.hide).Text(clean)), strings.ToLower(search))
}

func (c *Client) machines(ctx context.Context, search string, offset, limit int) (*Machines, error) {
	k, err := c.clock(ctx)
	if err != nil {
		return nil, err
	}
	all, err := list[object](ctx, c, objectsPath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return nil, err
	}
	var more []string
	switch {
	case len(all) == 0:
		more = append(more, "The server names no machine with a backup. That doesn't prove that there is none: maybe the application of the relay may not see it.")
	case search != "":
		all = slices.DeleteFunc(all, func(o object) bool { return !c.named(ctx, o.Name, search) })
		if len(all) == 0 {
			more = append(more, "No name in the list has this text. That doesn't prove that the machine has no backup: maybe it has another name there.")
		}
	}
	if search != "" {
		more = append(more, hiddenName)
	}
	slices.SortFunc(all, func(a, b object) int {
		return cmp.Or(a.urgent()-b.urgent(), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	shown, page := part(all, offset, min(cmp.Or(limit, usualMachines), mostMachines))
	out := &Machines{Device: c.name, ServerTime: k.String(), States: map[string]int{}, Page: page}
	if out.Items, err = c.newestOf(ctx, k, shown, askTime, false); err != nil {
		return nil, err
	}
	files := 0
	for i, m := range out.Items {
		if shown[i].maybeShare() {
			files++
		}
		out.States[m.State]++
	}
	out.Notes = append(k.notes(), more...)
	if left := page.Total - page.Offset - len(shown); left > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Not looked at in this answer: %d more. Ask again with offset %d. The order changes when a run ends in between.", left, page.Offset+len(shown)))
	}
	if n := out.States[notComplete]; n > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Machines that the relay could not look at: %d. Nobody knows from this answer whether they have a good copy.", n))
	}
	if n := out.States[markedCopy] + out.States[brokenCopy] + out.States[snapshot]; n > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Newest copies with a malware mark, called corrupted or incomplete, or only a snapshot or the like: %d. Don't call them good. Maybe there is an older good one: the relay didn't look for it.", n))
	}
	if files > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("File shares, or maybe one: %d. The question for copies that aren't corrupted doesn't count for them.", files))
	}
	return out, nil
}

// newestOf asks for the newest copy of each of them. What the time doesn't reach, or Veeam refuses, is not complete. With
// goOn, that also goes for a question without a whole answer, and nothing but a stop is an error.
func (c *Client) newestOf(ctx context.Context, k *clock, all []object, limit time.Duration, goOn bool) ([]Machine, error) {
	ends := time.Now().Add(limit)
	if end, ok := ctx.Deadline(); ok {
		if two := time.Now().Add(time.Until(end) / 3 * 2); two.Before(ends) {
			ends = two
		}
	}
	out := []Machine{}
	answers, refused, inRow := 0, 0, 0
	for _, o := range all {
		m := Machine{Name: o.Name, Kind: cmp.Or(o.Type, notKnown), Platform: cmp.Or(o.Platform, notKnown), Copies: o.Copies, LastRunFailed: o.Failed}
		var no *statusError
		switch {
		case o.Copies != nil && *o.Copies == 0:
			m.State = noCopy
		case !uuid.MatchString(o.ID) || !uuid.MatchString(o.Backup):
			m.State, m.Reason = notComplete, "Veeam sent an ID that the relay doesn't put into a question"
		case goOn && inRow >= noUse:
			m.State, m.Reason = notComplete, "the server refused the questions before it, so the relay asked no more"
		case !time.Now().Before(ends):
			m.State, m.Reason = notComplete, noTime
		default:
			switch err := c.newest(ctx, k, o, &m); {
			case err == nil:
				answers, inRow = answers+1, 0
			case ctx.Err() != nil:
				return nil, err
			case errors.As(err, &no): // the others may still have an answer
				inRow++
				if refused++; !goOn && answers == 0 && refused >= noUse {
					return nil, err
				}
				m.State, m.Reason = notComplete, no.Error()
			case errors.Is(err, errOther):
				m.State, m.Reason = notComplete, err.Error()
			case goOn:
				inRow++
				m.State, m.Reason = notComplete, err.Error()
			default:
				return nil, err
			}
		}
		out = append(out, m)
	}
	return out, nil
}

const noTime = "the time was over before the relay asked for it. Ask for fewer machines"

// errOther means that the server answered another question than the one for this machine.
var errOther = errors.New("the answer of Veeam doesn't fit this machine")

// newest asks for the newest copy of one machine in one backup that isn't corrupted or incomplete. Without the backup in
// the question, Veeam answers for all backups of the machine. The answer names only the backup of a copy, and a backup can
// hold many machines. So one list for all of them could not say whose copy it is.
func (c *Client) newest(ctx context.Context, k *clock, o object, m *Machine) error {
	var answer struct {
		Data *[]struct {
			Backup  string `json:"backupId"`
			Created string `json:"creationTime"`
			Malware string `json:"malwareStatus"`
			Type    string `json:"type"`
			// Not in every answer.
			Corrupted  bool `json:"isCorrupted"`
			Incomplete bool `json:"isIncomplete"`
		} `json:"data"`
		Pages *struct {
			Total *int `json:"total"`
		} `json:"pagination"`
	}
	if _, err := c.get(ctx, copiesPath, url.Values{
		"backupIdFilter": {o.Backup}, "backupObjectIdFilter": {o.ID}, "isCorruptedFilter": {"false"}, "isIncompleteFilter": {"false"},
		"limit": {"1"}, "orderAsc": {"false"}, "orderColumn": {"CreationTime"}, "skip": {"0"},
	}, maxAnswer, &answer); err != nil {
		return err
	}
	if answer.Data == nil || answer.Pages == nil || answer.Pages.Total == nil {
		return c.failed(http.MethodGet, copiesPath, fmt.Errorf("%w: it has no list", ErrIncomplete))
	}
	found, total := *answer.Data, *answer.Pages.Total
	if len(found) != min(total, 1) {
		return fmt.Errorf("%w: it has %d copies and names %d", errOther, len(found), total)
	}
	if total == 0 {
		m.State = noGoodCopy
		if o.maybeShare() { // nobody knows what the question for good copies means there
			m.State = notKnown
		}
		return nil
	}
	one := found[0]
	if !strings.EqualFold(one.Backup, o.Backup) {
		return fmt.Errorf("%w: the copy is in another backup", errOther)
	}
	m.Newest, m.NewestSent = k.when(one.Created, true)
	if m.Newest == "" {
		m.Newest = notKnown
	}
	if at, zone, ok := parse(one.Created); ok && zone && m.NewestSent == "" {
		hours := int(max(k.at.Sub(at), 0) / time.Hour)
		m.AgeHours = &hours
	}
	marked := slices.Contains([]string{"Suspicious", "Infected", "Informative"}, one.Malware)
	if m.Malware = one.Malware; !marked && one.Malware != "Clean" {
		m.Malware = notKnown
	}
	switch {
	case one.Corrupted || one.Incomplete:
		m.State = brokenCopy
	case marked:
		m.State = markedCopy
	case one.Type == "Snapshot" || one.Type == "Cdp":
		m.State = snapshot
	case m.Malware == notKnown || !slices.Contains([]string{"Full", "Increment", "Rollback"}, one.Type):
		m.State = notKnown
	case o.maybeShare():
		m.State = noCheck
	default:
		m.State = goodCopy
	}
	return nil
}
