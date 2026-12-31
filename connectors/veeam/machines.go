// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/guard"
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
	own        string // whose copy a copy in the list of all of them is, or empty when that isn't sure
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
	// atATime is how many of these questions run at the same time.
	atATime = 4
	// mostPages is how many parts of the list of all copies the relay reads. The newest ones come first.
	mostPages = 5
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
	all, owners, err := c.machinesWithBackup(ctx)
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
	if out.Items, err = c.newestOf(ctx, k, shown, owners, askTime, false); err != nil {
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
	if out.States[goodCopy]+out.States[noCheck] > 0 {
		out.Notes = append(out.Notes, "A good copy can be on a disk that isn't there. "+notSeen)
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
func (c *Client) newestOf(ctx context.Context, k *clock, all []object, owners map[string]int, limit time.Duration, goOn bool) ([]Machine, error) {
	ends := time.Now().Add(limit)
	if end, ok := ctx.Deadline(); ok {
		if two := time.Now().Add(time.Until(end) / 3 * 2); two.Before(ends) {
			ends = two
		}
	}
	out := []Machine{}
	answers, refused, inRow := 0, 0, 0
	known, err := c.latest(ctx, k, all, owners, ends)
	if stopped := ctx.Err(); stopped != nil {
		return nil, cmp.Or(err, stopped)
	}
	careful := err != nil // the questions for single machines say what is wrong
	asked := map[int]*question{}
	for i, o := range all {
		q := asked[i]
		if one, ok := known[o.own]; ok {
			q = &question{one: &one}
		}
		if q == nil && canAsk(o) && (!goOn || inRow < noUse) && time.Now().Before(ends) {
			next := atATime
			if careful || inRow > 0 { // a server that refuses gets one question at a time
				next = 1
			}
			for j := i; j < len(all) && next > 0; j++ {
				if _, ok := known[all[j].own]; !ok && canAsk(all[j]) {
					asked[j] = &question{}
					next--
				}
			}
			c.ask(ctx, all, asked)
			q = asked[i]
		}
		m := Machine{Name: o.Name, Kind: cmp.Or(o.Type, notKnown), Platform: cmp.Or(o.Platform, notKnown), Copies: o.Copies, LastRunFailed: o.Failed}
		var no *statusError
		switch {
		case o.Copies != nil && *o.Copies == 0:
			m.State = noCopy
		case !canAsk(o):
			m.State, m.Reason = notComplete, "Veeam sent an ID that the relay doesn't put into a question"
		case goOn && inRow >= noUse:
			m.State, m.Reason = notComplete, "the server refused the questions before it, so the relay asked no more"
		case q == nil:
			m.State, m.Reason = notComplete, noTime
		default:
			switch err := c.newest(k, o, &m, q); {
			case err == nil:
				answers, inRow, careful = answers+1, 0, false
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

// canAsk is false for an ID that doesn't go into a question, and for a machine without any copy.
func canAsk(o object) bool {
	return uuid.MatchString(o.ID) && uuid.MatchString(o.Backup) && (o.Copies == nil || *o.Copies != 0)
}

// restorePoint is a copy, as Veeam sends it.
type restorePoint struct {
	ID         string `json:"id"`
	Backup     string `json:"backupId"`
	Name       string `json:"name"`
	PlatformID string `json:"platformId"`
	Created    string `json:"creationTime"`
	Malware    string `json:"malwareStatus"`
	Type       string `json:"type"`
	// Not in every answer.
	Corrupted  bool `json:"isCorrupted"`
	Incomplete bool `json:"isIncomplete"`
}

// owner says whose copy it is. Empty means that nobody knows.
func owner(backup, name, platform string) string {
	if backup == "" || strings.TrimSpace(name) == "" || platform == "" {
		return ""
	}
	return strings.Join([]string{strings.ToLower(backup), name, strings.ToLower(platform)}, "\x00")
}

// machinesWithBackup is the whole list, and says for each one whether it is the only one with its name and platform in its
// backup. owners are all of them.
func (c *Client) machinesWithBackup(ctx context.Context) (all []object, owners map[string]int, err error) {
	if all, err = list[object](ctx, c, objectsPath, url.Values{"orderColumn": {"Name"}}); err != nil {
		return nil, nil, err
	}
	owners = map[string]int{}
	for _, o := range all {
		owners[owner(o.Backup, o.Name, o.PlatformID)]++
	}
	for i, o := range all {
		if own := owner(o.Backup, o.Name, o.PlatformID); owners[own] == 1 {
			all[i].own = own
		}
	}
	return all, owners, nil
}

// latest reads the list of all good copies, newest first, until it has one for each of these machines, or has read mostPages
// parts, or the time is over. A machine whose copy it can't tell for sure, or doesn't reach, is asked for alone. The same for one
// whose last run failed or whose copy is old: maybe that copy is of another machine that had this name. So it is no error when
// the list is of no use, only when a request for it fails.
func (c *Client) latest(ctx context.Context, k *clock, machines []object, owners map[string]int, ends time.Time) (map[string]restorePoint, error) {
	missing := map[string]bool{}
	for _, o := range machines {
		if canAsk(o) && !o.maybeShare() && o.own != "" && (o.Failed == nil || !*o.Failed) {
			missing[o.own] = true
		}
	}
	found := map[string]restorePoint{}
	if len(missing) <= atATime {
		return found, nil
	}
	unclear := map[string]bool{}
	last, read, before := restorePoint{}, 0, 0
	for page := 0; page < mostPages && len(missing) > 0 && time.Now().Before(ends); page++ {
		var answer copies
		if _, err := c.get(ctx, copiesPath, url.Values{
			"isCorruptedFilter": {"false"}, "isIncompleteFilter": {"false"},
			"limit": {strconv.Itoa(atOnce)}, "orderAsc": {"false"}, "orderColumn": {"CreationTime"}, "skip": {strconv.Itoa(max(read-1, 0))},
		}, maxAnswer, &answer); err != nil {
			return found, err
		}
		if answer.Data == nil || answer.Pages == nil || answer.Pages.Total == nil || *answer.Pages.Total < before {
			return found, nil
		}
		before = *answer.Pages.Total
		data := *answer.Data
		if read > 0 { // each part begins with the last copy of the one before. Otherwise the list has moved
			if len(data) == 0 || data[0].ID == "" || data[0].ID != last.ID {
				return found, nil
			}
			data = data[1:]
		}
		for _, one := range data {
			at, zone, ok := parse(one.Created)
			was, _, _ := parse(last.Created)
			switch {
			case !ok || !zone || k.now().Sub(at) > oldCopy: // the time is of no use, or this copy and all that follow are old
				return found, nil
			case last.Created != "" && at.After(was): // it isn't in this order, so nothing in it is sure to be the newest
				return nil, nil
			}
			last = one
			own, backup := owner(one.Backup, one.Name, one.PlatformID), strings.ToLower(one.Backup)
			if owners[own] == 0 { // maybe a machine that had another name by then, so what follows may not be its newest
				unclear[backup] = true
			}
			if missing[own] {
				delete(missing, own)
				if !unclear[backup] {
					found[own] = one
				}
			}
		}
		maps.DeleteFunc(missing, func(own string, _ bool) bool {
			backup, _, _ := strings.Cut(own, "\x00")
			return unclear[backup]
		})
		if read += len(data); len(data) == 0 || read >= before {
			break
		}
	}
	return found, nil
}

// copies is a list of copies, as Veeam sends it.
type copies struct {
	Data  *[]restorePoint `json:"data"`
	Pages *pages          `json:"pagination"`
}

type pages struct {
	Total *int `json:"total"`
}

// question is the one for the newest copy of one machine, and its answer.
type question struct {
	answer copies
	err    error
	one    *restorePoint // from the list of all copies, without a question
	done   bool
}

// ask sends the questions that are not done yet at the same time, and waits for all answers. The number of a question is that of
// its machine.
//
// It asks for a copy in one backup that isn't corrupted or incomplete. Without the backup in the question, Veeam answers for
// all backups of the machine.
func (c *Client) ask(ctx context.Context, machines []object, questions map[int]*question) {
	var all sync.WaitGroup
	for i, q := range questions {
		if q.done {
			continue
		}
		q.done = true
		o := machines[i]
		all.Go(func() {
			defer func() {
				if v := recover(); v != nil { // the caller can't catch it here
					q.err = c.failed(http.MethodGet, copiesPath, &crash.Error{Place: crash.Where(v)})
				}
			}()
			_, q.err = c.get(ctx, copiesPath, url.Values{
				"backupIdFilter": {o.Backup}, "backupObjectIdFilter": {o.ID}, "isCorruptedFilter": {"false"}, "isIncompleteFilter": {"false"},
				"limit": {"1"}, "orderAsc": {"false"}, "orderColumn": {"CreationTime"}, "skip": {"0"},
			}, maxAnswer, &q.answer)
		})
	}
	all.Wait()
}

// newest reads the answer for one machine.
func (c *Client) newest(k *clock, o object, m *Machine, q *question) error {
	if q.err != nil {
		return q.err
	}
	answer := q.answer
	if q.one != nil {
		one := 1
		answer.Data, answer.Pages = &[]restorePoint{*q.one}, &pages{&one}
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
