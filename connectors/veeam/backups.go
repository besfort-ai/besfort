// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/guard"
)

// Page says which part of a list an answer holds.
type Page struct {
	Total  int  `json:"total"`
	Offset int  `json:"offset"`
	More   bool `json:"more"`
}

// part returns this part of all.
func part[T any](all []T, offset, limit int) ([]T, Page) {
	from := min(offset, len(all))
	to := min(from+min(cmp.Or(limit, 100), 500), len(all))
	return all[from:to], Page{Total: len(all), Offset: offset, More: to < len(all)}
}

// Job is one job and how its last run ended.
type Job struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	LastResult string `json:"last_result"`
	LastRun    string `json:"last_run,omitempty"`
	LastSent   string `json:"last_run_as_sent,omitempty"`
	NextRun    string `json:"next_run,omitempty"`
	NextSent   string `json:"next_run_as_sent,omitempty"`
	After      string `json:"runs_after,omitempty"`
	Objects    *int   `json:"objects,omitempty"`
	Storage    string `json:"storage,omitempty"`
}

// Jobs is a part of the list of jobs.
type Jobs struct {
	Device     string         `json:"device"`
	ServerTime string         `json:"server_time"`
	Results    map[string]int `json:"results"`
	Page
	Items []Job    `json:"items"`
	Notes []string `json:"notes,omitempty"`
}

const stillRunning = "still running"

// jobState is a job as Veeam sends it. The description is left out: Veeam writes the name of an account into it.
type jobState struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	LastResult string `json:"lastResult"`
	LastRun    string `json:"lastRun"`
	NextRun    string `json:"nextRun"`
	NextPolicy string `json:"nextRunPolicy"` // when it runs next, in words
	Storage    string `json:"repositoryName"`
	Objects    *int   `json:"objectsCount"`
	After      *struct {
		Name string `json:"jobName"`
	} `json:"runAfterJob"`
}

func (j jobState) id() string { return j.ID }

// lastResult is how the last run ended. While a job runs, no word says how this run ends: the time beside it is the one of
// this run, so a result from before would look like a new one.
func (j jobState) lastResult() string {
	known := slices.Contains([]string{"Success", "Warning", "Failed", "None"}, j.LastResult)
	switch {
	case known && slices.Contains([]string{"Running", "Starting", "Stopping"}, j.Status):
		return stillRunning
	case !known || j.LastResult == "Success" && j.status() == notKnown: // maybe a word for a job that runs
		return notKnown
	case j.LastResult == "None":
		return "none"
	}
	return j.LastResult
}

// status is Disabled also for a job that ran before somebody disabled it. Veeam then still says Stopped, and names a next run.
// The other words are treated in the same way. One that runs right now keeps its own.
func (j jobState) status() string {
	if j.NextPolicy == "<Disabled>" && slices.Contains([]string{"Stopped", "Inactive", "Idle", "Enabled"}, j.Status) {
		return "Disabled"
	}
	switch j.Status {
	case "Running", "Inactive", "Disabled", "Enabled", "Stopping", "Stopped", "Starting", "Idle":
		return j.Status
	}
	return notKnown
}

func (c *Client) jobs(ctx context.Context, offset, limit int) (*Jobs, error) {
	k, err := c.clock(ctx)
	if err != nil {
		return nil, err
	}
	all, err := list[jobState](ctx, c, jobsPath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, func(a, b jobState) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	out := &Jobs{Device: c.name, ServerTime: k.String(), Results: map[string]int{}, Items: []Job{}}
	unclear, disabled := 0, 0
	for _, j := range all {
		result, status := j.lastResult(), j.status()
		out.Results[result]++
		if result == notKnown || status == notKnown {
			unclear++
		}
		if status == "Disabled" {
			disabled++
		}
	}
	var shown []jobState
	shown, out.Page = part(all, offset, limit)
	for _, j := range shown {
		job := Job{Name: j.Name, Kind: cmp.Or(j.Type, notKnown), Status: j.status(), LastResult: j.lastResult(), Objects: j.Objects, Storage: j.Storage}
		job.LastRun, job.LastSent = k.when(j.LastRun, true)
		if job.Status != "Disabled" { // Veeam still names the time at which it would run
			job.NextRun, job.NextSent = k.when(j.NextRun, false)
		}
		if j.After != nil {
			job.After = j.After.Name
		}
		out.Items = append(out.Items, job)
	}
	out.Notes = k.notes()
	if len(all) == 0 {
		out.Notes = append(out.Notes, "The server names no job. That doesn't prove that there is none: maybe the application of the relay may not see it.")
	}
	if disabled > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Disabled jobs, which don't run by themselves: %d.", disabled))
	}
	if unclear > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Jobs with a status or result that the relay doesn't know: %d. Look at them in Veeam.", unclear))
	}
	return out, nil
}

// The most days that a question for the runs can go back, and how many when it names none.
const (
	mostDays  = 14
	usualDays = 2
)

// Run is what a job did for one machine, one share or the like.
type Run struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Other     bool   `json:"other_kind,omitempty"`
	Result    string `json:"result"`
	State     string `json:"state"`
	Started   string `json:"started,omitempty"`
	StartSent string `json:"started_as_sent,omitempty"`
	Ended     string `json:"ended,omitempty"`
	EndSent   string `json:"ended_as_sent,omitempty"`
	Message   string `json:"message,omitempty"`
}

// Runs is a part of the list of runs.
type Runs struct {
	Device     string         `json:"device"`
	ServerTime string         `json:"server_time"`
	Since      string         `json:"since"`
	Results    map[string]int `json:"results"`
	// OtherResults are those of runs that are not a backup of a whole machine or share.
	OtherResults map[string]int `json:"other_results,omitempty"`
	Page
	Items []Run    `json:"items"`
	Notes []string `json:"notes,omitempty"`
}

// task is a run as Veeam sends it.
type task struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Session string `json:"sessionType"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Part    string `json:"objectType"`
	Created string `json:"creationTime"`
	Ended   string `json:"endTime"`
	Result  struct {
		Result   string `json:"result"`
		Message  string `json:"message"`
		Canceled bool   `json:"isCanceled"`
	} `json:"result"`
}

func (t task) id() string { return t.ID }

// backups are the kinds of runs that are a backup by their name. Veeam has many more kinds, among them copies, log backups
// and clean-ups, and its guide explains none of them. A Success of those says nothing about the backup.
var backups = []string{"BackupJob", "AgentBackup", "AgentOperationBackupNow", "AgentOperationActiveFull", "EndpointBackup", "PlatformBackupJob"}

// A run with an object type is about a database or another part of a machine. Only Directory is also there for a whole share.
// The run of a job for computers has the kind AgentManagement. Only with Directory is that surely the backup of a whole computer.
func (t task) other() bool {
	if t.Session == "AgentManagement" {
		return t.Part != "Directory"
	}
	return t.Part != "" && t.Part != "Directory" || !slices.Contains(backups, t.Session)
}

// The results of a run that are not Veeam's own words.
const (
	canceled    = "canceled"
	notFinished = "not finished"
)

func (t task) state() string {
	switch t.State {
	case "Stopped", "Starting", "Stopping", "Working", "Pausing", "Resuming", "WaitingTape", "Idle", "Postprocessing", "WaitingRepository", "WaitingSlot", "ActionRequired", "CbtMode":
		return t.State
	}
	return notKnown
}

// result is good or bad only when the run is over and Veeam says so.
func (t task) result() string {
	switch state := t.state(); {
	case t.Result.Canceled:
		return canceled
	case state == notKnown:
		return notKnown
	case state != "Stopped":
		return notFinished
	}
	switch t.Result.Result {
	case "Warning", "Failed":
		return t.Result.Result
	case "Success":
		if t.Status == "" || t.Status == "Success" { // Veeam says it twice, and has to agree with itself
			return t.Result.Result
		}
	}
	return notKnown
}

// first are the results in the order of the answer: what somebody has to look at comes first.
var first = []string{"Failed", notKnown, canceled, "Warning", notFinished, "Success"}

func (c *Client) runs(ctx context.Context, days, offset, limit int) (*Runs, error) {
	k, err := c.clock(ctx)
	if err != nil {
		return nil, err
	}
	since := k.at.Add(-time.Duration(days) * 24 * time.Hour).Truncate(time.Second)
	sent, err := list[task](ctx, c, runsPath, url.Values{
		"orderColumn": {"CreationTime"}, "typeFilter": {"Backup"},
		// In the server's own time zone, and always with its number.
		"createdAfterFilter": {since.Format("2006-01-02T15:04:05-07:00")},
	})
	if err != nil {
		return nil, err
	}
	all, other := []task{}, 0
	for _, t := range sent {
		at, zone, ok := parse(t.Created)
		if !zone {
			at = at.Add(12 * time.Hour) // the latest moment this can be anywhere on earth
		}
		if t.Type != "" && t.Type != "Backup" || ok && at.Before(since) {
			other++
			continue
		}
		all = append(all, t)
	}
	slices.SortFunc(all, func(a, b task) int {
		one, _, _ := parse(a.Created)
		two, _, _ := parse(b.Created)
		return cmp.Or(slices.Index(first, a.result())-slices.Index(first, b.result()), two.Compare(one), strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	out := &Runs{Device: c.name, ServerTime: k.String(), Since: since.Format(time.RFC3339), Results: map[string]int{}, OtherResults: map[string]int{}, Items: []Run{}}
	others := 0
	for _, t := range all {
		if t.other() {
			out.OtherResults[t.result()]++
			others++
			continue
		}
		out.Results[t.result()]++
	}
	var shown []task
	shown, out.Page = part(all, offset, limit)
	for _, t := range shown {
		run := Run{Name: t.Name, Kind: cmp.Or(t.Session, notKnown), Other: t.other(), Result: t.result(), State: t.state()}
		run.Started, run.StartSent = k.when(t.Created, true)
		run.Ended, run.EndSent = k.when(t.Ended, true)
		if run.Result != "Success" && t.Result.Message != t.Result.Result {
			run.Message = c.message(ctx, t.Result.Message)
		}
		out.Items = append(out.Items, run)
	}
	out.Notes = k.notes()
	if len(all) == 0 {
		out.Notes = append(out.Notes, "No run found since then. That doesn't mean that there is no backup: a job can run less often, and the application of the relay may not see all of them.")
	}
	if others > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Runs that may be no backup of a whole machine or share, such as copies, backups of logs, clean-ups and parts of a machine: %d. They have other_kind and count only in other_results. A Success there doesn't say that the backup ran.", others))
	}
	if n := out.Results[notKnown] + out.OtherResults[notKnown]; n > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Runs with a state or result that the relay doesn't know, or where Veeam says two different things: %d. Look at them in Veeam.", n))
	}
	if other > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Left out, because the server also sent runs that are older or no backup: %d.", other))
	}
	return out, nil
}

const (
	// longest is how many bytes of a message go out.
	longest = 500
	// tooLong is from where on the relay doesn't even look at a message: looking for secrets in it takes long.
	tooLong = 16 << 10
)

// message is what Veeam says about a run, for an answer. A secret or an address is found before the text is cut, because
// what is left of it after the cut may not look like one any more.
func (c *Client) message(ctx context.Context, s string) string {
	if len(s) > tooLong {
		return "(too long to show, look at it in Veeam)"
	}
	clean, reason := guard.Text(ctx, s)
	if reason != "" {
		return s // the guard takes it out of the answer, and says that it did
	}
	return guard.Cut(guard.HideIn(ctx, c.hide).Text(clean), longest)
}
