// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command publish-release is for a workflow on GitHub that publishes a release of the relay. The number and the text come
// from RELEASE.md, the files from scripts/release.sh. It reads where it runs from the variables that GitHub sets.
//
//	go run ./cmd/publish-release plan             # is this a release, and with which number?
//	go run ./cmd/publish-release ready            # may it be published, and are the files complete?
//	go run ./cmd/publish-release publish          # make the tag and publish
//	go run ./cmd/publish-release publish -dry-run # only say what publish would do
//
// It publishes only for a merge into main, and only when the environment "release" on GitHub allows no other
// branch. That the change was reviewed is looked at in the workflow file, before this runs.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	trial       = "v0.0.0" // the number of a run by hand
	environment = "release"
	longestText = 125000 // GitHub takes no longer text for a release
)

func main() {
	if err := command(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "No release:", err)
		os.Exit(1)
	}
}

func command(args []string) error {
	r := &run{
		api: cmp.Or(os.Getenv("GITHUB_API_URL"), "https://api.github.com"), repo: os.Getenv("GITHUB_REPOSITORY"), token: os.Getenv("GH_TOKEN"),
		event: os.Getenv("GITHUB_EVENT_NAME"), ref: os.Getenv("GITHUB_REF"), commit: os.Getenv("GITHUB_SHA"), number: os.Getenv("NUMBER"),
		text: "RELEASE.md", output: os.Getenv("GITHUB_OUTPUT"), summary: os.Getenv("GITHUB_STEP_SUMMARY"), log: os.Stdout,
	}
	step := ""
	if len(args) > 0 {
		step, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("publish-release "+step, flag.ExitOnError)
	flags.StringVar(&r.files, "files", "dist", "the folder with the files of the release")
	dry := flags.Bool("dry-run", false, "with publish: change nothing, and say what it would do")
	_ = flags.Parse(args) // it exits by itself
	if flags.NArg() > 0 {
		return fmt.Errorf("%q is not known", flags.Arg(0))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	switch {
	case *dry && step != "publish":
		return errors.New("-dry-run is only for publish")
	case step == "plan":
		return r.plan(ctx)
	case step == "ready":
		return r.ready(ctx)
	case step == "publish":
		return r.publish(ctx, *dry)
	}
	return errors.New("say plan, ready or publish")
}

// run is one run of the workflow.
type run struct {
	api, repo, token   string
	event, ref, commit string
	number             string // from the plan, for the later jobs
	text, files        string // RELEASE.md, and the folder with the files
	output, summary    string // where GitHub reads the results of a step, and the text for its page
	log                io.Writer
}

func (r *run) say(format string, args ...any) { fmt.Fprintf(r.log, format+"\n", args...) }

var (
	headRE   = regexp.MustCompile(`^# (v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))\n`)
	numberRE = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)$`)
)

// parseRelease splits RELEASE.md into the number in its first line and the text below.
func parseRelease(file string) (number, text string, err error) {
	m := headRE.FindStringSubmatch(file)
	if m == nil {
		return "", "", errors.New("the first line of RELEASE.md must be the number, such as \"# v0.1.0\"")
	}
	text = strings.TrimSpace(file[len(m[0]):]) + "\n"
	switch {
	case m[1] == trial:
		return "", "", fmt.Errorf("%s in RELEASE.md is the number of a run by hand, not of a release", trial)
	case text == "\n":
		return "", "", errors.New("RELEASE.md has no text below the number")
	case !utf8.ValidString(text):
		return "", "", errors.New("RELEASE.md is not UTF-8")
	case utf8.RuneCountInString(text) > longestText:
		return "", "", fmt.Errorf("the text in RELEASE.md is longer than the %d characters that GitHub takes", longestText)
	}
	return m[1], text, nil
}

func (r *run) readText() (number, text string, err error) {
	file, err := os.ReadFile(r.text)
	if err != nil {
		return "", "", err
	}
	return parseRelease(string(file))
}

// plan tells the other jobs the number, and whether they have something to do.
func (r *run) plan(ctx context.Context) error {
	number, text, err := r.readText()
	if err != nil {
		return err
	}
	if r.event == "workflow_dispatch" {
		if r.ref != "refs/heads/main" {
			return fmt.Errorf("a run by hand starts from main, not from %s", r.ref)
		}
		r.say("A run by hand: everything gets the number %s, and nothing is published. RELEASE.md names %s.", trial, number)
		return r.tell(trial, true)
	}
	if err := r.merged(); err != nil {
		return err
	}
	var published release
	if found, err := r.get(ctx, "releases/tags/"+number, &published); err != nil {
		return err
	} else if found {
		r.say("%s is published already, so there is nothing to do. A new release needs a new number in RELEASE.md.", number)
		return r.tell(number, false)
	}
	if err := r.usable(ctx, number); err != nil {
		return err
	}
	if err := r.guarded(ctx); err != nil {
		return err
	}
	if err := add(r.summary, fmt.Sprintf("# Besfort relay %s\n\nFrom commit %s. This is the text of the release:\n\n---\n\n%s\n---\n\n", number, r.commit, text)); err != nil {
		return err
	}
	r.say("%s, from commit %s.", number, r.commit)
	return r.tell(number, true)
}

func (r *run) tell(number string, work bool) error {
	return add(r.output, fmt.Sprintf("number=%s\ngo=%t\n", number, work))
}

func add(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

// compare says which of two numbers is the higher one. Both have the form of numberRE.
func compare(a, b string) int {
	x, y := numberRE.FindStringSubmatch(a), numberRE.FindStringSubmatch(b)
	for i := 1; i < len(x); i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if c := cmp.Compare(m, n); c != 0 {
			return c
		}
	}
	return 0
}

// merged fails for every start that may not publish, also for a pushed tag.
func (r *run) merged() error {
	if r.event != "push" || r.ref != "refs/heads/main" {
		return fmt.Errorf("only a merge into main publishes, not %s on %s", r.event, r.ref)
	}
	return nil
}

// tagged says whether the tag is there. A tag on another commit is an error, because it can't be moved.
func (r *run) tagged(ctx context.Context, number string) (bool, error) {
	var tag struct{ Object struct{ SHA string } }
	found, err := r.get(ctx, "git/ref/tags/"+number, &tag)
	if err == nil && found && tag.Object.SHA != r.commit {
		return false, fmt.Errorf("the tag %s is there already, on another commit than %s. Take the next number", number, r.commit)
	}
	return found, err
}

// usable fails when the tag of the number is on another commit, or when a newer number has a tag. A job that failed can run
// again much later, so plan alone is not enough: an older release would come out after a newer one, as the latest.
func (r *run) usable(ctx context.Context, number string) error {
	if _, err := r.tagged(ctx, number); err != nil {
		return err
	}
	var tags []struct{ Ref string }
	if err := list(ctx, r, "git/matching-refs/tags/v", &tags); err != nil {
		return err
	}
	for _, t := range tags {
		if have := strings.TrimPrefix(t.Ref, "refs/tags/"); numberRE.MatchString(have) && compare(have, number) > 0 {
			return fmt.Errorf("%s in RELEASE.md is older than %s, which has a tag already", number, have)
		}
	}
	return nil
}

// named fails when the files were built for another number than the one in RELEASE.md.
func (r *run) named() error {
	number, _, err := r.readText()
	if err == nil && number != r.number {
		return fmt.Errorf("the files were built as %q, but RELEASE.md names %s", r.number, number)
	}
	return err
}

// guarded fails unless the environment lets only main in. The workflow looks at the review of the change.
func (r *run) guarded(ctx context.Context) error {
	var env struct {
		Branches struct {
			Custom bool `json:"custom_branch_policies"`
		} `json:"deployment_branch_policy"`
	}
	path := "environments/" + environment
	if found, err := r.get(ctx, path, &env); err != nil {
		return fmt.Errorf("can't see the environment %q: %w", environment, err)
	} else if !found {
		return fmt.Errorf("the repository has no environment %q", environment)
	}
	var allowed struct {
		Policies []struct{ Name, Type string } `json:"branch_policies"`
	}
	if env.Branches.Custom {
		if _, err := r.get(ctx, path+"/deployment-branch-policies", &allowed); err != nil {
			return fmt.Errorf("can't see which branches the environment %q allows: %w", environment, err)
		}
	}
	if len(allowed.Policies) != 1 || allowed.Policies[0].Name != "main" || allowed.Policies[0].Type != "branch" {
		return fmt.Errorf("the environment %q must allow the branch main and nothing else", environment)
	}
	return nil
}

// ready looks at everything that can stop a release, and changes nothing.
func (r *run) ready(ctx context.Context) error {
	if err := r.merged(); err != nil {
		return err
	}
	if err := r.named(); err != nil {
		return err
	}
	if err := r.guarded(ctx); err != nil {
		return err
	}
	if err := r.usable(ctx, r.number); err != nil {
		return err
	}
	if err := r.taggable(ctx); err != nil {
		return err
	}
	_, err := r.checkFiles()
	return err
}

// taggable fails when GitHub may refuse the tag to a workflow: its sign-in can't set one on a commit whose workflow files are
// not those of main. That can happen while the tests run. A tag that a person has set is fine.
func (r *run) taggable(ctx context.Context) error {
	there, err := r.tagged(ctx, r.number)
	if err != nil || there {
		return err
	}
	var trees [2]string
	for i, at := range []string{r.commit, "main"} {
		var folder []struct{ Name, Type, SHA string }
		found, err := r.get(ctx, "contents/.github?ref="+url.QueryEscape(at), &folder)
		if err != nil {
			return err
		}
		for _, e := range folder {
			if e.Name == "workflows" && e.Type == "dir" {
				trees[i] = e.SHA
			}
		}
		if !found || trees[i] == "" {
			return fmt.Errorf("can't see the workflow files of %s", at)
		}
	}
	if trees[0] != trees[1] {
		return fmt.Errorf("the workflow files on main have changed since %s, so GitHub may refuse the tag to this job. Somebody who may "+
			"write to the repository sets the tag %s on exactly this commit. Then run this job again", r.commit, r.number)
	}
	return nil
}

type file struct {
	name, sum string
	size      int64
}

// checkFiles compares the files with SHA256SUMS. Every file must be in it, and every line must have its file.
func (r *run) checkFiles() ([]file, error) {
	const sums = "SHA256SUMS"
	text, err := os.ReadFile(filepath.Join(r.files, sums))
	if err != nil {
		return nil, err
	}
	want := map[string]string{}
	for line := range strings.Lines(string(text)) {
		sum, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		if !ok || !strings.HasPrefix(name, "besfort-"+r.number+"-") || want[name] != "" {
			return nil, fmt.Errorf("a line in %s is wrong: %q", sums, line)
		}
		want[name] = sum
	}
	if len(want) == 0 {
		return nil, fmt.Errorf("%s names no file", sums)
	}
	entries, err := os.ReadDir(r.files)
	if err != nil {
		return nil, err
	}
	var files []file
	for _, e := range entries {
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("%s is not a file", e.Name())
		}
		f, err := sumOf(filepath.Join(r.files, e.Name()))
		if err != nil {
			return nil, err
		}
		if f.name != sums {
			if want[f.name] == "" {
				return nil, fmt.Errorf("%s is not in %s", f.name, sums)
			}
			if want[f.name] != f.sum {
				return nil, fmt.Errorf("%s has another checksum than in %s", f.name, sums)
			}
			delete(want, f.name)
		}
		files = append(files, f)
	}
	if len(want) > 0 {
		return nil, fmt.Errorf("in %s, but not there: %s", sums, strings.Join(slices.Sorted(maps.Keys(want)), ", "))
	}
	return files, nil
}

func sumOf(path string) (file, error) {
	f, err := os.Open(path)
	if err != nil {
		return file{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return file{name: filepath.Base(path), sum: hex.EncodeToString(h.Sum(nil)), size: n}, err
}

type release struct {
	ID        int64  `json:"id"`
	TagName   string `json:"tag_name"`
	Name      string `json:"name"`
	Body      string `json:"body"`
	Draft     bool   `json:"draft"`
	UploadURL string `json:"upload_url"`
	Page      string `json:"html_url"`
	Author    struct {
		Login string `json:"login"`
	} `json:"author"`
}

// publish makes a draft with all files, then the tag, and then the draft public. So nobody ever sees a release with a part
// of its files, and a failed upload leaves no tag. The same job can run again after an error, as long as no
// newer number has a tag.
func (r *run) publish(ctx context.Context, dry bool) error {
	if !dry {
		if err := r.ready(ctx); err != nil {
			return err
		}
	} else {
		stops := []error{r.guarded(ctx)}
		if r.number != trial { // RELEASE.md never names the number of a run by hand
			stops = append(stops, r.named(), r.usable(ctx, r.number), r.taggable(ctx))
		}
		for _, err := range stops {
			if err != nil {
				r.say("A release would stop here: %v.", err)
			}
		}
	}
	files, err := r.checkFiles()
	if err != nil {
		return err
	}
	_, text, err := r.readText()
	if err != nil {
		return err
	}
	title := "Besfort relay " + r.number
	if dry {
		r.say("Would make a draft with the title %q and this text:", title)
		for line := range strings.Lines(text) {
			r.say("  | %s", strings.TrimRight(line, "\r\n"))
		}
		for _, f := range files {
			r.say("Would upload %s, %d bytes, SHA-256 %s", f.name, f.size, f.sum)
		}
		r.say("Would make the tag %s on %s", r.number, r.commit)
		r.say("Would publish the draft. Nothing was changed.")
		return nil
	}

	there, err := r.tagged(ctx, r.number)
	if err != nil {
		return err
	}
	var done release
	if found, err := r.get(ctx, "releases/tags/"+r.number, &done); err != nil {
		return err
	} else if found {
		r.say("%s is published already: %s", r.number, done.Page)
		return nil
	}
	var all []release
	if err := list(ctx, r, "releases", &all); err != nil {
		return err
	}
	for _, old := range all {
		// Only what a workflow left. The draft of a person stays.
		if old.Draft && old.TagName == r.number && old.Author.Login == "github-actions[bot]" {
			r.say("Deleting the draft of an earlier try")
			if err := r.change(ctx, http.MethodDelete, fmt.Sprint("releases/", old.ID), nil, nil); err != nil {
				return err
			}
		}
	}

	var draft release
	if err := r.change(ctx, http.MethodPost, "releases", map[string]any{"tag_name": r.number, "name": title, "body": text, "draft": true}, &draft); err != nil {
		return err
	}
	for _, f := range files {
		r.say("Uploading %s", f.name)
		if err := r.upload(ctx, draft.UploadURL, f); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	// The uploads take time. A newer number that got its tag meanwhile stops this one, here and once more before it is public.
	if err := r.usable(ctx, r.number); err != nil {
		return err
	}
	if !there {
		if err := r.change(ctx, http.MethodPost, "git/refs", map[string]string{"ref": "refs/tags/" + r.number, "sha": r.commit}, nil); err != nil {
			return err
		}
	}
	// Not only what the answer says: the tag has to be there, on the tested commit.
	if there, err = r.tagged(ctx, r.number); err != nil {
		return err
	} else if !there {
		return fmt.Errorf("GitHub doesn't show the new tag %s yet. Run this job again", r.number)
	}
	if err := r.usable(ctx, r.number); err != nil {
		return err
	}
	if err := r.change(ctx, http.MethodPatch, fmt.Sprint("releases/", draft.ID), map[string]any{"draft": false}, &done); err != nil {
		return err
	}
	if done.Draft {
		return errors.New("GitHub took the release, but still shows it as a draft")
	}
	r.say("Published %s from %s: %s", r.number, r.commit, done.Page)
	return nil
}

func (r *run) upload(ctx context.Context, to string, f file) error {
	to, _, _ = strings.Cut(to, "{") // GitHub writes {?name,label} behind it
	body, err := os.Open(filepath.Join(r.files, f.name))
	if err != nil {
		return err
	}
	defer body.Close()
	var got struct {
		State, Digest string
		Size          int64
	}
	if _, _, err := r.send(ctx, http.MethodPost, to+"?name="+url.QueryEscape(f.name), "application/octet-stream", body, f.size, &got); err != nil {
		return err
	}
	if got.State != "uploaded" || got.Size != f.size || (got.Digest != "" && got.Digest != "sha256:"+f.sum) {
		return fmt.Errorf("GitHub has something else: %+v", got)
	}
	return nil
}

func (r *run) url(path string) string { return r.api + "/repos/" + r.repo + "/" + path }

// get says whether it is there. Every other answer than yes and no is an error.
func (r *run) get(ctx context.Context, path string, out any) (bool, error) {
	status, _, err := r.send(ctx, http.MethodGet, r.url(path), "", nil, 0, out)
	if status == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}

func (r *run) change(ctx context.Context, method, path string, in, out any) error {
	if in == nil {
		_, _, err := r.send(ctx, method, r.url(path), "", nil, 0, out)
		return err
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	_, _, err = r.send(ctx, method, r.url(path), "application/json", bytes.NewReader(body), int64(len(body)), out)
	return err
}

var nextRE = regexp.MustCompile(`<([^>]+)>; rel="next"`)

// list reads all pages.
func list[T any](ctx context.Context, r *run, path string, all *[]T) error {
	for next := r.url(path) + "?per_page=100"; next != ""; {
		if !strings.HasPrefix(next, r.api+"/") {
			return fmt.Errorf("the next page is on another server: %s", next)
		}
		var page []T
		_, header, err := r.send(ctx, http.MethodGet, next, "", nil, 0, &page)
		if err != nil {
			return err
		}
		*all, next = slices.Concat(*all, page), ""
		if m := nextRE.FindStringSubmatch(header.Get("Link")); m != nil {
			next = m[1]
		}
	}
	return nil
}

// send makes one call. The kind is the content type of the body.
func (r *run) send(ctx context.Context, method, to, kind string, body io.Reader, size int64, out any) (int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, to, body)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.ContentLength = size
		req.Header.Set("Content-Type", kind)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return 0, nil, err
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, nil, fmt.Errorf("%s %s: GitHub answers %s: %.300q", method, req.URL.Path, resp.Status, answer)
	}
	if out != nil {
		err = json.Unmarshal(answer, out)
	}
	return resp.StatusCode, resp.Header, err
}
