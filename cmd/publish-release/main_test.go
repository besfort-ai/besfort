// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	tested = "1111111111111111111111111111111111111111"
	other  = "2222222222222222222222222222222222222222"
	token  = "made-up-token"

	linuxFile, windowsFile = "besfort-v1.2.3-linux-amd64.tar.gz", "besfort-v1.2.3-windows-amd64.zip"
)

// The file in this repository can be published as it is.
func TestReleaseFile(t *testing.T) {
	text, err := os.ReadFile("../../RELEASE.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseRelease(string(text)); err != nil {
		t.Error(err)
	}
}

func TestParseRelease(t *testing.T) {
	number, text, err := parseRelease("# v1.2.3\n\n## New\n\n- One thing\n")
	if err != nil || number != "v1.2.3" || text != "## New\n\n- One thing\n" {
		t.Errorf("%q %q %v", number, text, err)
	}
	for name, bad := range map[string]string{
		"empty":              "",
		"no number":          "## New\n\ntext\n",
		"no v":               "# 1.2.3\n\ntext\n",
		"a zero in front":    "# v1.02.3\n\ntext\n",
		"more than a number": "# v1.2.3 $(id)\n\ntext\n",
		"a trial's number":   "# v0.0.0\n\ntext\n",
		"no text":            "# v1.2.3\n\n \n",
		"text too long":      "# v1.2.3\n\n" + strings.Repeat("a", 125001),
		"not UTF-8":          "# v1.2.3\n\n\xff\n",
	} {
		if number, _, err := parseRelease(bad); err == nil {
			t.Errorf("%s: taken as %s", name, number)
		}
	}
}

// github is a made-up GitHub with one repository.
type github struct {
	*httptest.Server
	t           *testing.T
	tags        map[string]string // number to commit
	releases    []*release
	environment string // the answer about the environment, "" when there is none
	branches    string
	forbidden   bool   // it may not read the environment
	workflows   string // the folder with the workflow files on main now, "" when there is none
	failUpload  string // the upload of this file fails
	wrongDigest bool
	changes     []string // every call that changes something, in order
	meanwhile   func()   // what somebody else does while a file is uploaded, or right after the tag is made
	during      string   // the call that this happens in
}

const (
	mainOnly = `{"protection_rules":[{"type":"branch_policy"}],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}`
	onlyMain = `{"total_count":1,"branch_policies":[{"name":"main","type":"branch"}]}`
)

func newGitHub(t *testing.T) *github {
	g := &github{t: t, tags: map[string]string{"v1.2.2": other, "v1.1.10": other}, environment: mainOnly, branches: onlyMain, workflows: tested}
	g.releases = []*release{{ID: 1, TagName: "v1.2.2"}}
	g.Server = httptest.NewServer(g)
	t.Cleanup(g.Close)
	return g
}

func (g *github) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+token {
		g.t.Errorf("%s %s without the token", r.Method, r.URL)
	}
	answer := func(status int, v any) {
		w.WriteHeader(status)
		if s, ok := v.(string); ok {
			io.WriteString(w, s)
			return
		}
		json.NewEncoder(w).Encode(v)
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/repos/o/r/")
	if !ok {
		g.t.Errorf("unexpected: %s %s", r.Method, r.URL)
	}
	if r.Method != http.MethodGet {
		g.changes = append(g.changes, r.Method+" "+path)
		want := "application/json"
		switch {
		case path == "upload":
			want = "application/octet-stream"
		case r.Method == http.MethodDelete:
			want = "" // it sends nothing
		}
		if got := r.Header.Get("Content-Type"); got != want {
			g.t.Errorf("%s %s sends %q, want %q", r.Method, path, got, want)
		}
		if g.meanwhile != nil && r.Method+" "+path == g.during {
			g.meanwhile()
		}
	}
	commit := func(sha string) any { return map[string]any{"object": map[string]string{"type": "commit", "sha": sha}} }
	switch call := r.Method + " " + path; {
	case call == "GET environments/release" && g.forbidden:
		answer(403, `{"message":"Resource not accessible by integration"}`)
	case call == "GET environments/release" && g.environment != "":
		answer(200, g.environment)
	case call == "GET environments/release/deployment-branch-policies":
		answer(200, g.branches)
	case call == "GET contents/.github":
		sha := g.workflows
		if r.URL.Query().Get("ref") == tested {
			sha = tested
		}
		folder := []map[string]string{{"name": "dependabot.yml", "type": "file", "sha": other}}
		if sha != "" {
			folder = append(folder, map[string]string{"name": "workflows", "type": "dir", "sha": sha})
		}
		answer(200, folder)
	case call == "GET git/matching-refs/tags/v":
		// Two pages, as with many tags.
		var names []string
		for n := range g.tags {
			names = append(names, n)
		}
		slices.Sort(names)
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=2>; rel="next", <%s/x>; rel="last"`, g.URL, r.URL.Path, g.URL))
			names = names[:1]
		} else {
			names = names[1:]
		}
		refs := []map[string]string{}
		for _, n := range names {
			refs = append(refs, map[string]string{"ref": "refs/tags/" + n})
		}
		answer(200, refs)
	case strings.HasPrefix(call, "GET git/ref/tags/") && g.tags[strings.TrimPrefix(path, "git/ref/tags/")] != "":
		answer(200, commit(g.tags[strings.TrimPrefix(path, "git/ref/tags/")]))
	case strings.HasPrefix(call, "GET releases/tags/"):
		for _, rel := range g.releases {
			if !rel.Draft && rel.TagName == strings.TrimPrefix(path, "releases/tags/") {
				answer(200, rel)
				return
			}
		}
		answer(404, `{"message":"Not Found"}`)
	case call == "GET releases":
		answer(200, g.releases)
	case strings.HasPrefix(call, "DELETE releases/"):
		g.releases = slices.DeleteFunc(g.releases, func(rel *release) bool { return fmt.Sprint("releases/", rel.ID) == path })
		w.WriteHeader(204)
	case call == "POST releases":
		rel := &release{}
		json.NewDecoder(r.Body).Decode(rel)
		if !rel.Draft {
			g.t.Error("the release was public before its files were there")
		}
		rel.ID, rel.UploadURL = 100, g.URL+"/repos/o/r/upload{?name,label}"
		g.releases = append(g.releases, rel)
		answer(201, rel)
	case call == "POST upload":
		name := r.URL.Query().Get("name")
		g.changes[len(g.changes)-1] += " " + name
		if name == g.failUpload {
			answer(502, `{"message":"try again"}`)
			return
		}
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		if g.wrongDigest {
			h.Write([]byte("x"))
		}
		answer(201, map[string]any{"state": "uploaded", "size": n, "digest": fmt.Sprintf("sha256:%x", h.Sum(nil))})
	case call == "POST git/refs":
		var in struct{ Ref, SHA string }
		json.NewDecoder(r.Body).Decode(&in)
		number := strings.TrimPrefix(in.Ref, "refs/tags/")
		if g.tags[number] != "" {
			answer(422, `{"message":"Reference already exists"}`)
			return
		}
		g.tags[number] = in.SHA
		answer(201, commit(in.SHA))
	case call == "PATCH releases/100":
		rel := g.newest()
		if g.tags[rel.TagName] == "" {
			g.t.Error("published before the tag was there")
		}
		json.NewDecoder(r.Body).Decode(rel)
		answer(200, rel)
	default:
		answer(404, `{"message":"Not Found"}`)
	}
}

func (g *github) newest() *release { return g.releases[len(g.releases)-1] }

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// start is a run for v1.2.3 after a merge, with two files.
func start(t *testing.T, g *github) (*run, *strings.Builder) {
	t.Helper()
	dir, out := t.TempDir(), &strings.Builder{}
	r := &run{
		api: g.URL, repo: "o/r", token: token, event: "push", ref: "refs/heads/main", commit: tested, number: "v1.2.3",
		text: filepath.Join(dir, "RELEASE.md"), files: filepath.Join(dir, "dist"),
		output: filepath.Join(dir, "output"), summary: filepath.Join(dir, "summary"), log: out,
	}
	if err := os.Mkdir(r.files, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, r.text, "# v1.2.3\n\n## New\n\n::warning::a line\n")
	sums := ""
	for _, name := range []string{linuxFile, windowsFile} {
		write(t, filepath.Join(r.files, name), "content of "+name)
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte("content of "+name)), name)
	}
	write(t, filepath.Join(r.files, "SHA256SUMS"), sums)
	return r, out
}

func TestPlanForAMerge(t *testing.T) {
	g := newGitHub(t)
	r, _ := start(t, g)
	if err := r.plan(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := read(t, r.output); got != "number=v1.2.3\ngo=true\n" {
		t.Errorf("output: %q", got)
	}
	// The page of the run shows the number, the commit and the text.
	if got := read(t, r.summary); !strings.Contains(got, "v1.2.3") || !strings.Contains(got, tested) || !strings.Contains(got, "## New") {
		t.Errorf("summary: %q", got)
	}
	if len(g.changes) != 0 {
		t.Errorf("the plan changed something: %q", g.changes)
	}
}

func TestPlanStops(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*github, *run)
		want   string
	}{
		"a pushed tag":            {func(_ *github, r *run) { r.ref = "refs/tags/v1.2.3" }, "only a merge into main"},
		"another branch":          {func(_ *github, r *run) { r.ref = "refs/heads/x" }, "only a merge into main"},
		"by hand, not from main":  {func(_ *github, r *run) { r.event, r.ref = "workflow_dispatch", "refs/heads/x" }, "from main"},
		"another event":           {func(_ *github, r *run) { r.event = "pull_request_target" }, "only a merge into main"},
		"a tag on another commit": {func(g *github, _ *run) { g.tags["v1.2.3"] = other }, "another commit"},
		"a newer number is taken": {func(g *github, _ *run) { g.tags["v1.10.0"] = other }, "v1.10.0"},
		"no environment":          {func(g *github, _ *run) { g.environment = "" }, "environment"},
	} {
		t.Run(name, func(t *testing.T) {
			g := newGitHub(t)
			r, _ := start(t, g)
			c.change(g, r)
			err := r.plan(t.Context())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v, want %q", err, c.want)
			}
			if _, err := os.Stat(r.output); err == nil {
				t.Errorf("the next jobs got: %s", read(t, r.output))
			}
		})
	}
}

// Somebody corrects a word in the text of a release that is out. That is no new release, and no error.
func TestPlanForAPublishedNumber(t *testing.T) {
	g := newGitHub(t)
	g.tags["v1.2.3"] = other
	g.releases = append(g.releases, &release{ID: 2, TagName: "v1.2.3"})
	r, out := start(t, g)
	if err := r.plan(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := read(t, r.output); got != "number=v1.2.3\ngo=false\n" || !strings.Contains(out.String(), "published already") {
		t.Errorf("%q %s", got, out)
	}
}

// A run by hand works before the environment is there, and never gets a real number.
func TestPlanByHand(t *testing.T) {
	g := newGitHub(t)
	g.environment = ""
	r, _ := start(t, g)
	r.event = "workflow_dispatch"
	if err := r.plan(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := read(t, r.output); got != "number=v0.0.0\ngo=true\n" {
		t.Errorf("output: %q", got)
	}
}

func TestPublish(t *testing.T) {
	g := newGitHub(t)
	// A draft that a failed try left goes away. The draft of a person stays.
	left := &release{ID: 7, TagName: "v1.2.3", Draft: true}
	left.Author.Login = "github-actions[bot]"
	person := &release{ID: 8, TagName: "v1.2.3", Draft: true}
	person.Author.Login = "somebody"
	g.releases = append(g.releases, left, person)
	r, _ := start(t, g)
	if err := r.publish(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DELETE releases/7", "POST releases", "POST upload SHA256SUMS", "POST upload " + linuxFile,
		"POST upload " + windowsFile, "POST git/refs", "PATCH releases/100",
	}
	if !slices.Equal(g.changes, want) {
		t.Errorf("order:\n%q\nwant\n%q", g.changes, want)
	}
	if g.tags["v1.2.3"] != tested {
		t.Errorf("the tag is on %q", g.tags["v1.2.3"])
	}
	if rel := g.newest(); rel.Draft || rel.Name != "Besfort relay v1.2.3" || rel.Body != "## New\n\n::warning::a line\n" {
		t.Errorf("%+v", rel)
	}
	// The same job once more changes nothing.
	g.changes = nil
	if err := r.publish(t.Context(), false); err != nil || len(g.changes) != 0 {
		t.Errorf("again: %v %q", err, g.changes)
	}
}

// When the tag is there and the release isn't, the same job can finish it.
func TestPublishGoesOnAfterTheTag(t *testing.T) {
	g := newGitHub(t)
	g.tags["v1.2.3"] = tested
	g.workflows = other // then a person set the tag
	r, _ := start(t, g)
	if err := r.publish(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(g.changes, "POST git/refs") || g.newest().Draft {
		t.Errorf("%q", g.changes)
	}
}

func TestPublishStopsBeforeAnyChange(t *testing.T) {
	replace := func(old, new string) func(*testing.T, *github, *run) {
		return func(_ *testing.T, g *github, _ *run) {
			g.environment, g.branches = strings.Replace(g.environment, old, new, 1), strings.Replace(g.branches, old, new, 1)
		}
	}
	for name, c := range map[string]struct {
		change func(*testing.T, *github, *run)
		want   string
	}{
		"no environment":          {func(_ *testing.T, g *github, _ *run) { g.environment = "" }, "environment"},
		"it may not look":         {func(_ *testing.T, g *github, _ *run) { g.forbidden = true }, "403"},
		"every branch":            {replace(`"custom_branch_policies":true`, `"custom_branch_policies":false`), "branch main"},
		"one more branch":         {replace(`"branch_policies":[`, `"branch_policies":[{"name":"*","type":"branch"},`), "branch main"},
		"a tag named main":        {replace(`"name":"main","type":"branch"`, `"name":"main","type":"tag"`), "branch main"},
		"by hand":                 {func(_ *testing.T, _ *github, r *run) { r.event = "workflow_dispatch" }, "only a merge into main"},
		"a pushed tag":            {func(_ *testing.T, _ *github, r *run) { r.ref = "refs/tags/v1.2.3" }, "only a merge into main"},
		"another number":          {func(_ *testing.T, _ *github, r *run) { r.number = "v1.2.4" }, "v1.2.4"},
		"a tag on another commit": {func(_ *testing.T, g *github, _ *run) { g.tags["v1.2.3"] = other }, "another commit"},
		"a newer number is taken": {func(_ *testing.T, g *github, _ *run) { g.tags["v1.10.0"] = other }, "v1.10.0"},
		"a newer number is taken, after a try that made the tag": {func(_ *testing.T, g *github, _ *run) {
			g.tags["v1.2.3"], g.tags["v1.10.0"] = tested, other
		}, "v1.10.0"},
		"other workflow files on main": {func(_ *testing.T, g *github, _ *run) { g.workflows = other }, "sets the tag v1.2.3"},
		"no workflow files to see":     {func(_ *testing.T, g *github, _ *run) { g.workflows = "" }, "workflow files of main"},
		"a changed file":               {func(t *testing.T, _ *github, r *run) { write(t, filepath.Join(r.files, windowsFile), "x") }, "checksum"},
		"a file without a checksum": {func(t *testing.T, _ *github, r *run) {
			write(t, filepath.Join(r.files, "besfort-v1.2.3-more.zip"), "x")
		}, "besfort-v1.2.3-more.zip"},
		"a missing file": {func(t *testing.T, _ *github, r *run) {
			if err := os.Remove(filepath.Join(r.files, windowsFile)); err != nil {
				t.Fatal(err)
			}
		}, windowsFile},
		"no checksums": {func(t *testing.T, _ *github, r *run) { write(t, filepath.Join(r.files, "SHA256SUMS"), "") }, "SHA256SUMS"},
	} {
		t.Run(name, func(t *testing.T) {
			g := newGitHub(t)
			r, _ := start(t, g)
			c.change(t, g, r)
			// The look before the attestation finds it, and so does the last step on its own.
			if err := r.ready(t.Context()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("ready: %v, want %q", err, c.want)
			}
			if err := r.publish(t.Context(), false); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("publish: %v, want %q", err, c.want)
			}
			if len(g.changes) != 0 {
				t.Errorf("changed: %q", g.changes)
			}
		})
	}
}

// A file that didn't arrive whole leaves a draft that visitors don't see, and no tag.
func TestPublishStopsWhenAnUploadFails(t *testing.T) {
	for name, change := range map[string]func(*github){
		"error":         func(g *github) { g.failUpload = linuxFile },
		"other content": func(g *github) { g.wrongDigest = true },
	} {
		t.Run(name, func(t *testing.T) {
			g := newGitHub(t)
			change(g)
			r, _ := start(t, g)
			if err := r.publish(t.Context(), false); err == nil {
				t.Error("no error")
			}
			if g.tags["v1.2.3"] != "" || !g.newest().Draft {
				t.Errorf("%q %+v", g.tags, g.newest())
			}
		})
	}
}

// Another job can make a newer release while this one is still at work. Then the older one must not come out.
func TestPublishStopsWhenANewerNumberIsTakenMeanwhile(t *testing.T) {
	for during, tag := range map[string]string{"POST upload": "", "POST git/refs": tested} {
		t.Run(during, func(t *testing.T) {
			g := newGitHub(t)
			g.during, g.meanwhile = during, func() { g.tags["v1.10.0"] = other }
			r, _ := start(t, g)
			if err := r.publish(t.Context(), false); err == nil || !strings.Contains(err.Error(), "older than v1.10.0") {
				t.Errorf("%v", err)
			}
			if g.tags["v1.2.3"] != tag || !g.newest().Draft {
				t.Errorf("%q %+v", g.tags, g.newest())
			}
		})
	}
}

// The dry run says each step and changes nothing, also while the environment is missing.
func TestDryRun(t *testing.T) {
	g := newGitHub(t)
	g.environment = ""
	r, out := start(t, g)
	r.event = "workflow_dispatch"
	if err := r.publish(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if len(g.changes) != 0 {
		t.Errorf("changed: %q", g.changes)
	}
	for _, want := range []string{
		`A release would stop here: the repository has no environment "release"`, "Would make a draft", "Would upload " + linuxFile, "Would upload SHA256SUMS",
		"Would make the tag v1.2.3 on " + tested, "Would publish",
		"  | ::warning::a line", // GitHub reads a line that begins with :: as a command
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in:\n%s", want, out)
		}
	}
	// It finds a wrong file, too.
	write(t, filepath.Join(r.files, "besfort-v1.2.3-more.zip"), "x")
	if err := r.publish(t.Context(), true); err == nil {
		t.Error("a file without a checksum went through")
	}
}

// The dry run also says when publish would refuse the number. The number of a run by hand is never in RELEASE.md, so that
// is nothing to report.
func TestDryRunLooksAtTheNumber(t *testing.T) {
	const stops = "A release would stop here: "
	for name, c := range map[string]struct {
		change func(*testing.T, *github, *run)
		want   string // "" when nothing stops it
	}{
		"the number in RELEASE.md": {func(*testing.T, *github, *run) {}, ""},
		"another number":           {func(t *testing.T, _ *github, r *run) { write(t, r.text, "# v1.2.4\n\ntext\n") }, stops + `the files were built as "v1.2.3", but RELEASE.md names v1.2.4`},
		"a newer number is taken":  {func(_ *testing.T, g *github, _ *run) { g.tags["v1.10.0"] = other }, stops + "v1.2.3 in RELEASE.md is older than v1.10.0"},
		"a tag on another commit":  {func(_ *testing.T, g *github, _ *run) { g.tags["v1.2.3"] = other }, stops + "the tag v1.2.3 is there already, on another commit"},
		"a run by hand": {func(t *testing.T, _ *github, r *run) {
			r.event, r.number = "workflow_dispatch", trial
			for _, name := range []string{linuxFile, windowsFile} {
				if err := os.Rename(filepath.Join(r.files, name), filepath.Join(r.files, strings.Replace(name, "v1.2.3", trial, 1))); err != nil {
					t.Fatal(err)
				}
			}
			sums := filepath.Join(r.files, "SHA256SUMS")
			write(t, sums, strings.ReplaceAll(read(t, sums), "v1.2.3", trial))
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			g := newGitHub(t)
			r, out := start(t, g)
			c.change(t, g, r)
			if err := r.publish(t.Context(), true); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); !strings.Contains(got, c.want) || strings.Contains(got, stops) != (c.want != "") {
				t.Errorf("want %q in:\n%s", c.want, got)
			}
			if len(g.changes) != 0 {
				t.Errorf("changed: %q", g.changes)
			}
		})
	}
}

func TestCommand(t *testing.T) {
	g := newGitHub(t)
	r, _ := start(t, g)
	t.Chdir(filepath.Dir(r.text))
	for name, value := range map[string]string{
		"GITHUB_API_URL": g.URL, "GITHUB_REPOSITORY": r.repo, "GH_TOKEN": token, "GITHUB_EVENT_NAME": r.event, "GITHUB_REF": r.ref,
		"GITHUB_SHA": r.commit, "NUMBER": r.number, "GITHUB_OUTPUT": r.output, "GITHUB_STEP_SUMMARY": r.summary,
	} {
		t.Setenv(name, value)
	}
	for _, c := range []struct{ args, want string }{
		{"", "say plan, ready or publish"},
		{"release", "say plan, ready or publish"},
		{"plan more", `"more" is not known`},
		{"publish -dry-run more", `"more" is not known`},
		{"plan -dry-run", "-dry-run is only for publish"},
		{"ready -dry-run", "-dry-run is only for publish"},
	} {
		if err := command(strings.Fields(c.args)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.args, err, c.want)
		}
	}
	if _, err := os.Stat(r.output); err == nil {
		t.Errorf("a wrong command wrote: %s", read(t, r.output))
	}
	for _, args := range []string{"plan", "ready", "publish -dry-run"} {
		if err := command(strings.Fields(args)); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	if got := read(t, r.output); got != "number=v1.2.3\ngo=true\n" {
		t.Errorf("output: %q", got)
	}
	if len(g.changes) != 0 {
		t.Errorf("changed: %q", g.changes)
	}
}
