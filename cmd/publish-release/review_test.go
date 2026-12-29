package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The first step of the job that publishes looks whether the change was reviewed. It runs here as it stands in the workflow
// file, with a made-up GitHub.
func TestOnlyAReviewedChangeIsPublished(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, job, _ := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n  publish:\n")
	job, _, _ = strings.Cut(job, "\n  tidy:\n")
	job = regexp.MustCompile(`(?m)^ *#.*\n`).ReplaceAllString(job, "")
	for _, line := range []string{"    if: github.event_name == 'push'\n", "    needs: [plan, tests, check, build, try]\n", "    environment: release\n"} {
		if !strings.Contains(job, line) {
			t.Errorf("the job that publishes has no line %q", line)
		}
	}
	const look = "    steps:\n      - name: The change was reviewed\n"
	_, step, found := strings.Cut(job, look)
	step, _, _ = strings.Cut(step, "\n      - ")
	if !found || strings.Contains(job, "continue-on-error") || regexp.MustCompile(`(?m)^        if:`).MatchString(step) {
		t.Fatalf("the job does not look first: %s", job)
	}
	_, script, _ := strings.Cut(step, "        run: |\n")
	script = regexp.MustCompile(`(?m)^ {10}`).ReplaceAllString(script, "")

	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" && os.PathSeparator == '/' {
				t.Fatal("it needs " + tool)
			}
			t.Skip("it needs " + tool)
		}
	}
	if os.PathSeparator != '/' {
		t.Skip("the job runs on Linux")
	}
	const (
		pull     = `[{"number":7,"merge_commit_sha":"c0","base":{"ref":"main"},"head":{"sha":"abc"}}]`
		approved = `{"user":{"login":"besfort-ai-reviewer[bot]"},"commit_id":"abc","state":"APPROVED"}`
	)
	change := func(in, old, with string) string { return strings.Replace(in, old, with, 1) }
	for what, c := range map[string]struct {
		pulls, reviews, want string
		fine                 bool
	}{
		"approved":                 {pull, approved, "", true},
		"a comment after the yes":  {pull, approved + change(approved, "APPROVED", "COMMENTED"), "", true},
		"no pull request":          {"[]", approved, "No pull request", false},
		"another branch":           {change(pull, "main", "old"), approved, "No pull request", false},
		"another commit":           {change(pull, "c0", "c1"), approved, "No pull request", false},
		"no review":                {pull, "", "has not approved", false},
		"a yes of somebody else":   {pull, change(approved, "besfort-ai-reviewer[bot]", "someone"), "has not approved", false},
		"a yes to an older one":    {pull, change(approved, "abc", "ab0"), "has not approved", false},
		"a no after the yes":       {pull, approved + change(approved, "APPROVED", "CHANGES_REQUESTED"), "has not approved", false},
		"a yes that was withdrawn": {pull, change(approved, "APPROVED", "DISMISSED"), "has not approved", false},
		"no answer: pull requests": {pull + "CUT", approved, "", false},
		"no answer: reviews":       {pull, approved + "CUT", "", false},
	} {
		dir := t.TempDir()
		for name, text := range map[string]string{"pulls": c.pulls, "reviews": "[" + strings.ReplaceAll(c.reviews, "}{", "},{") + "]", "gh": `#!/usr/bin/env bash
here=$(dirname "$0")
shift
[ "$1" = --paginate ] && shift
case "$1" in
  repos/a/b/commits/c0/pulls) answer=pulls ;;
  "repos/a/b/pulls/7/reviews?per_page=100") answer=reviews ;;
  *) echo "unexpected: $1" >&2; exit 9 ;;
esac
sed s/CUT// "$here/$answer" | jq -r "$3"
! grep -q CUT "$here/$answer"
`} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		// GitHub runs a step this way when it names no shell.
		cmd := exec.CommandContext(t.Context(), "bash", "-e", "-c", script)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=a/b", "GITHUB_SHA=c0", "REVIEWER=besfort-ai-reviewer[bot]")
		if out, err := cmd.CombinedOutput(); (err == nil) != c.fine || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: %v %s", what, err, out)
		}
	}
}
