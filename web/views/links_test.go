package views_test

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Pages and guides point to headings of the guides. A heading with a new name breaks such a link, and nobody notices.
func TestLinksToTheGuides(t *testing.T) {
	const root = "../.."
	heading, notInAnchor := regexp.MustCompile(`(?m)^#+ (.+)$`), regexp.MustCompile("[^a-z0-9 _-]")
	anchors := func(file string) map[string]bool {
		text, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Errorf("%s: %v", file, err)
		}
		found := map[string]bool{"": true}
		for _, m := range heading.FindAllStringSubmatch(string(text), -1) {
			found[strings.ReplaceAll(notInAnchor.ReplaceAllString(strings.ToLower(m[1]), ""), " ", "-")] = true
		}
		return found
	}
	// In a page the link is whole, in a guide it starts at the guide's folder or is only a heading.
	inPage := regexp.MustCompile(`github\.com/besfort-ai/besfort/blob/main/([\w./-]+\.md)(?:#([\w-]+))?`)
	inGuide := regexp.MustCompile(`\]\(([\w./-]*\.md)?(?:#([\w-]+))?\)`)

	checked := 0
	for _, pattern := range []string{"web/views/*.templ", "web/views/[a-z]*.go", "docs/*.md", "*.md"} {
		files, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			name, _ := filepath.Rel(root, file)
			links := inPage.FindAllStringSubmatch(string(text), -1)
			if strings.HasSuffix(file, ".md") {
				for _, m := range inGuide.FindAllStringSubmatch(string(text), -1) {
					if m[1] == "" {
						m[1] = path.Base(name)
					}
					links = append(links, []string{m[0], path.Join(path.Dir(filepath.ToSlash(name)), m[1]), m[2]})
				}
			}
			for _, m := range links {
				if checked++; !anchors(m[1])[m[2]] {
					t.Errorf("%s: %s has no heading for #%s", name, m[1], m[2])
				}
			}
		}
	}
	if checked < 40 {
		t.Errorf("only %d links found", checked)
	}
}

// These two parts of a page load themselves again. A link without an id loses the focus each time.
func TestLinksThatLoadAgainHaveAnID(t *testing.T) {
	for file, name := range map[string]string{"devices.templ": "deviceList", "relay.templ": "relayState"} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, part, _ := strings.Cut(string(text), "\ntempl "+name+"(")
		part, _, _ = strings.Cut(part, "\n}\n")
		if links, ids := strings.Count(part, "<a "), strings.Count(part, "<a id="); links == 0 || ids != links {
			t.Errorf("%s: %d of %d links have an id", name, ids, links)
		}
	}
}
