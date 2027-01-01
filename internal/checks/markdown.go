// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"fmt"
	"regexp"
	"strings"
)

// signs finds what can mean something in Markdown. Words come first and stay as they are, also with a
// sign inside that means nothing there, such as Web_ports and CORP\admin.
var signs = regexp.MustCompile(`\\?[\pL\pN]+(?:[_\\][\pL\pN]+)*|[*~<_\x60\\]|&#|&[A-Za-z][A-Za-z0-9]*;|\]\(`)

// addresses finds where a program would begin a link to a web address that stands alone in a text.
var addresses = regexp.MustCompile(`://|(?i:www)\.`)

// paths finds a UNC path, such as \\server\share, and what stands before it. A backslash or a sign that
// no name in Windows can have ends it, and so does a space.
var paths = regexp.MustCompile(`(^|[^\\\pL\pN])(\\\\[^\\\s\x60<>:"/|?*]+(?:\\[^\\\s\x60<>:"/|?*]+)+\\?)`)

// InMarkdown is for a text that can hold a name from a device. In a report for people it stays on
// its line, every sign in it shows as it is, and most programs make no link of a web address in it: somebody
// else can have written the name. Programs built on remark still make one.
//
// A UNC path stands in a code span. There every sign shows as it is without a character reference, so the
// path can also be read and copied where the Markdown itself is shown, as in a terminal.
func InMarkdown(s string) string {
	s = oneLine.Replace(s)
	var b strings.Builder
	done := 0
	for _, at := range paths.FindAllStringSubmatchIndex(s, -1) {
		start := at[4]
		end := start + len(withoutEnd(s[start:at[5]]))
		b.WriteString(escaped(s[done:start]))
		b.WriteString("`" + s[start:end] + "`")
		done = end
	}
	b.WriteString(escaped(s[done:]))
	return b.String()
}

// withoutEnd cuts the punctuation and the closing quotes of the sentence off the end of a path. A closing
// bracket stays when the path itself opens it, as in \\server\share\Backup(1).
func withoutEnd(path string) string {
	for {
		path = strings.TrimRight(path, `.,;!'’‘”“»«›‹`)
		cut := path
		for _, pair := range []string{"()", "[]", "{}"} {
			if strings.HasSuffix(path, pair[1:]) && strings.Count(path, pair[1:]) > strings.Count(path, pair[:1]) {
				cut = path[:len(path)-1]
			}
		}
		if cut == path {
			return path
		}
		path = cut
	}
}

// escaped writes what can mean something in Markdown so that it shows as it is.
func escaped(s string) string {
	s = signs.ReplaceAllStringFunc(s, func(found string) string {
		switch {
		case found == "<":
			return "&lt;"
		case found == "](":
			return "]&#40;"
		case len(found) == 1 && strings.Contains("*~_`\\", found), found[0] == '&':
			return fmt.Sprintf("&#%d;", found[0]) + found[1:]
		}
		return found
	})
	return addresses.ReplaceAllStringFunc(s, func(found string) string {
		last := len(found) - 1
		return found[:last] + fmt.Sprintf("&#%d;", found[last])
	})
}
