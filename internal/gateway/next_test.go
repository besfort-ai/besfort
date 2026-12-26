// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/pkg/link"
)

// Every reason in the code of this package has its next step, and every next step its reason.
func TestEveryReasonHasANextStep(t *testing.T) {
	var reasons []string
	verb := strings.NewReplacer("%q", `"office"`, "%d", "7")
	text := func(e ast.Expr) (s string, ok bool) {
		ok = true
		ast.Inspect(e, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if n.Kind == token.STRING {
					part, _ := strconv.Unquote(n.Value)
					s += part
				}
			case *ast.CallExpr:
				ok = false // not the text itself
				return false
			}
			return true
		})
		return verb.Replace(s), ok && s != ""
	}
	for _, file := range []string{"gateway.go", "page.go", "stop.go", "refused.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		add := func(e ast.Expr) {
			if s, ok := text(e); ok {
				reasons = append(reasons, s)
			}
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && !map[string]bool{"run": true, "access": true, "mayAsk": true, "tryEnter": true, "notPaused": true, "writeNumber": true}[fn.Name.Name] {
				continue
			}
			ast.Inspect(d, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.ValueSpec: // stoppedBy...
					if id, ok := n.Type.(*ast.Ident); ok && id.Name == "stopped" {
						for _, v := range n.Values {
							add(v)
						}
					}
				case *ast.CallExpr:
					if s, ok := n.Fun.(*ast.SelectorExpr); ok && (s.Sel.Name == "New" || s.Sel.Name == "Errorf" || s.Sel.Name == "Sprintf") && len(n.Args) > 0 {
						add(n.Args[0])
					}
				case *ast.AssignStmt:
					if s, ok := n.Lhs[0].(*ast.SelectorExpr); ok && s.Sel.Name == "Reason" {
						add(n.Rhs[0])
					}
				}
				return true
			})
		}
	}
	// Those of the connection to the relay come from its own package and get into the record as they are.
	for _, err := range []error{link.ErrBusy, link.ErrTooLarge, link.ErrCallFailed, link.ErrFailed, link.ErrUnknownTool, link.ErrOldRelay, link.ErrOtherDevice, fmt.Errorf("%w: a call needs valid arguments", link.ErrMessage)} {
		reasons = append(reasons, err.Error())
	}
	if len(reasons) < 26 {
		t.Fatalf("only %d reasons found, so this test looks at the wrong places: %q", len(reasons), reasons)
	}
	used := map[string]bool{}
	for _, r := range reasons {
		for _, reason := range []string{r, lastOwn + r} {
			n := WhatNext(reason)
			if n == nil {
				t.Errorf("no next step for %q", reason)
				continue
			}
			used[n.Short+n.Text] = true
		}
	}
	for _, n := range nexts {
		if !used[n.Short+n.Text] {
			t.Errorf("no reason for %q", n.reason)
		}
		if n.Short == "" || len(n.Short) > 22 || !regexp.MustCompile(`^[A-Z].*\.$`).MatchString(n.Text) || (n.URL == "") != (n.Label == "") {
			t.Errorf("not a next step for people: %+v", n.Next)
		}
	}
	if n := WhatNext(`the relay "secret-`); n == nil || n.Short != "Relay not connected" {
		t.Errorf("a relay with a name that gets cut: %+v", n)
	}
	// Whoever pressed a button on a page can't ask for less. And an error from the relay can be its limit.
	for reason, want := range map[string]string{
		"the relay answered with an error":                                                         "Or the question named no device, or doesn't fit this kind of device. The relay also refuses calls when too many come at once.",
		"the call took longer than 90 seconds and was stopped: try again":                          "Try again.",
		"the call took longer than 90 seconds and was stopped: try again, or ask for less at once": "Ask for less at once",
		"the answer is larger than 640 KB":                                                         "\"besfort review --device NAME\" shows all of it. NAME is the name of the device. For a question about a rule, look",
		"the answer is larger than 640 KB: ask for less":                                           "Ask for less at once",
	} {
		if n := WhatNext(reason); n == nil || !strings.Contains(n.Text, want) {
			t.Errorf("%q: %+v", reason, n)
		}
	}
	for _, reason := range []string{"", "something else", `a device says: the relay has no such tool`} {
		if n := WhatNext(reason); n != nil {
			t.Errorf("%q has the next step %+v", reason, n)
		}
	}
}
