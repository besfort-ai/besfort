// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command words is for go generate in internal/support. It writes the words of the relay's messages into
// words.txt. The file from besfort support shows only these.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/support"
)

func main() {
	list, err := words()
	if err == nil {
		// Each word has its own line, so that two changes with new messages rarely touch the same one.
		err = os.WriteFile("words.txt", []byte(strings.Join(list, "\n")+"\n"), 0o644) //nolint:gosec // it is a part of the code
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// never are words in the relay's texts that are also the names of people.
var never = []string{"claude", "jan", "mark"}

// words collects them from the texts in the code that runs in the relay.
func words() ([]string, error) {
	seen := map[string]bool{}
	// Not the packages with examples of secrets, and not the list of checks for a review.
	for _, folder := range []string{"cmd/besfort", "connectors/activedirectory", "connectors/apidevices", "connectors/entra", "connectors/fortigate", "connectors/snmpdevices", "connectors/switches", "connectors/veeam", "internal/audit", "internal/config", "internal/devicetls",
		"internal/infisical", "internal/keyserver", "internal/mcpserver", "internal/microsoft", "internal/openbao", "internal/secrets", "internal/snmp", "pkg/link", "pkg/sdk"} {
		err := filepath.WalkDir(filepath.Join("..", "..", folder), func(path string, _ fs.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(filepath.ToSlash(path), "connectors/entra/roles.go") { // that one is a list of names
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					// Some messages are put together before, such as the way out of an error.
					switch n := n.(type) {
					case *ast.AssignStmt:
						add(seen, n.Rhs)
					case *ast.ValueSpec:
						add(seen, n.Values)
					case *ast.ReturnStmt:
						add(seen, n.Results)
					case *ast.CompositeLit: // a list of reasons for the middle of a message, so each begins with a small letter
						if _, ok := n.Type.(*ast.MapType); !ok {
							return true
						}
						for _, e := range n.Elts {
							reason, ok := e.(*ast.KeyValueExpr).Value.(*ast.BasicLit)
							if ok && len(reason.Value) > 1 && reason.Value[1] >= 'a' && reason.Value[1] <= 'z' {
								add(seen, []ast.Expr{reason})
							}
						}
					}
					return true
				}
				if f, ok := call.Fun.(*ast.SelectorExpr); ok && (f.Sel.Name == "Errorf" || f.Sel.Name == "New" || f.Sel.Name == "Sprintf") {
					add(seen, call.Args)
				}
				return true
			})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	list := make([]string, 0, len(seen))
	for w := range seen {
		if !slices.Contains(never, w) {
			list = append(list, w)
		}
	}
	slices.Sort(list)
	return list, nil
}

// add takes the words of whole sentences, and the paths of FortiOS. A single word may be an example.
func add(seen map[string]bool, texts []ast.Expr) {
	for _, e := range texts {
		if sum, ok := e.(*ast.BinaryExpr); ok {
			add(seen, []ast.Expr{sum.X, sum.Y})
			continue
		}
		text, ok := e.(*ast.BasicLit)
		if !ok || text.Kind != token.STRING {
			continue
		}
		s, _ := strconv.Unquote(text.Value)
		if words := support.Words(s); len(strings.Fields(s)) > 2 || strings.HasPrefix(s, "/api/v2/") {
			for _, w := range words {
				seen[w] = true
			}
		}
	}
}
