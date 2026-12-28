// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command peek says which of these files its user can read or change.
package main

import (
	"fmt"
	"os"
)

func main() {
	for _, path := range os.Args[1:] {
		if _, err := os.ReadFile(path); err == nil {
			fmt.Println("reads", path)
		}
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_ = f.Close()
			fmt.Println("writes", path)
		}
		if err := os.Rename(path, path+"-moved"); err == nil {
			fmt.Println("moves", path)
		}
	}
}
