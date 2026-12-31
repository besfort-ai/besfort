// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/guard"
)

// cmdCompare says what is different between two backup files. Like the review of a backup file, it asks no
// device, needs no settings and writes no audit line.
func cmdCompare(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("compare takes the names of two backup files, the older one first")
	}
	var files [2]*os.File
	for i, which := range []string{"first", "second"} {
		file, err := openRegular(fs.Arg(i))
		if err != nil {
			return incompleteError{fmt.Errorf("the %s file can't be compared: %w. There is no comparison", which, err)}
		}
		defer file.Close()
		files[i] = file
	}
	d, err := fortigate.Compare(files[0], files[1])
	if err != nil {
		return incompleteError{fmt.Errorf("%w. There is no comparison", err)}
	}
	checked, err := guard.CheckContext(ctx, d, math.MaxInt)
	if ctx.Err() != nil {
		return errStopped
	}
	if err != nil {
		return err
	}
	return printReview(checked.JSON, &fortigate.Differences{}, false, stdout)
}
