// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/besfort-ai/relay/internal/crash"
	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/pkg/link"
	"github.com/besfort-ai/relay/pkg/sdk"
)

// endDate is the certificate of one device.
type endDate struct {
	Device string `json:"device"`
	Type   string `json:"type"`
	Ends   string `json:"ends"`
	Note   string `json:"note,omitempty"`
}

// noDate is a device without a date, and why.
type noDate struct {
	Device string `json:"device"`
	Type   string `json:"type"`
	Reason string `json:"reason"`
}

// endDates is the answer of list_end_dates.
type endDates struct {
	Certificates []endDate `json:"certificates"`
	NotKnown     []noDate  `json:"not_known"`
	Notes        []string  `json:"notes"`
}

var errNoEnd = errors.New("the relay knows no such date for this kind of device")

// listEndDates is the tool that asks every device when its certificate ends, all at the same time.
func (ts *Tools) listEndDates() *sdk.Tool {
	return sdk.MustTool("list_end_dates", "What runs out soon?",
		"When do certificates run out? Asks all devices in one call for the certificate at their address, for Microsoft Entra ID and Microsoft Azure the one with which the relay signs in, and lists the days (UTC), the first one on top. "+
			"When note is there, it is soon or over: tell the user. not_known names the devices without a date: tell the user, and never say that they are fine. Look at each reason: when it says that the certificate expired, the relay can't connect any more, and that is the most urgent one. It doesn't look at licenses, support contracts or other certificates, such as those of a VPN.",
		sdk.Read, func(ctx context.Context, _ struct{}) (any, error) {
			only, _ := ctx.Value(onlyKey{}).(only)
			var all []sdk.Device
			for _, c := range ts.devices.listers {
				for _, d := range c.Devices() {
					if only.has(d.Name) {
						sdk.Asks(ctx, d.Name) // also so that what one of them hides stays hidden in the whole answer
						all = append(all, d)
					}
				}
			}
			about, _ := ctx.Value(askedKey{}).(*asked)
			ends, failed := make([]sdk.End, len(all)), make([]error, len(all))
			places := make(chan struct{}, checksAtOnce)
			var wg sync.WaitGroup
			for i, d := range all {
				places <- struct{}{}
				wg.Go(func() {
					defer func() { <-places }()
					ends[i], failed[i] = ts.endOf(ctx, d)
				})
			}
			wg.Wait()
			out := endDates{Certificates: []endDate{}, NotKnown: []noDate{}, Notes: []string{"This is only about these certificates. The relay doesn't look at licenses, support contracts or other certificates of a device, such as those of a VPN."}}
			for i, d := range all {
				if failed[i] != nil {
					text, removed := ts.hide(d).Error(failed[i])
					if removed > 0 && about != nil {
						about.removed = append(about.removed, guard.Warning{Path: fmt.Sprintf("$.not_known[%d].reason", len(out.NotKnown)), Reason: "secret or instruction in an error"})
					}
					out.NotKnown = append(out.NotKnown, noDate{d.Name, d.Type, guard.Cut(text, link.MaxDeviceText-3)}) // cut at the end: nobody knows half an address for one
					continue
				}
				out.Certificates = append(out.Certificates, endDate{d.Name, d.Type, ends[i].Day, ends[i].Note})
			}
			slices.SortStableFunc(out.Certificates, func(a, b endDate) int { return cmp.Compare(a.Ends, b.Ends) })
			return out, nil
		})
}

// endOf asks one device. One that crashes has given no date.
func (ts *Tools) endOf(ctx context.Context, d sdk.Device) (end sdk.End, err error) {
	defer func() {
		if v := recover(); v != nil {
			ts.opts.Logger.Error("the question for the end of a certificate crashed", "device", d.Name, "panic", crash.Where(v))
			end, err = sdk.End{}, errors.New("the check crashed")
		}
	}()
	if d.Ends == nil {
		return end, errNoEnd
	}
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	end, err = d.Ends(ctx)
	if caught := (*crash.Error)(nil); errors.As(err, &caught) {
		ts.opts.Logger.Error("the question for the end of a certificate crashed", "device", d.Name, "panic", caught.Place)
	}
	if err == nil && end.Day == "" {
		err = errors.New("the device showed no certificate")
	}
	return end, err
}
