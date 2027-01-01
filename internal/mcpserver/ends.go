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

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// endDate is the certificate of one device.
type endDate struct {
	Device string `json:"device"`
	Type   string `json:"type"`
	Ends   string `json:"ends"`
	Note   string `json:"note,omitempty"`
}

// insideDate is one more thing in a device that runs out, such as a license.
type insideDate struct {
	Device string `json:"device"`
	What   string `json:"what"`
	Ends   string `json:"ends"`
	Note   string `json:"note,omitempty"`
}

// mostInside is how many of them an answer has. The first to end stay.
const mostInside = 200

// noDate is a device without a date, and why.
type noDate struct {
	Device string `json:"device"`
	Type   string `json:"type"`
	Reason string `json:"reason"`
}

// endDates is the answer of list_end_dates.
type endDates struct {
	Certificates []endDate    `json:"certificates"`
	Inside       []insideDate `json:"inside"`
	NotKnown     []noDate     `json:"not_known"`
	Notes        []string     `json:"notes"`
}

// errBusy is the reason for a device that had no call left.
var errBusy = errors.New("the relay did not ask this device, because it got too many calls in a short time. Wait a minute and ask again")

var errNoEnd = errors.New("the relay knows no such date for this kind of device")

// listEndDates is the tool that asks every device when its certificate ends, all at the same time.
func (ts *Tools) listEndDates() *sdk.Tool {
	return sdk.MustTool("list_end_dates", "What runs out soon?",
		"When do certificates run out? Asks all devices in one call for the certificate at their address, for Microsoft Entra ID and Microsoft Azure the one with which the relay signs in, and lists the days (UTC), the first one on top. "+
			"When note is there, it is soon or over: tell the user. not_known names the devices without a date: tell the user, and never say that they are fine. Look at each reason: when it says that the certificate expired, the relay can't connect any more, and that is the most urgent one. inside is what else runs out in a FortiGate: its licenses and support contract, and the certificates that somebody put there, such as for a VPN. For other devices the relay doesn't look at these. Which Windows computers get no more free updates, or only for 180 more days, isn't here either: when a domain is in list_devices, ask list_directory_computers for that, too.",
		sdk.Read, func(ctx context.Context, _ struct{}) (any, error) {
			only, _ := ctx.Value(onlyKey{}).(only)
			var all []sdk.Device
			for _, c := range ts.devices.listers {
				for _, d := range c.Devices() {
					if only.has(d.Name) {
						About(ctx, d.Name) // also so that what one of them hides stays hidden in the whole answer
						all = append(all, d)
					}
				}
			}
			about, _ := ctx.Value(askedKey{}).(*asked)
			ends, failed := make([]sdk.End, len(all)), make([]error, len(all))
			inside, unread := make([][]sdk.NamedEnd, len(all)), make([][]error, len(all))
			places := make(chan struct{}, checksAtOnce)
			var wg sync.WaitGroup
			for i, d := range all {
				if !MayAsk(ctx, d.Name) { // the others still have their day
					failed[i] = errBusy
					continue
				}
				places <- struct{}{}
				wg.Go(func() {
					defer func() { <-places }()
					if ends[i], failed[i] = ts.endOf(ctx, d); failed[i] == nil && d.Inside != nil {
						inside[i], unread[i] = ts.insideOf(ctx, d)
					}
				})
			}
			wg.Wait()
			out := endDates{Certificates: []endDate{}, Inside: []insideDate{}, NotKnown: []noDate{}, Notes: []string{"certificates has the one at the address of each device. Only for a FortiGate does the relay also look at licenses, support contracts and other certificates, such as those of a VPN: they stand in inside."}}
			notKnown := func(d sdk.Device, err error) {
				text, removed := ts.hide(d).Error(err)
				if removed > 0 && about != nil {
					about.removed = append(about.removed, guard.Warning{Path: fmt.Sprintf("$.not_known[%d].reason", len(out.NotKnown)), Reason: "secret or instruction in an error"})
				}
				out.NotKnown = append(out.NotKnown, noDate{d.Name, d.Type, guard.Cut(text, link.MaxDeviceText-3)}) // cut at the end: nobody knows half an address for one
			}
			for i, d := range all {
				if failed[i] != nil {
					notKnown(d, failed[i])
					continue
				}
				out.Certificates = append(out.Certificates, endDate{d.Name, d.Type, ends[i].Day, ends[i].Note})
				for _, e := range inside[i] {
					out.Inside = append(out.Inside, insideDate{d.Name, e.What, e.Day, e.Note})
				}
				for _, err := range unread[i] {
					notKnown(d, err)
				}
			}
			slices.SortStableFunc(out.Inside, func(a, b insideDate) int { return cmp.Compare(a.Ends, b.Ends) })
			if n := len(out.Inside); n > mostInside {
				out.Inside = out.Inside[:mostInside]
				out.Notes = append(out.Notes, fmt.Sprintf("inside has the first %d of %d: the others end later.", mostInside, n))
			}
			slices.SortStableFunc(out.Certificates, func(a, b endDate) int { return cmp.Compare(a.Ends, b.Ends) })
			return out, nil
		})
}

// insideOf asks one device what else runs out in it.
func (ts *Tools) insideOf(ctx context.Context, d sdk.Device) (found []sdk.NamedEnd, unread []error) {
	defer func() {
		if v := recover(); v != nil {
			ts.opts.Logger.Error("the question for licenses and other certificates crashed", "device", d.Name, "panic", crash.Where(v))
			found, unread = nil, []error{errors.New("licenses and other certificates: the check crashed")}
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	return d.Inside(ctx)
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
