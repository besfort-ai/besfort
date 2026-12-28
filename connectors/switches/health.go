// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"cmp"
	"context"
	"slices"

	"github.com/besfort-ai/relay/internal/snmp"
)

var (
	// HOST-RESOURCES-MIB, RFC 2790. Its list of programs stays out: it holds what they were started with, also passwords.
	storageType   = oid("1.3.6.1.2.1.25.2.3.1.2")
	storageName   = oid("1.3.6.1.2.1.25.2.3.1.3")
	storageUnit   = oid("1.3.6.1.2.1.25.2.3.1.4")
	storageSize   = oid("1.3.6.1.2.1.25.2.3.1.5")
	storageUsed   = oid("1.3.6.1.2.1.25.2.3.1.6")
	storageTypes  = oid("1.3.6.1.2.1.25.2.1")
	hostDevice    = oid("1.3.6.1.2.1.25.3.2.1.3")
	printerState  = oid("1.3.6.1.2.1.25.3.5.1.1")
	printerErrors = oid("1.3.6.1.2.1.25.3.5.1.2")

	// Printer-MIB, RFC 3805
	supplyClass = oid("1.3.6.1.2.1.43.11.1.1.4")
	supplyName  = oid("1.3.6.1.2.1.43.11.1.1.6")
	supplyUnit  = oid("1.3.6.1.2.1.43.11.1.1.7")
	supplyMost  = oid("1.3.6.1.2.1.43.11.1.1.8")
	supplyLevel = oid("1.3.6.1.2.1.43.11.1.1.9")

	// UPS-MIB, RFC 1628
	upsMaker     = oid("1.3.6.1.2.1.33.1.1.1.0")
	upsModel     = oid("1.3.6.1.2.1.33.1.1.2.0")
	upsSoftware  = oid("1.3.6.1.2.1.33.1.1.3.0")
	upsBattery   = oid("1.3.6.1.2.1.33.1.2.1.0")
	upsOnBattery = oid("1.3.6.1.2.1.33.1.2.2.0")
	upsMinutes   = oid("1.3.6.1.2.1.33.1.2.3.0")
	upsCharge    = oid("1.3.6.1.2.1.33.1.2.4.0")
	upsSource    = oid("1.3.6.1.2.1.33.1.4.1.0")
	upsAlarms    = oid("1.3.6.1.2.1.33.1.6.1.0")
	upsLoad      = oid("1.3.6.1.2.1.33.1.4.4.1.5")
)

// Health is what a server, a storage system, a printer or a UPS says about its state.
type Health struct {
	Device      string     `json:"device"`
	NotTested   string     `json:"not_tested,omitempty"`
	Storage     []*Storage `json:"storage,omitempty"`
	MoreStorage int        `json:"more_storage,omitempty"`
	Printers    []*Printer `json:"printers,omitempty"`
	UPS         *UPS       `json:"ups,omitempty"`
	NotOffered  []string   `json:"not_offered,omitempty"`
}

// Storage is a disk, a volume or the memory.
type Storage struct {
	Name        *string `json:"name,omitempty"`
	Kind        string  `json:"kind,omitempty"`
	SizeBytes   *uint64 `json:"size_bytes,omitempty"`
	UsedBytes   *uint64 `json:"used_bytes,omitempty"`
	UsedPercent *uint64 `json:"used_percent,omitempty"`

	unit, size, used *uint64
}

// Printer is a printer with its toner, ink and the like.
type Printer struct {
	Name     *string   `json:"name,omitempty"`
	State    string    `json:"state,omitempty"`
	Problems []string  `json:"problems,omitzero"` // empty when the printer says that it has none
	Supplies []*Supply `json:"supplies,omitempty"`
}

// Supply is something that is used up, or a container that fills. For a container, left is the room in it.
type Supply struct {
	Name        *string `json:"name,omitempty"`
	Kind        string  `json:"kind,omitempty"`
	LeftPercent *uint64 `json:"left_percent,omitempty"`
	SomeLeft    bool    `json:"some_left,omitempty"` // the printer only knows that it is not empty, or not full

	unit, most, level int64
}

// UPS is an uninterruptible power supply.
type UPS struct {
	Maker            *string `json:"maker,omitempty"`
	Model            *string `json:"model,omitempty"`
	Software         *string `json:"software,omitempty"`
	Battery          string  `json:"battery,omitempty"`
	Source           string  `json:"output_source,omitempty"`
	OnBatterySeconds *uint64 `json:"on_battery_seconds,omitempty"`
	MinutesLeft      *uint64 `json:"minutes_left,omitempty"`
	ChargePercent    *uint64 `json:"charge_percent,omitempty"`
	LoadPercent      *uint64 `json:"load_percent,omitempty"` // of the output line with the most
	Alarms           *uint64 `json:"alarms,omitempty"`
}

var (
	storageKinds  = []string{1: "other", 2: "memory", 3: "virtual memory", 4: "fixed disk", 5: "removable disk", 6: "floppy disk", 7: "compact disc", 8: "RAM disk", 9: "flash memory", 10: "network disk"}
	printerStates = []string{1: "other", 2: "unknown", 3: "idle", 4: "printing", 5: "warming up"}
	// The bits of a printer's errors, from the highest bit of the first byte on.
	printerProblems = []string{"low paper", "no paper", "low toner", "no toner", "door open", "jammed", "offline", "service requested", "input tray missing", "output tray missing", "toner or ink missing", "output nearly full", "output full", "input tray empty", "maintenance overdue"}
	supplyKinds     = []string{1: "other", 3: "supply", 4: "waste container"}
	batteries       = []string{1: "unknown", 2: "normal", 3: "low", 4: "depleted"}
	sources         = []string{1: "other", 2: "none", 3: "normal", 4: "bypass", 5: "battery", 6: "booster", 7: "reducer"}
)

// mostStorage is how many entries one answer has. A server with many containers has one for each of their folders.
const mostStorage = 200

// Health reads storage, printers and the UPS.
func (c *Client) Health(ctx context.Context) (*Health, error) {
	h := &Health{Device: c.name, NotTested: c.notTested()}
	missing, err := c.read(ctx, func(r *reading) error {
		// Without a name, the user may read nothing. Then every part would look as if it wasn't there.
		if _, err := r.system(); err != nil {
			return err
		}
		all, err := r.storage()
		if err != nil {
			return err
		}
		h.MoreStorage = max(0, len(all)-mostStorage)
		h.Storage = all[:len(all)-h.MoreStorage]
		if h.Printers, err = r.printers(); err != nil {
			return err
		}
		if h.UPS, err = r.ups(); err != nil {
			return err
		}
		for what, there := range map[string]bool{"storage": len(all) > 0, "printers": len(h.Printers) > 0, "ups": h.UPS != nil} {
			if !there {
				r.lacks(what)
			}
		}
		slices.Sort(r.missing)
		return nil
	})
	if err != nil {
		return nil, err
	}
	h.NotOffered = missing
	return h, nil
}

// rows gives each row of a table its place, in the order in which the device names them.
func rows[T any](all *[]*T) func(snmp.OID) *T {
	at := map[string]*T{}
	return func(i snmp.OID) *T {
		key := i.String()
		if at[key] == nil {
			at[key] = new(T)
			*all = append(*all, at[key])
		}
		return at[key]
	}
}

func (r *reading) storage() (all []*Storage, err error) {
	row := rows(&all)
	err = r.columns(
		column{oid: storageType, any: func(i snmp.OID, v snmp.Value) {
			if v.Kind == snmp.ObjectID && len(v.OID) == len(storageTypes)+1 && v.OID.In(storageTypes) {
				row(i).Kind = nameOf(storageKinds, uint64(v.OID[len(storageTypes)]))
			}
		}},
		column{oid: storageName, octets: func(i snmp.OID, b []byte) { row(i).Name = textOf(b) }},
		column{oid: storageUnit, number: func(i snmp.OID, n uint64) { row(i).unit = &n }},
		column{oid: storageSize, number: func(i snmp.OID, n uint64) { row(i).size = &n }},
		column{oid: storageUsed, number: func(i snmp.OID, n uint64) { row(i).used = &n }},
	)
	if err != nil {
		return nil, err
	}
	for _, s := range all {
		// These three have 31 bits, so nothing here gets too large for 64.
		const most = 1 << 31
		if s.unit == nil || *s.unit == 0 || *s.unit >= most {
			continue
		}
		bytes := func(n *uint64) *uint64 {
			if n == nil || *n >= most {
				return nil
			}
			b := *n * *s.unit
			return &b
		}
		s.SizeBytes, s.UsedBytes = bytes(s.size), bytes(s.used)
		if s.SizeBytes != nil && s.UsedBytes != nil && *s.size > 0 && *s.used <= *s.size {
			p := *s.used * 100 / *s.size
			s.UsedPercent = &p
		}
	}
	return all, nil
}

func (r *reading) printers() (all []*Printer, err error) {
	at := map[uint32]*Printer{}
	printer := func(i uint32) *Printer {
		if at[i] == nil {
			at[i] = &Printer{}
			all = append(all, at[i])
		}
		return at[i]
	}
	type part struct {
		printer uint32
		*Supply
	}
	var parts []*part
	row := rows(&parts)
	supply := func(i snmp.OID) *part { // the number of the printer, and of the supply in it
		if len(i) != 2 {
			return &part{Supply: &Supply{}}
		}
		p := row(i)
		if p.Supply == nil {
			p.printer, p.Supply = i[0], &Supply{level: -2}
		}
		return p
	}
	signed := func(set func(*Supply, int64)) func(snmp.OID, snmp.Value) {
		return func(i snmp.OID, v snmp.Value) {
			if v.Kind == snmp.Integer {
				set(supply(i).Supply, v.Int)
			}
		}
	}
	if err := r.columns(
		column{oid: printerState, number: func(i snmp.OID, n uint64) { printer(one(i)).State = nameOf(printerStates, n) }},
		column{oid: printerErrors, octets: func(i snmp.OID, b []byte) { printer(one(i)).Problems = problems(b) }},
		column{oid: supplyClass, any: signed(func(s *Supply, n int64) { s.Kind = nameOf(supplyKinds, uint64(max(n, 0))) })},
		column{oid: supplyName, octets: func(i snmp.OID, b []byte) { supply(i).Name = textOf(b) }},
		column{oid: supplyUnit, any: signed(func(s *Supply, n int64) { s.unit = n })},
		column{oid: supplyMost, any: signed(func(s *Supply, n int64) { s.most = n })},
		column{oid: supplyLevel, any: signed(func(s *Supply, n int64) { s.level = n })},
	); err != nil {
		return nil, err
	}
	for _, p := range parts {
		s := p.Supply
		const percent = 19
		switch {
		case s.level == -3:
			s.SomeLeft = true
		case s.level >= 0 && s.most > 0 && s.level <= s.most && s.most < 1<<31:
			n := uint64(max(0, s.level*100/s.most))
			s.LeftPercent = &n
		case s.level >= 0 && s.level <= 100 && s.most <= 0 && s.unit == percent:
			n := uint64(s.level)
			s.LeftPercent = &n
		}
		printer(p.printer).Supplies = append(printer(p.printer).Supplies, s)
	}
	if len(all) == 0 {
		return nil, nil
	}
	return all, r.columns(column{oid: hostDevice, octets: func(i snmp.OID, b []byte) {
		if p := at[one(i)]; p != nil {
			p.Name = textOf(b)
		}
	}})
}

func problems(b []byte) []string {
	all := []string{}
	for n, name := range printerProblems {
		if n/8 < len(b) && b[n/8]&(0x80>>(n%8)) != 0 {
			all = append(all, name)
		}
	}
	return all
}

func (r *reading) ups() (*UPS, error) {
	values, err := r.Get(upsMaker, upsModel, upsSoftware, upsBattery, upsOnBattery, upsMinutes, upsCharge, upsSource, upsAlarms)
	if err != nil {
		return nil, err
	}
	u, there := &UPS{}, false
	for i, to := range []**string{&u.Maker, &u.Model, &u.Software} {
		if v := values[i].Value; v.Kind == snmp.Octets {
			*to, there = textOf(v.Bytes), true
		}
	}
	if n, ok := number(values[3].Value); ok {
		u.Battery, there = nameOf(batteries, n), true
	}
	if n, ok := number(values[7].Value); ok {
		u.Source, there = nameOf(sources, n), true
	}
	for i, to := range map[int]**uint64{4: &u.OnBatterySeconds, 5: &u.MinutesLeft, 6: &u.ChargePercent, 8: &u.Alarms} {
		if n, ok := number(values[i].Value); ok {
			*to, there = &n, true
		}
	}
	if !there {
		return nil, nil
	}
	return u, r.columns(column{oid: upsLoad, number: func(_ snmp.OID, n uint64) {
		n = max(n, *cmp.Or(u.LoadPercent, &n))
		u.LoadPercent = &n
	}})
}
