// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Connector holds the configured backup servers and offers their tools.
type Connector struct{ clients []*Client }

// New builds a connector for the given servers.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.name] {
			return nil, fmt.Errorf("%s: device name %q used twice", product, c.name)
		}
		seen[c.name] = true
	}
	return &Connector{clients}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "veeam" }

// client is the server a call is for. The record of the call then names it.
func (c *Connector) client(ctx context.Context, name string) (*Client, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.name == name || name == "" && len(c.clients) == 1 {
			sdk.Asks(ctx, cl.name)
			return cl, cl.unusable
		}
		names = append(names, cl.name)
	}
	return nil, fmt.Errorf("pass device, one of the configured backup servers: %s", strings.Join(names, ", "))
}

// Status signs in and reads the clock of the server.
func (c *Connector) Status(ctx context.Context, device string) (*Status, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.status(ctx)
}

// Devices implements [sdk.DeviceLister]. Veeam tells its version only to its administrators, so it is empty.
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		out = append(out, sdk.Device{Name: cl.name, Type: "Veeam", Kind: "backup server", Address: cl.host, Hide: cl.hide, Check: func(ctx context.Context) (string, error) {
			if cl.unusable != nil {
				return "", cl.unusable
			}
			_, err := cl.status(ctx)
			return "", err
		}, Ends: func(ctx context.Context) (sdk.End, error) {
			if cl.unusable != nil {
				return sdk.End{}, cl.unusable
			}
			st, err := cl.status(ctx)
			if err != nil {
				return sdk.End{}, err
			}
			return st.End(), nil
		}})
	}
	return out
}

// DeviceArg is the argument every tool has.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

// JobArgs say which part of the jobs an answer holds.
type JobArgs struct {
	DeviceArg
	Offset int `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// RunArgs say which runs to look for.
type RunArgs struct {
	JobArgs
	Days int `json:"days,omitempty" jsonschema:"Only runs that started in this many days before now. Default 2, at most 14."`
}

// MachineArgs say which machines to look for.
type MachineArgs struct {
	DeviceArg
	Search string `json:"search,omitempty" jsonschema:"Only machines with this text in the name, upper or lower case. A name that the relay hides can't be found."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 50, at most 200. Each one is a question to the server."`
}

// NameArgs say which names to look for.
type NameArgs struct {
	DeviceArg
	Names []string `json:"names" jsonschema:"The names of the computers, at most 100, for example from list_directory_computers. Ask again for more."`
}

// StorageArgs say which places for backups to look for.
type StorageArgs struct {
	DeviceArg
	Search string `json:"search,omitempty" jsonschema:"Only storage with this text in the name, upper or lower case. A name that the relay hides can't be found."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

var (
	errNegative = &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}
	errDays     = &sdk.ArgError{Err: fmt.Errorf("days must be from 1 to %d", mostDays)}
)

const (
	forVeeam = "Works for Veeam Backup & Replication. "
	noProof  = "Success doesn't prove that a restore works, and a machine that nobody added to a job is missing here. So never say that everything is backed up."
)

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			forVeeam+"Whether the backup server answers and takes the sign-in of the relay, and its clock. "+devicetls.ForTools+" "+
				"It says nothing about backups: the tools list_backup_jobs, list_backup_runs, list_backed_up_machines and list_backup_storage do. Veeam tells its version only to its administrators, so it is missing, too.",
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) { return c.Status(ctx, a.Device) }),
		sdk.MustTool("list_backup_jobs", "List backup jobs",
			forVeeam+"Its jobs with status, last result, last run and next run. results counts all jobs. A job that runs now has the last result \"still running\", which is no failure and no success. "+
				"One with the status Disabled doesn't run by itself. Jobs for copies and other work are in the list too, and kind says which. A good result can be old, so compare last_run with server_time. "+noProof,
			sdk.Read, func(ctx context.Context, a JobArgs) (any, error) {
				if a.Offset < 0 || a.Limit < 0 {
					return nil, errNegative
				}
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.jobs(ctx, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_backup_runs", "List backup runs",
			forVeeam+"What the backup jobs did in the last days, for each machine or share, with result, start, end, and Veeam's message when it isn't Success. results counts all backups since then, and what to look at comes first. A run without other_kind is a backup of what its name says, a machine or a share, and one of a share says nothing about the machine. One with other_kind can be a copy, a backup of logs, a clean-up or a part of a machine, is counted in other_results, and its Success says nothing about the backup. A machine can be there several times, for example when a failed run was tried again. "+
				"A run that began earlier and still goes on is missing here. A machine that isn't in the list can still have an older backup. "+noProof,
			sdk.Read, func(ctx context.Context, a RunArgs) (any, error) {
				switch {
				case a.Offset < 0 || a.Limit < 0:
					return nil, errNegative
				case a.Days < 0 || a.Days > mostDays:
					return nil, errDays
				}
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.runs(ctx, cmp.Or(a.Days, usualDays), a.Offset, a.Limit)
			}),
		sdk.MustTool("list_backed_up_machines", "List backed up machines",
			forVeeam+"The machines and shares that Veeam has in its backups, each with its newest copy, how old it is, and Veeam's mark because of malware. Only the state good copy means a good one: a backup by its type, neither corrupted nor incomplete, and marked as clean, as far as Veeam says. "+
				"Every other state says what is wrong or not known, and then newest_copy is no good copy. Machines without any copy come first, then those whose last run failed. states counts only this part of the list. "+
				"kind and platform say what Veeam calls it. Not everything is a machine or a share, and a whole computer can be there as Directory. A machine is there once for each backup it is in, so look for the same name before you say that it has no copy. "+
				"A good copy doesn't prove that a restore works, and it can hold only a part of the machine, such as some disks: the relay can't see that. It can also be months old, so always say its date. An old one can belong to a machine that is gone. A machine that nobody added to a job is missing here. So never say that everything is backed up.",
			sdk.Read, func(ctx context.Context, a MachineArgs) (any, error) {
				if a.Offset < 0 || a.Limit < 0 {
					return nil, errNegative
				}
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.machines(ctx, a.Search, a.Offset, a.Limit)
			}),
		sdk.MustTool("find_machines_without_backup", "Find machines without a backup",
			forVeeam+"Which of these computers Veeam has in no backup. Give it names that you got from another place, such as list_directory_computers of a domain, list_public_addresses of Microsoft Azure or the person, at most 100 at once. "+
				"The result of each name: \"not found\" first, then \"in a backup, but without a copy\", then \"maybe\" with the names in Veeam that look like it, such as the same name in another domain, or something with this name that isn't surely a machine, then \"in a backup\". results counts them. "+
				"names_in_veeam beside \"in a backup\" are names with the same host in another spelling: show them. A backup can hold only a part of a machine. "+
				"The relay compares only names. So not found doesn't prove that a computer has no backup: a machine in Azure can have one in Azure itself, which the relay doesn't read. It is for the person to look there, and maybe is for the person to decide. Say which computers you asked for, because nobody looked for the others.",
			sdk.Read, func(ctx context.Context, a NameArgs) (any, error) {
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.lookup(ctx, a.Names)
			}),
		sdk.MustTool("list_backup_storage", "List backup storage",
			forVeeam+"How full the places for backups are that Veeam calls repositories: capacity, free and used space in GB, how many percent of the capacity are free, and whether Veeam says that the place is online. "+
				"Offline ones come first, then those where something is not known, then those with the least free space. states counts all that were found. \"not known\" is neither full nor fine, so name it. "+
				"The relay doesn't say from when on a place is nearly full. used_gb is what Veeam says, and with free_gb it doesn't have to make up the capacity. out_of_date is about the parts of Veeam there, not about the numbers. "+
				"part_of names a larger place (scale-out repository) that this one is a part of, and part what it is used for there. The relay doesn't know whether a part is in maintenance or sealed, and then its free space is no use. "+
				"Don't add the places up: the larger one can be in the list, too. External repositories in a cloud and those for backups of applications are other lists of Veeam that the relay doesn't read, so say that they are missing. Free space doesn't prove that the backups there are good.",
			sdk.Read, func(ctx context.Context, a StorageArgs) (any, error) {
				if a.Offset < 0 || a.Limit < 0 {
					return nil, errNegative
				}
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.storage(ctx, a.Search, a.Offset, a.Limit)
			}),
		c.reviewTool(),
	}
}
