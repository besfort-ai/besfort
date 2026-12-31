// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
)

// From when on something is a finding. Veeam's guide names no such numbers: they are ours.
const (
	// oldCopy leaves a day of room for a job that runs once a week.
	oldCopy  = 8 * 24 * time.Hour
	lostCopy = 31 * 24 * time.Hour
	// littleSpace and noSpace are percent of the capacity.
	littleSpace = 10
	noSpace     = 3
	fullUp      = 1
	// again is how far the first and the last failure are apart at least. Veeam tries a failed job again some minutes
	// later, and that is still the same night.
	again = 20 * time.Hour
)

// The checks of the Veeam review. An ID never gets another meaning.
var (
	checkNoCopy = &checks.Check{ID: "VEE-001", Title: "A machine in a backup, but without a good copy", Severity: checks.High,
		Reason:  "When this machine breaks today, there is nothing to bring it back from.",
		Fix:     "Look at the last run of the job that has this machine, repair what it names, and run the job once by hand. Then look whether a copy is there.",
		Example: "The machine \"archive\" is in a backup, and Veeam has no copy of it.",
		Repair:  "In the Veeam console, in the list of backups on disk, and in the history of the job.",
		Leave:   "For a machine that somebody added today, until its job has run. Or for one that is gone for good: then take it out of the job."}
	checkBadCopy = &checks.Check{ID: "VEE-002", Title: "The newest copy of a machine is not a good one", Severity: checks.Medium, Unless: "high when Veeam marked it as infected or suspicious",
		Reason:  "Veeam says itself that something is wrong with this copy. Who needs it in an emergency learns that too late. A mark for malware can also mean that the machine itself is infected.",
		Fix:     "With a mark for malware, look at the machine first, and keep the older copies until you know more. Otherwise run the job again. Then try to restore something from the new copy.",
		Example: "The newest copy of \"printserver\" has the mark \"Suspicious\".",
		Repair:  "In the Veeam console. The properties of the backup list its copies.",
		Leave:   "When somebody looked at the machine and the mark was a false alarm."}
	checkOldCopy = &checks.Check{ID: "VEE-003", Title: "The newest good copy of a machine is old", Severity: checks.Medium, Unless: "high when it is more than 31 days old",
		Reason:  "Everything that changed on the machine since then would be lost.",
		Fix:     "Look whether the job of this machine still runs, whether it is disabled, and whether the machine is still in it.",
		Example: "The newest good copy of \"ledger\" is 12 days old. The check looks for more than 8 days, so a job that runs once a week is no finding.",
		Repair:  "In the Veeam console, in the settings of the job, at its machines and its schedule.",
		Leave:   "For a machine that is switched off or gone for good, when you keep its last copy on purpose, and for a job that runs once a month on purpose."}
	checkFails = &checks.Check{ID: "VEE-004", Title: "The backup of a machine fails again and again", Severity: checks.Medium,
		Reason:  "One failed night can happen. When it goes on, the newest copy gets older each day.",
		Fix:     "Read what Veeam says about it in the history of the job, and repair that. Often it is a password that changed, a full disk, or a machine that has another name now.",
		Example: "The backup of \"ledger\" failed 3 times, first on 22 Dec and last on 24 Dec, and no other one ended well.",
		Repair:  "In the Veeam console, in the history of the job. Your AI client can also ask for the runs, with their messages.",
		Leave:   "For a machine that is switched off or gone for good. Better take it out of the job, so that a real failure stands out. An accepted finding opens again after a good run in between, but only for 14 days: then the relay doesn't see that run any more."}
	checkDisabled = &checks.Check{ID: "VEE-005", Title: "A job is disabled", Severity: checks.Low,
		Reason:  "It doesn't run by itself. Often somebody disabled it for a day of work and forgot it, and nothing tells you later: a job that doesn't run doesn't fail.",
		Fix:     "Ask who disabled it and why. Enable it again, or delete it when nobody needs it.",
		Example: "The job \"Old intranet\" has the status Disabled.",
		Repair:  "In the Veeam console, in the list of jobs.",
		Leave:   "For a job that somebody only starts by hand."}
	checkSpace = &checks.Check{ID: "VEE-006", Title: "Storage for backups is nearly full", Severity: checks.Medium, Unless: "high when less than 3 percent are free",
		Reason:  "When the space runs out, no new copy can be saved, and the jobs fail.",
		Fix:     "Look what takes the space: old backups of machines that are gone, or more copies than you need. Otherwise add space, or let a job save somewhere else.",
		Example: "Storage \"Second building\" has 5 percent of its space free. The check looks for less than 10 percent.",
		Repair:  "In the Veeam console, in the list of repositories.",
		Leave:   "When it has been like this for a long time and doesn't grow, or for a part of a larger place whose other parts have enough room. An accepted finding opens again when less than 1 percent is free."}
	checkOffline = &checks.Check{ID: "VEE-007", Title: "Storage for backups is offline", Severity: checks.Medium, Unless: "no finding when the storage is set up for drives that somebody swaps",
		Reason:  "As long as it is offline, nothing can be saved there, and nothing can be restored from there.",
		Fix:     "Did somebody take the disk out on purpose, for example to swap it for another one? Then you can accept this finding. Otherwise look whether the computer or the disk behind it is on, and whether the Veeam server reaches it.",
		Example: "Veeam says that the storage \"Old disk\" isn't online.",
		Repair:  "At the computer or the disk itself. The Veeam console shows the state in the list of repositories.",
		Leave:   "For a disk that you take out on purpose, so that nobody can delete its copies over the network."}
	checkOnePlace = &checks.Check{ID: "VEE-008", Title: "Machines with copies in only one place", Severity: checks.Medium,
		Reason:  "When this one place burns, breaks or gets encrypted, all copies of these machines are gone at once.",
		Fix:     "Add a backup copy job that saves these machines to a second storage, best in another building and where nobody can change or delete the copies.",
		Example: "42 machines have all their copies only in the storage \"Cellar\".",
		Repair:  "In the Veeam console, with a new job of the kind Backup Copy.",
		Leave:   "When there is a second copy that the relay doesn't see, for example on tape, or one that another program makes of the whole storage. An accepted finding opens again when its list changes: a machine is added or gone, or one is in one more or one fewer backup."}
)

// Checks are all checks of the Veeam review.
var Checks = checks.System{Name: "Veeam", Checks: []*checks.Check{checkNoCopy, checkBadCopy, checkOldCopy, checkFails, checkDisabled, checkSpace, checkOffline, checkOnePlace}, NotLookedAt: []string{
	"Whether a copy can be restored. Only a trial shows that.",
	"Whether a disk that somebody can take out is there right now, also when its storage is online and the copies on it are good.",
	"Machines that nobody added to a job. Your AI client can ask for a list of names, such as those of your domain, whether they are in a backup.",
	"Which job a run belongs to. Veeam's list of runs doesn't say it, so runs with the same name count together, also when two jobs or two machines have this name. When some go well and others fail on several days, the report says under not checked that it can't tell.",
	"Whether a copy holds the whole machine, or only some disks or folders.",
	"Whether two places are really apart, or two disks in one computer, and whether one of them is out of reach for somebody who breaks in.",
	"Whether the backups are encrypted, and where the password for them is.",
	"Whether a part of a larger place is in maintenance or sealed.",
	"Storage that Veeam has in other lists, such as external repositories, and tapes.",
	"The version of Veeam, and who may sign in to it. Veeam tells both only to its administrators.",
}}
