// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"regexp"
	"strings"
)

// Next says what somebody can do about a call that was refused, stopped or failed.
type Next struct {
	Short string // why, in a few words
	Text  string // who can do what
	URL   string // the page of Besfort for it, or ""
	Label string // of the link
}

const again = "Ask again in a minute. If it stays like this, whoever runs the server finds the cause in its log."

// nexts belong to the reasons in this package. A record keeps its reason forever, so the words of a
// reason that is no longer in use stay here.
var nexts = []struct {
	reason *regexp.Regexp
	Next
}{
	{regexp.MustCompile(`^all AI access of your organization is paused`), Next{"Access paused", "Nobody can ask anything through Besfort while access is paused. An admin can resume it with the button at the top of every page.", "", ""}},
	{regexp.MustCompile(`^Besfort cannot `), Next{"Could not check", again, "", ""}},
	{regexp.MustCompile(`^no relay is connected`), Next{"No relay", "An admin connects a relay. After that the same question works.", "/relay", "Go to the relay"}},
	{regexp.MustCompile(`^the relay ".*" has no connection to Besfort right now`), Next{"Relay not connected", "After an update of Besfort or a short break the relay comes back by itself, so ask again in a minute. If it stays away, whoever runs its computer checks that it is on and that the relay runs.", "/relay", "See if it is back"}},
	// The name of the relay can be cut, with all that comes after it, when it looks like a secret.
	{regexp.MustCompile(`^the relay "`), Next{"Relay not connected", "Whoever runs the computer with the relay checks that it is on, that the relay runs, and that it reaches Besfort.", "/relay", "See if it is back"}},
	{regexp.MustCompile(`^the connection to the relay ended`), Next{"Relay not connected", "Ask again in a minute. If the relay stays away, whoever runs its computer checks that it is on and that the relay runs.", "/relay", "See if it is back"}},
	{regexp.MustCompile(`^the relay was disconnected`), Next{"Relay disconnected", "An admin did this on purpose, and an admin can connect a relay again.", "/relay", "Go to the relay"}},
	{regexp.MustCompile(`^the relay has no such tool`), Next{"No such tool", "The AI client asked for a tool that the relay does not offer. Restart the AI client, so that it reads the list of tools again. A newer version of the relay may have more tools.", "/questions", "See what the relay can read"}},
	{regexp.MustCompile(`^too many calls: at most .* for each person`), Next{"Too many calls", "Wait a minute and go on. This limit is the same for everybody, and it covers all AI clients of a person together.", "", ""}},
	{regexp.MustCompile(`^too many calls: an admin allows this AI client`), Next{"Too many calls", "Wait a minute and go on. An admin set this limit for this one AI client, and an admin can raise it.", "/clients", "Go to the AI clients"}},
	{regexp.MustCompile(`^this AI client may read only some of the devices, and the relay is too old|^this relay is too old to keep`), Next{"Relay too old", "Whoever runs the computer with the relay updates it. Until then, the person who connected this AI client can let it read every device.", "/relay", "Go to the relay"}},
	{regexp.MustCompile(`^this AI client may not read a device with this name`), Next{"Not a chosen device", "The person who connected this AI client can choose more devices for it.", "/clients", "Go to the AI clients"}},
	// Without the advice to ask for less, it was a button on a page of Besfort.
	{regexp.MustCompile(`^the call took longer than \d+ seconds and was stopped: try again$`), Next{"Took too long", "Try again. If it takes too long again, the device or the connection may be slow.", "/devices", "See the devices"}},
	{regexp.MustCompile(`^the answer is larger than \d+ KB$`), Next{"Too large", "For a review: on the relay's computer, \"besfort review --device NAME\" shows all of it. NAME is the name of the device. For a question about a rule, look at the rules on the device itself.", "", ""}},
	{regexp.MustCompile(`^the call took longer than`), Next{"Took too long", "Ask for less at once, such as one device or one part of the rules. If short questions take this long too, look at the device.", "/devices", "See the devices"}},
	{regexp.MustCompile(`^the answer is larger than`), Next{"Too large", "Ask for less at once, such as one device or one part of the rules.", "", ""}},
	{regexp.MustCompile(`^the relay answered with an error`), Next{"Error from the relay", "Whoever asked has the reason in the answer. Often the device was away, or the key that the relay uses for the device has no right to read this. Or the question named no device, or doesn't fit this kind of device. The relay also refuses calls when too many come at once.", "/devices", "See the devices"}},
	// What pkg/link of the relay returns from a call.
	{regexp.MustCompile(`^the relay has too many calls at the same time`), Next{"Relay is busy", "Ask again in a moment. The relay does only some calls at the same time, for everybody together.", "", ""}},
	{regexp.MustCompile(`^the message is too large`), Next{"Too large", "The question or the answer was too large to send. Ask for less at once.", "", ""}},
	{regexp.MustCompile(`^the relay answered about a device that this call was not allowed`), Next{"Answer dropped", "Nobody got this answer. The relay sent something about a device that this AI client may not read. An admin should find out why: look at the relay's log, and update the relay.", "/relay", "Go to the relay"}},
	{regexp.MustCompile(`^the call failed on the relay|^something went wrong at the other end`), Next{"Failed on the relay", "Ask again later. If it happens again, whoever runs the computer with the relay finds the cause in the relay's log.", "/relay", "See the relay"}},
	{regexp.MustCompile(`^not a valid message`), Next{"Not understood", "The AI client sent something that is no question to a tool. Ask again in other words. If it happens again, update the AI client.", "", ""}},
	{regexp.MustCompile(`^the access of this AI client has ended`), Next{"Access ended", "The person can connect the AI client again.", "/clients", "Go to the AI clients"}},
	{regexp.MustCompile(`^this person was removed`), Next{"Person removed", "An admin did this on purpose, and an admin can let the person in again.", "", ""}},
	{regexp.MustCompile(`^this person is no longer signed in`), Next{"Signed out", "The person signs in and tries again.", "", ""}},
	{regexp.MustCompile(`^the AI client stopped the call`), Next{"By the AI client", "Often nothing is wrong: the person or the AI client did not wait for the answer. If this happens again and again, the device or the connection may be slow.", "", ""}},
	{regexp.MustCompile(`^the page was closed`), Next{"Page closed", "Often nothing is wrong: the person left the page before the answer came. If it takes long each time, the device or the connection may be slow.", "", ""}},
	{regexp.MustCompile(`^\d+ more refused calls? ha(s|ve) no record`), Next{"Many refused calls", "The records of this person from the minute before say why.", "", ""}},
}

// FromTheRelay reports whether the reason is an error that the relay gave as its answer.
func FromTheRelay(reason string) bool {
	return strings.HasPrefix(reason, "the relay answered with an error")
}

// WhatNext returns what to do about the reason in a record, or nil.
func WhatNext(reason string) *Next {
	reason = strings.TrimPrefix(reason, lastOwn)
	for _, n := range nexts {
		if n.reason.MatchString(reason) {
			return &n.Next
		}
	}
	return nil
}
