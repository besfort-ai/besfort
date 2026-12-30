// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// fetched are the kinds of aliases whose list the firewall gets from somewhere by itself. For the first three, the content is a web
// address, for the other two the countries or the numbers of the networks to look up.
// https://docs.opnsense.org/manual/aliases.html
var fetched = []string{"url", "urltable", "urljson", "geoip", "asn"}

// fetchedFrom is a mark of the relay, like signs_in: the content of an alias that fetches its list. That is not what is in the alias, so
// it stands under a name of its own. Only an alias that the relay may change has it.
const fetchedFrom = "fetched_from"

const fetchedNote = "For an alias of the type url, urltable or urljson that is there already, the web addresses of the list. For geoip, countries such as CH, and for asn, numbers such as 64496. The relay makes no new alias of these types. It takes no web address with a sign-in, a ? or a part that looks like a key"

func fetches(r row) bool { return r != nil && r[fetchedFrom] != nil }

var (
	webHost   = regexp.MustCompile(`^([A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)
	webPath   = regexp.MustCompile(`^(/[A-Za-z0-9._~+-]*)*$`)
	ipVersion = regexp.MustCompile(`(?i)ipv[46]`) // a usual word with a digit in it
	pieces    = regexp.MustCompile(`[A-Za-z0-9]+`)
	isCountry = regexp.MustCompile(`^[A-Z]{2}$`)
	isASN     = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	jsonPath  = regexp.MustCompile(`^[A-Za-z0-9_.\[\]|"' -]{0,200}$`) // which part of the answer has the addresses
)

// isOpenAddress says whether a web address holds nothing that can be a password or a key. Such an address may stand in a preview.
func isOpenAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.User == nil && u.Opaque == "" && webHost.MatchString(u.Host) && webPath.MatchString(u.Path) &&
		s == u.Scheme+"://"+u.Host+u.Path && !holdsKey(u.Host+u.Path)
}

// holdsKey says whether a part of a text looks like a key: a long one, or one in which letters and digits take turns. It is strict,
// because the owner of a list can put a key for each customer into the address.
func holdsKey(s string) bool {
	return slices.ContainsFunc(pieces.FindAllString(ipVersion.ReplaceAllString(s, "/"), -1), func(one string) bool {
		kind := func(r rune) int {
			switch {
			case unicode.IsDigit(r):
				return 1
			case unicode.IsUpper(r):
				return 2
			}
			return 3
		}
		turns, digits, last := 0, 0, 0
		for i, r := range one {
			k := kind(r)
			if i > 0 && k != last {
				turns++
			}
			if last = k; k == 1 {
				digits++
			}
		}
		return len(one) >= 24 || len(one) >= 8 && (turns >= 3 || digits >= 8)
	})
}

// keepsAddress says whether the relay may show and change where this alias gets its list from. It may not when somebody signs in there,
// or when something is in a field that the relay doesn't know: that can be a new kind of sign-in.
func keepsAddress(r row) bool {
	if fitsFetched(r) != nil || holdsMore(r, aliasKnown) {
		return false
	}
	for _, name := range []string{"username", "password", "authtype", "interface", "path_expression"} {
		v, ok := r[name]
		if text, _ := v.(string); ok && v != "" && (name != "path_expression" || !jsonPath.MatchString(text) || holdsKey(text)) {
			return false
		}
	}
	return true
}

// fitsFetched refuses an address that the relay doesn't show, and what isn't a country or a number.
func fitsFetched(r row) error {
	kind, all := fmt.Sprint(r["type"]), entriesOf(r)
	if !slices.Contains(fetched, kind) || len(all) == 0 {
		return errors.New("an alias that fetches its list needs an address")
	}
	fits, takes := isOpenAddress, "web addresses that begin with https:// or http://, without a sign-in, a ? or a part that looks like a key"
	switch kind {
	case "geoip":
		fits, takes = isCountry.MatchString, "countries as two capital letters, such as CH"
	case "asn":
		fits, takes = isASN.MatchString, "numbers of networks, such as 64496"
	}
	if slices.ContainsFunc(all, func(one string) bool { return !fits(one) }) {
		return fmt.Errorf("the relay doesn't write one of the new entries into an alias of the type %s. It takes %s", kind, takes)
	}
	return nil
}

// noteFetched says what the person who approves can't see here.
func noteFetched(r row) []string {
	if !fetches(r) {
		return nil
	}
	from := "from the web address"
	switch fmt.Sprint(r["type"]) {
	case "geoip":
		from = "of addresses for these countries"
	case "asn":
		from = "of addresses for these networks"
	}
	again := "The firewall can fetch it again later"
	if every := everyTime(text(r, "updatefreq")); every != "" {
		again = "The firewall is set to fetch it again every " + every
	}
	return []string{"the firewall fetches the list " + from + " by itself. Nobody sees here what is in it, not even the relay, and the relay doesn't see whether the fetching works",
		"the new entries count as soon as this change is loaded. " + again + ", so what is in the list can change at any time without an approval"}
}

// everyTime is how often OPNsense fetches a list, in words. It keeps that in days, also as a part of one.
func everyTime(days string) string {
	n, err := strconv.ParseFloat(strings.TrimSpace(days), 64)
	if err != nil || !(n > 0) || n > 3650 {
		return ""
	}
	minutes := int(math.Round(n * 24 * 60))
	var all []string
	for _, one := range []struct {
		name string
		n    int
	}{{"day", minutes / 1440}, {"hour", minutes / 60 % 24}, {"minute", minutes % 60}} {
		if one.n == 1 {
			all = append(all, "1 "+one.name)
		} else if one.n > 1 {
			all = append(all, fmt.Sprintf("%d %ss", one.n, one.name))
		}
	}
	return strings.Join(all, " and ")
}
