// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"crypto/rand"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// StandIns gives each user, e-mail address and public IP address a text that stands for it. The same
// value has the same stand-in as long as the relay runs, because an AI puts several answers together.
// After a restart all of them are different. They are only in memory.
type StandIns struct {
	run     string // is in each stand-in, so that an old one is never taken for a new one
	mu      sync.Mutex
	of      map[[2]string]string // by kind and value
	number  map[string]int       // the last one of each kind
	given   map[string]bool      // all of them
	address map[string]string    // the IP address behind each one that stands for one
	form    *regexp.Regexp       // finds them in a text
}

// NewRun returns a short random text for NewStandIns. It has no j, k or p: with them it could be a word such as pin, key or
// jwt, and then the relay would take the whole text around a stand-in for a secret.
func NewRun() string {
	return strings.ToLower(strings.NewReplacer("J", "", "K", "", "P", "").Replace(rand.Text())[:3])
}

// NewStandIns returns an empty list. run is a short random text.
func NewStandIns(run string) *StandIns {
	return &StandIns{run: run, of: map[[2]string]string{}, number: map[string]int{}, given: map[string]bool{}, address: map[string]string{}, form: regexp.MustCompile("(?:public|mail|user|hidden)-" + regexp.QuoteMeta(run) + "-[0-9]+")}
}

func (s *StandIns) get(kind, value string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := [2]string{kind, strings.Clone(value)} // a piece would keep the whole text in memory
	if s.of[key] == "" {
		s.number[kind]++
		one := kind + "-" + s.run + "-" + strconv.Itoa(s.number[kind])
		s.of[key], s.given[one] = one, true
		if kind == "public" {
			s.address[one] = value
		}
	}
	return s.of[key]
}

// Hide replaces the values of a device that stay in the company. A nil one replaces nothing.
type Hide struct {
	StandIns *StandIns
	Users    []string // the names of the fields that hold users or groups of users
	Comments []string // the names of the fields that are left out, because a comment can name anybody
}

var (
	// letters are in both parts of an e-mail address. What is no letter any more, because a text was in another
	// encoding, counts too.
	letters = `\p{L}\p{N}\p{M}\p{Cf}\x{FFFD}\-`
	local   = letters + "._%+'!#$&*?^`{|}~"
	mail    = regexp.MustCompile(`(?:"(?:[^"@\s,=][^"@\n]{0,62})?[^"@\s,=]"|[` + local + `=/]+)(?:@[` + local + `]+)*@[` + letters + `_]+(?:\.[` + letters + `_]+)*\.[` + letters + `]+(?:@[` + local + `]+)*`)
	numbers = regexp.MustCompile(`^[0-9._-]+$`)
	mapped  = regexp.MustCompile(`(?i)(?:(?:0{1,4}:){5}|(?:(?:0{1,4}:){1,4}|:):(?:0{1,4}:){0,4})ffff:(?:([0-9a-f]{1,4}):([0-9a-f]{1,4})|([0-9]{1,3}(?:\.[0-9]{1,3}){3}))`)
	tail    = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	six     = regexp.MustCompile(`[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)
	four    = regexp.MustCompile(`[0-9]+`)
	size    = regexp.MustCompile(`^/([0-9]{1,3})(?:$|[^\p{L}\p{N}._@-]|\.(?:$|[^\p{L}\p{N}]))`)
)

// notPublic are the IPv4 addresses that belong to nobody on the internet, besides those that netip knows.
var notPublic = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4")}

var publicSix = netip.MustParsePrefix("2000::/3")

func public(a netip.Addr) bool {
	if a.Is6() {
		return publicSix.Contains(a)
	}
	return a.IsGlobalUnicast() && !a.IsPrivate() && !slices.ContainsFunc(notPublic, func(n netip.Prefix) bool { return n.Contains(a) })
}

// Text returns s with a stand-in for each e-mail address and each public IP address in it. It looks for all of them
// before it replaces the first one, and it leaves a stand-in that is there already as it is.
func (h *Hide) Text(s string) string {
	if h == nil {
		return s
	}
	var out strings.Builder
	done := 0
	for _, is := range h.StandIns.form.FindAllStringIndex(s, -1) {
		h.replace(&out, s[done:is[0]])
		out.WriteString(s[is[0]:is[1]])
		done = is[1]
	}
	h.replace(&out, s[done:])
	return out.String()
}

// place is where something stands in a text that gets a stand-in: of this kind, for this value.
type place struct {
	from, to    int
	kind, value string
}

func (h *Hide) replace(out *strings.Builder, s string) {
	done := 0
	for _, p := range places(s) {
		out.WriteString(s[done:p.from])
		out.WriteString(h.StandIns.get(p.kind, p.value))
		done = p.to
	}
	out.WriteString(s[done:])
}

// places finds all of them, in the order of the text. It looks at each piece that is left between them once more, as if
// nothing stood around it. That is what a question holds when it comes back with the stand-ins.
func places(s string) []place { return placesIn(s, 2) }

func placesIn(s string, tries int) (all []place) {
	found, done := once(s), 0
	switch {
	case len(found) == 0:
		return nil
	case tries == 0: // many addresses stuck together
		return words(s, found)
	}
	for _, p := range append(found, place{from: len(s)}) {
		for _, more := range placesIn(s[done:p.from], tries-1) {
			more.from, more.to = more.from+done, more.to+done
			all = append(all, more)
		}
		all, done = append(all, p), p.to
	}
	return all[:len(all)-1]
}

// words widens each place to the blanks around it. What touches then gets one stand-in.
func words(s string, found []place) (all []place) {
	for _, p := range found {
		if n := len(all); n > 0 && p.to <= all[n-1].to {
			continue // in a word that has a stand-in already. A long one with many places is read only once
		}
		from := 0
		if i := strings.LastIndexFunc(s[:p.from], unicode.IsSpace); i >= 0 {
			_, n := utf8.DecodeRuneInString(s[i:])
			from = i + n
		}
		to := len(s)
		if i := strings.IndexFunc(s[p.to:], unicode.IsSpace); i >= 0 {
			to = p.to + i
		}
		if n := len(all); n > 0 && from <= all[n-1].to {
			from, all = all[n-1].from, all[:n-1]
		}
		all = append(all, place{from, to, "hidden", s[from:to]})
	}
	return all
}

// once is one look for the places. Some numbers can belong to one address or to the next one, as in 2-198-51-100-7. Then
// nobody can say which one is meant, and all of them together get one stand-in.
func once(s string) (found []place) {
	found = append(mailsIn(s), addressesIn(s)...)
	slices.SortStableFunc(found, func(a, b place) int { return a.from - b.from })
	n := 0
	for _, p := range found {
		switch last := max(n-1, 0); {
		case n == 0 || p.from >= found[last].to:
			found[n] = p
			n++
		case p.to > found[last].to:
			found[last].to = p.to
			found[last].kind, found[last].value = "hidden", s[found[last].from:p.to]
		}
	}
	return found[:n]
}

// addressesIn finds the public IP addresses. One in another form that is a part of a private address stays.
func addressesIn(s string) []place {
	found, stays := sixIn(s)
	for _, p := range mappedIn(s) {
		// The last one that begins there or in front of it. They are in the order of the text.
		if i, _ := slices.BinarySearchFunc(stays, p.from+1, func(o place, at int) int { return o.from - at }); i == 0 || stays[i-1].to < p.to {
			found = append(found, p)
		}
	}
	return append(found, fourIn(s)...)
}

// said are the words that often stand in front of an address, as in user=anna@example.com.
var said = []string{"user", "username", "srcuser", "dstuser", "uid", "mail", "email", "e-mail", "mailto", "name", "login", "from", "to", "cc", "bcc", "sender", "recipient",
	"cn", "upn", "samaccountname", "userprincipalname", "admin", "group"}

// signs reports how many signs stand in front of s, such as a quote. They are not a part of a name.
func signs(s string) int {
	return len(s) - len(strings.TrimLeftFunc(s, func(r rune) bool { return !unicode.In(r, unicode.L, unicode.N) && r != utf8.RuneError }))
}

// mailsIn finds the e-mail addresses, in the order of the text. An address can also have = and / in it, so a name that
// stands in front of these gets a stand-in of its own.
func mailsIn(s string) (found []place) {
	for _, m := range mail.FindAllStringIndex(s, -1) {
		from, at := m[0], m[0]+strings.IndexByte(s[m[0]:m[1]], '@')
		if s[from] != '"' {
			for i := from; i < at; i++ {
				if s[i] != '=' && s[i] != '/' {
					continue
				}
				from += signs(s[from:i])
				if piece := s[from:i]; piece != "" && !numbers.MatchString(piece) && !slices.Contains(said, strings.ToLower(piece)) {
					found = append(found, place{from, i, "hidden", piece})
				}
				from = i + 1
			}
			from += signs(s[from:at])
		}
		to := from + len(strings.TrimRightFunc(s[from:m[1]], func(r rune) bool { return unicode.Is(unicode.Cf, r) }))
		found = append(found, place{from, to, "mail", strings.ToLower(s[from:to])})
	}
	return found
}

// mappedIn finds the public IPv4 addresses that are written as IPv6, such as ::ffff:198.51.100.7. The numbers can be
// in hexadecimal too.
func mappedIn(s string) (found []place) {
	for _, m := range mapped.FindAllStringSubmatchIndex(s, -1) {
		text := ""
		if m[6] >= 0 {
			text = s[m[6]:m[7]]
		} else {
			text = "::ffff:" + s[m[2]:m[3]] + ":" + s[m[4]:m[5]]
		}
		if a, err := netip.ParseAddr(text); err == nil && public(a.Unmap()) {
			found = append(found, endOf(s, place{m[0], m[1], "public", a.Unmap().String()}))
		}
	}
	return found
}

// endOf moves the end of a place behind the digits that follow. They would look like a part of the stand-in.
func endOf(s string, p place) place {
	for p.to < len(s) && '0' <= s[p.to] && s[p.to] <= '9' {
		p.to++
		p.kind, p.value = "hidden", s[p.from:p.to]
	}
	return p
}

// sixIn finds the public IPv6 addresses. One can stand right behind a word and a colon, as in site:2001:db8::1,
// so each part between two colons can be its start.
// The private ones, and networks too large to say whose they are, are in stays.
func sixIn(s string) (found, stays []place) {
	for _, m := range six.FindAllStringIndex(s, -1) {
		run, whole := s[m[0]:m[1]], 0 // until there it is an address that stays as it is
		var ends []int                // of the parts
		for i := range run {
			if run[i] == ':' {
				ends = append(ends, i)
			}
		}
		ends = append(ends, len(run))
		for i := 0; i < len(ends)-1; i++ {
			from := 0
			if i > 0 {
				from = ends[i-1] + 1
			}
			part := run[from:ends[i]]
			from = max(from, ends[i]-4) // before that it is the end of a word
			if part == "" && i > 0 {
				from-- // it begins with ::
			}
			before, n := utf8.DecodeLastRuneInString(s[:m[0]+from])
			alone := n == 0 || before != utf8.RuneError && !strings.ContainsRune("-_:", before) && !unicode.IsLetter(before) && !unicode.IsDigit(before) ||
				before == '-' && len(stays) > 0 && stays[len(stays)-1].to == m[0]+from-1 // the end of a range
			if !canStart(run[from:], alone) {
				continue
			}
			a, to := longestSix(run, from, ends[i+1:min(len(ends), i+9)])
			switch {
			case !a.IsValid() || to <= whole:
			case !public(a) || wide(s[m[0]+to:], a):
				whole, stays = to, append(stays, place{from: m[0] + from, to: m[0] + to})
			default:
				found = append(found, endOf(s, place{m[0] + from, m[0] + to, "public", a.String()}))
			}
		}
	}
	return found, stays
}

// canStart reports whether a public address, or a private one that has to stay whole, can begin with s. A private one
// that isn't alone, because a letter or a colon stands in front of it, is more likely the end of a word, as in
// coffee:2001:db8::1. So it doesn't count.
func canStart(s string, alone bool) bool {
	if len(s) < 5 || s[4] != ':' {
		return false
	}
	first, err := strconv.ParseUint(s[:4], 16, 16)
	if err != nil {
		return false
	}
	return first>>13 == 1 || alone && (first>>9 == 0xfc>>1 || first>>6 == 0xfe80>>6 || first>>8 == 0xff)
}

// longestSix returns the longest address in run that begins at from and stops in one of the parts that end at ends.
func longestSix(run string, from int, ends []int) (netip.Addr, int) {
	for i := len(ends) - 1; i >= 0; i-- {
		last := from // where the last part begins
		if i > 0 {
			last = ends[i-1] + 1
		} else {
			last += strings.IndexByte(run[from:], ':') + 1
		}
		part, dot := run[last:ends[i]], 4 // more letters belong to a word
		if at := strings.IndexByte(part, '.'); at >= 0 {
			dot = at
		}
		four := last + len(tail.FindString(part)) // an IPv4 address at the end, with a dot and more behind it
		if four == last {
			four = ends[i]
		}
		for _, to := range []int{ends[i], last + len(strings.TrimRight(part, ".")), four, last + dot} {
			if to > ends[i] || to-from > 45 {
				continue
			}
			if a, err := netip.ParseAddr(run[from:to]); err == nil {
				return a.Unmap(), to
			}
		}
	}
	return netip.Addr{}, 0
}

// fourIn finds the public IPv4 addresses: four numbers with the same sign between them, a dot, a dash or an underscore.
// In a longer row each four of them can be one.
func fourIn(s string) (found []place) {
	all := four.FindAllStringIndex(s, -1)
next:
	for k := 0; k+4 <= len(all); k++ {
		var is [4]byte
		sign := s[all[k][1]]
		if sign != '.' && sign != '-' && sign != '_' {
			continue
		}
		for j := range is {
			n := all[k+j]
			if j > 0 && (n[0] != all[k+j-1][1]+1 || s[n[0]-1] != sign) {
				continue next
			}
			x, err := strconv.ParseUint(s[n[0]:n[1]], 10, 8)
			if err != nil {
				continue next
			}
			is[j] = byte(x)
		}
		from, to := all[k][0], all[k+3][1]
		if a := netip.AddrFrom4(is); public(a) && !wide(s[to:], a) {
			found = append(found, place{from, to, "public", a.String()})
		}
	}
	return found
}

// wide reports whether it is a network too large to say whose it is, such as 128.0.0.0/1. rest is what
// stands behind its address. How large a network is stays readable in every case.
func wide(rest string, a netip.Addr) bool {
	m := size.FindStringSubmatch(rest)
	if m == nil {
		return false
	}
	bits, _ := strconv.Atoi(m[1])
	return (bits < 8 || a.Is6() && bits < 16) && netip.PrefixFrom(a, bits).Masked().Addr() == a // else it is one address in there
}

// HasPublicAddress reports whether there is a public address or an e-mail address in s.
func HasPublicAddress(s string) bool { return len(places(s)) > 0 }
