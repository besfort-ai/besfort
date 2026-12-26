// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func newHide() *Hide {
	return &Hide{StandIns: NewStandIns("abc"), Users: []string{"users"}, Comments: []string{"comment"}}
}

// No random text makes a stand-in that looks like a secret, whatever stands behind it.
func TestStandInsAreNoSecret(t *testing.T) {
	letters := map[rune]bool{}
	for range 5000 {
		for _, r := range NewRun() {
			letters[r] = true
		}
	}
	if len(letters) < 25 {
		t.Fatalf("only %d letters and digits", len(letters))
	}
	for a := range letters {
		for b := range letters {
			for c := range letters {
				run := string([]rune{a, b, c})
				text := fmt.Sprintf("user-%[1]s-1=1, public-%[1]s-2:443, mail-%[1]s-3: 5", run)
				if got, why := Text(t.Context(), text); got != text {
					t.Errorf("%s: %s %s", run, got, why)
				}
			}
		}
	}
}

func TestHideInAText(t *testing.T) {
	const stuck = "198.51.100.72001:db8::1f"
	long := "a@b.fd00:2001:db8::00000:" + strings.Repeat("0:0:0:0:ffff:0:0:0:0:0:ffff:900:0:", 3)
	for in, want := range map[string]string{
		"from 198.51.100.7.":                      "from public-abc-1.",
		"198.51.100.7":                            "public-abc-1",
		"srv_198.51.100.7":                        "srv_public-abc-1",
		"https://198.51.100.7:8443/x":             "https://public-abc-1:8443/x",
		"198.51.100.0/29":                         "public-abc-1/29",
		"198.51.100.1-198.51.100.9":               "public-abc-1-public-abc-2",
		"198.51.100.0 255.255.255.0":              "public-abc-1 255.255.255.0",
		"198.51.100.7, 203.0.113.9, 198.51.100.7": "public-abc-1, public-abc-2, public-abc-1",
		"::ffff:198.51.100.7 and 198.51.100.7":    "public-abc-1 and public-abc-1",
		"2001:db8::1 and 2001:DB8:0:0:0:0:0:1":    "public-abc-1 and public-abc-1",
		"[2001:db8::1]:443":                       "[public-abc-1]:443",
		"2001:db8::/32.":                          "public-abc-1/32.",
		"to 2001:db8::1: refused":                 "to public-abc-1: refused",
		"node2001:db8::1":                         "nodepublic-abc-1",
		"2001:db8:1:2:3:4:5:6:443":                "public-abc-1:443",
		"at:2001:db8:1:2:3:4:5:6":                 "at:public-abc-1",
		"Anna.Meier@example.com":                  "mail-abc-1",
		"Anna@example.com, anna@Example.com":      "mail-abc-1, mail-abc-1",
		"2001:db8::1beef9":                        "public-abc-1f9",
		"2000::/8 2002::/15 2001:db8::/16":        "2000::/8 2002::/15 public-abc-1/16",
		// Right behind a word and a colon, also when the end of the word looks like a part of the address.
		"site:2001:db8::1":                      "site:public-abc-1",
		"node:2001:db8::7, VLAN-dc:2001:db8::7": "node:public-abc-1, VLAN-dc:public-abc-1",
		"Site 1:2001:db8::1":                    "Site 1:public-abc-1",
		"GW1:2001:db8::1":                       "GW1:public-abc-1",
		"a:2001:db8:1:2:3:4:5:6":                "a:public-abc-1",
		"10.0.0.1:2001:db8::1":                  "10.0.0.1:public-abc-1",
		"site::2001:db8::1":                     "site::public-abc-1",
		"::ffff:c633:6407 ::FFFF:198.51.100.7":  "public-abc-1 public-abc-1",
		// One address, however small the number behind it is.
		"198.51.100.7/1 198.51.100.7/0":      "public-abc-1/1 public-abc-1/0",
		"2001:db8::1/8":                      "public-abc-1/8",
		"198.51.100.1..198.51.100.9":         "public-abc-1..public-abc-2",
		"2001:db8::1..2001:db8::9":           "public-abc-1..public-abc-2",
		"2001:db8:1:2:3:4:5::":               "public-abc-1",
		"srv7-198.51.100.7 a_9.198-51-100-7": "srv7-public-abc-1 a_9.public-abc-1",
		// Other ways to write one.
		"srv-198-51-100-7 net_198_51_100_7":             "srv-public-abc-1 net_public-abc-1",
		"198.051.100.007 198.51.100.7.443":              "public-abc-1 public-abc-1.443",
		"vlan-10-198-51-100-7":                          "vlan-10-public-abc-1",
		"10.0.0.1-198.51.100.7":                         "10.0.0.1-public-abc-1",
		"anna@mu\u0308ller.de mu\u0308ller@example.com": "mail-abc-1 mail-abc-2",
		"anna!@example.com, anna&ben@example.com":       "mail-abc-1, mail-abc-2",
		"anna.meier@example.com, x@mail.müller.de":      "mail-abc-1, mail-abc-2",
		"mailto:anna@example.com>":                      "mailto:mail-abc-1>",
		// Nobody can say which of these numbers are the address, so all that can be get one text.
		"198.51.100.7_24_12_25 198.51.100.7-10-20-30": "hidden-abc-1 hidden-abc-2",
		"srv-2-198-51-100-7 WAN_1_198_51_100_7":       "srv-hidden-abc-1 WAN_hidden-abc-2",
		"2024-12-24-198-51-100-7":                     "2024-hidden-abc-1",
		"1.198.51.100.7 1.2.198.51.100.7":             "hidden-abc-1 hidden-abc-2",
		"203.0.113.5.198.51.100.7":                    "hidden-abc-1",
		"a@b.com-2001:db8::7":                         "hidden-abc-1",
		"2001:db8::5:2001:db8:1:2:3:4:5:6":            "hidden-abc-1",
		"2001:db8::1234567 x":                         "hidden-abc-1 x",
		"::ffff:c633:64079 x":                         "hidden-abc-1 x",
		"x@anna.meier@example.com a@b.com@c":          "mail-abc-1 mail-abc-2",
		"00-11-22-33-44-55":                           "00-hidden-abc-1", // it can be a MAC address too
		// A word in front of an IPv6 address can look like the start of a private one.
		"web-fe01:2001:db8::1 coffee:2001:db8::1 feed:2001:db8::2": "web-fe01:public-abc-1 coffee:public-abc-1 feed:public-abc-2",
		"wan-fd10:2001:db8::1 site:fd00::1":                        "wan-fd10:public-abc-1 site:fd00::1",
		"::ffff:c633:6407:443 0:0:0:0:0:ffff:c633:6407":            "public-abc-1:443 public-abc-1",
		"::FFFF:198.51.100.7 0::ffff:c633:6407:2001:db8::1":        "public-abc-1 public-abc-1:public-abc-2",
		"::ffff:10.0.0.1 ::ffff:a00:1":                             "",
		"2001:db8:1:2:3:4:198.51.100.7..2001:db8::9":               "public-abc-1..public-abc-2",
		"2001:db8:1:2:3:4:198.51.100.7.443":                        "public-abc-1.443",
		"2001:0db8:1111:2222:3333:4444:5555:6666/64":               "public-abc-1/64",
		// E-mail addresses with something around them.
		"anna.m\uFFFDller@example.com anna.m\xfcller@example.com":           "mail-abc-1 mail-abc-1",
		"anna\u200d@example.com anna@exam\u200dple.com":                     "mail-abc-1 mail-abc-2",
		"anna@my_host.example.com anna@example.com_lan":                     "mail-abc-1 mail-abc-2_lan",
		"\"anna meier\"@example.com":                                        "mail-abc-1",
		"user=anna@example.com anna@example.com to=/anna@example.com":       "user=mail-abc-1 mail-abc-1 to=/mail-abc-1",
		"anna.meier=example.com@lists.example.org":                          "hidden-abc-1=mail-abc-1",
		"anna/meier@example.com":                                            "hidden-abc-1/mail-abc-1",
		"user 'anna@example.com' and `anna@example.com` {anna@example.com}": "user 'mail-abc-1' and `mail-abc-1` {mail-abc-1}",
		// The size of a network counts only when nothing follows.
		"128.0.0.0/1.198.51.100.7 2000::/3@anna@example.com": "public-abc-1/hidden-abc-1 public-abc-2/mail-abc-1",
		"9.0.0.0/8 8.0.0.0/7 2600::/16 2600::/15":            "public-abc-1/8 8.0.0.0/7 public-abc-2/16 2600::/15",
		"198.18.0.1 198.19.255.254 192.0.0.8":                "",
		// Private IPv6 addresses stay whole, also in a range and with ffff in them.
		"fd12:3456:789a::1-fd12:3456:789a::ff fd12:3456:789a::/48":              "",
		"fd00::ffff:c633:6407 fe80::ffff:1234:5678 fd00:0:0:0:0:ffff:c633:6407": "",
		"b\u00fcffee:2001:db8::1 Zo\u00ebfd10:2001:db8::1 \xfcfd10:2001:db8::1": "b\u00fcffee:public-abc-1 Zo\u00ebfd10:public-abc-1 \xfcfd10:public-abc-1",
		"x_fd10:2001:db8::1 1fd10:2001:db8::1":                                  "x_fd10:public-abc-1 1fd10:public-abc-1",
		"8.0.0.0/7. 8.0.0.0/7":                                                  "",
		// The same e-mail address has the same stand-in, whatever stands beside it.
		"anna@eu.corp_ad.local anna@mail.my_host.example.com":         "mail-abc-1 mail-abc-2",
		"to=anna@example.com/ben@example.com anna@example.com":        "to=mail-abc-1/mail-abc-2 mail-abc-1",
		"?from=anna@example.com&to=ben@example.com":                   "?from=mail-abc-1&to=mail-abc-2",
		"https://198.51.100.7/anna@example.com https://198.51.100.7/": "https://public-abc-1/mail-abc-1 https://public-abc-1/",
		"10.0.0.1/anna@example.com":                                   "10.0.0.1/mail-abc-1",
		"ip:fd12:3456::1":                                             "ip:fd12:public-abc-1", // the last letters of a word, or the start of the address?
		"\u202aanna@example.com\u202c, anna@example.com":              "\u202amail-abc-1\u202c, mail-abc-1",
		"srcuser=anna@example.com office=anna@example.com":            "srcuser=mail-abc-1 hidden-abc-1=mail-abc-1",
		"user=\"anna\" group=\"@corp.example.com\"":                   "",
		"2000::/3|anna.meier@example.com 2000::/3=ben@example.com":    "public-abc-1/mail-abc-1 2000::/3=mail-abc-2",
		"anna.meier@example.com@fd00:2001:db8::1":                     "mail-abc-1:public-abc-1",
		"fd00::1 wan-fd10:2001:db8::1":                                "fd00::1 wan-fd10:public-abc-1",
		// Many of them stuck together.
		strings.Repeat("198.51.100.72001:db8::1f", 12): "hidden-abc-1public-abc-1public-abc-2",
		// Only up to the blanks around them. Different ones have different stand-ins.
		"wan1 is down\nBob from 10.0.0.1\nname=" + stuck + stuck + " up\tport2":                       "wan1 is down\nBob from 10.0.0.1\nhidden-abc-1public-abc-1public-abc-2 up\tport2",
		stuck + stuck + "\u00a0" + strings.Repeat("203.0.113.92001:db8::2f", 2) + " " + stuck + stuck: "hidden-abc-1public-abc-1public-abc-2\u00a0hidden-abc-2public-abc-3public-abc-4 hidden-abc-1public-abc-1public-abc-2",
		"wan1 up\n" + long + " port2": "wan1 up\nmail-abc-1:hidden-abc-1hidden-abc-2 port2",
		// A public one right behind a private one.
		"fd00::1 ::ffff:c633:6407": "fd00::1 public-abc-1",
		// Everything here stays: private, shared, or no address at all.
		"10.0.0.1 172.16.5.4 192.168.1.1/24 100.64.0.1 127.0.0.1 169.254.1.1 224.0.0.5 0.0.0.0/0": "",
		"fd00::1 fe80::1 ::1 ::/0 ff02::1 2000::/3":                                               "",
		"0.0.0.0/1 128.0.0.0/1":                                  "",
		"fd00:2001:db8::1 fe80:0:2001:db8::1 ff05:0:2001:db8::1": "",
		"2024-12-24 10-0-0-1 192_168_1_1 2024-12-24-18":          "",
		"FortiOS 7.4.14, 1.2.3, 300.1.1.1, 3C-12-45-67-A9-10":    "",
		"00:11:22:33:44:55 at 12:30:45":                          "",
		"AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89":        "",
		"tcp/443:8443:9443 a@b user@host":                        "",
	} {
		if want == "" {
			want = in
		}
		if got := newHide().Text(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	if got := (*Hide)(nil).Text("198.51.100.7"); got != "198.51.100.7" {
		t.Errorf("without the setting: %s", got)
	}
}

// A device can send a text that is only made to keep the relay busy.
func TestHideTakesNoLongTime(t *testing.T) {
	took := func(text string, times int) time.Duration {
		start := time.Now()
		for range times {
			_ = newHide().Text(text)
		}
		return time.Since(start)
	}
	// 64 times the text takes about as long as the text 64 times. Whatever else keeps the computer busy, it does so in both.
	// front stands once in front of each.
	evenly := func(front, part string, size int, end string, limit time.Duration) {
		text := strings.Repeat(part, size/len(part))
		for try := 1; ; try++ {
			short, long := took(front+text, 64), took(front+strings.Repeat(text, 64)+end, 1)
			if long < 100*time.Millisecond || long < limit*short {
				break
			}
			if try == 3 {
				t.Errorf("%s%q%s: 64 times %s, and 64 times the text %s", front, part, end, short, long)
				break
			}
		}
	}
	for _, part := range []string{"=", "a=", "ffff:", "0:", "'", "\"", "fe01:", ":", "::", "1.", "1-", "a:", "a@", "a@b.", "a.", "198.51.100.7:", "2001:db8::1 ", "12-", "2001:", "::ffff:", "1", "f:f"} {
		evenly("", part, 1<<12, "", 3)
	}
	// Private addresses beside public ones in another form, and some at the end that are stuck together.
	evenly("", "fd00::1 ::ffff:c633:6407 ", 1<<14, "", 3)
	evenly("", "fd00::ffff:c633:6407 ", 1<<13, " "+strings.Repeat("198.51.100.72001:db8::1f", 5), 5)
	// Many in one word.
	evenly("a@b.fd00:2001:db8::00000:", "0:0:0:0:ffff:0:0:0:0:0:ffff:900:0:", 1<<13, "", 3)
}

// An e-mail address can hold a blank. Then it goes on behind the word that it begins in.
func TestWordsWithABlankInAPlace(t *testing.T) {
	const s = `up 198.51.100.7"a b"@example.com down`
	found := once(s)
	if len(found) < 2 {
		t.Fatalf("found %v", found)
	}
	if got := words(s, found); len(got) != 1 || got[0].value != `198.51.100.7"a b"@example.com` {
		t.Errorf("got %v", got)
	}
}

func TestHasPublicAddress(t *testing.T) {
	for text, want := range map[string]bool{"fw-198-51-100-7": true, "public--198.51.100.7": true, "2001:db8::1": true, "anna@example.com": true, "fw-10-0-0-1": false, "public-abc-1": false, "": false} {
		if got := HasPublicAddress(text); got != want {
			t.Errorf("%s: %t, want %t", text, got, want)
		}
	}
}

// Many calls can be under way at once.
func TestHideForManyAtOnce(t *testing.T) {
	h, texts := newHide(), make([]string, 20)
	var all sync.WaitGroup
	for i := range texts {
		all.Go(func() {
			for n := range 200 {
				texts[i] += h.Text(fmt.Sprintf("198.51.100.%d ", (n+i)%200))
			}
		})
	}
	all.Wait()
	seen := map[string]bool{}
	for _, text := range texts {
		for _, one := range strings.Fields(text) {
			seen[one] = true
		}
	}
	if len(seen) != 200 {
		t.Errorf("200 addresses have %d stand-ins", len(seen))
	}
}

// Whatever stands beside an address, nothing of it stays, and the text that an answer shows is the same when a question
// comes back with it.
func TestHideNextToAnything(t *testing.T) {
	hidden := []string{"198.51.100.7", "198-51-100-7", "198_51_100_7", "2001:db8::77", "2001:db8:1:2:3:4:5:77", "::ffff:198.51.100.7", "::ffff:c633:6407", "anna.meier@example.com"}
	parts := append(slices.Clip(hidden), "10.0.0.1", "24", "2024", "a", "::", "public-abc-7", "web-fe01", "user=")
	signs := []string{"x", "..", ".", "-", "_", ":", "/", "@", " "}
	left := regexp.MustCompile(`198|51.100|100.7|c633|6407|db8|77|anna|meier|example`)
	h := newHide()
	try := func(in string) {
		got := h.Text(in)
		if left.MatchString(h.StandIns.form.ReplaceAllString(got, "")) {
			t.Errorf("%s is shown as %s", in, got)
		}
		if again := h.Text(got); again != got {
			t.Errorf("%s is shown as %s, and in a question it is %s", in, got, again)
		}
	}
	for n := range 20 {
		try(strings.Repeat("198.51.100.72001:db8::1f", n))
	}
	for _, a := range parts {
		for _, x := range signs {
			for _, b := range parts {
				try(a + x + b)
			}
			for _, b := range hidden {
				for _, y := range signs {
					for _, c := range []string{"198-51-100-7", "2001:db8::77", "anna.meier@example.com", "24"} {
						try(a + x + b + y + c)
					}
				}
			}
		}
	}
}
