package deploy

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// Whoever makes the secret is the only one who knows when it ends.
func TestSetupAsksWhenTheSecretEnds(t *testing.T) {
	t.Parallel()
	const line = "BESFORT_ENTRA_SECRET_ENDS="
	for name, c := range map[string]struct{ says, want string }{
		"a day":                 {"no\n2098-12-24\n", "2098-12-24"},
		"no day":                {"no\n\n", ""},
		"nobody answers":        {"no\n", ""},
		"the second time right": {"no\n24.12.2098\n2098-02-30\n2020-12-24\n2098-12-24\n", "2098-12-24"},
		"only wrong ones":       {"no\nsoon\n", ""},
		"an end in the middle":  {"no\n2098-1", ""},
		"an old day at the end": {"no\n2020-12-24", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t)
			ok, out := s.setup(t, good+c.says)
			if !ok || !strings.Contains(out, "Everything is ready") {
				t.Fatal(out)
			}
			if got := regexp.MustCompile(`(?m)^` + line + `'(.*)'$`).FindStringSubmatch(s.env(t)); c.want == "" && strings.Contains(s.env(t), line) || c.want != "" && (got == nil || got[1] != c.want) {
				t.Errorf("%q", got)
			}
		})
	}
}

func TestSetupLooksAtTheDayOfTheSecret(t *testing.T) {
	t.Parallel()
	for day, c := range map[string]struct {
		ok   bool
		says string
	}{
		"2098-12-24":                     {true, ""},
		time.Now().Format(time.DateOnly): {true, ""},
		time.Now().AddDate(0, 0, -1).Format(time.DateOnly): {true, "says that the client secret ended on"}, // an update has to go on
		"":             {true, ""},
		" 2098-12-24 ": {true, ""},
		"24.12.2098":   {false, "write the last day of the client secret like 2028-12-24"},
		"2098-02-30":   {false, "write the last day of the client secret like 2028-12-24"},
	} {
		t.Run(day, func(t *testing.T) {
			t.Parallel()
			s := newServer(t)
			if ok, out := s.setup(t, good); !ok {
				t.Fatal(out)
			}
			secretEnds(day)(s)
			ok, out := s.setup(t, "")
			if ok != c.ok || !strings.Contains(out, c.says) || c.says == "" && strings.Contains(out, "client secret") {
				t.Error(out)
			}
		})
	}
}

// In Beirut the clock jumps from the last second of 29 March 2098 to one o'clock. That day is a day all the same. Only the
// date of GNU stumbles over it.
func TestADayWithoutMidnight(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.more = "TZ=Asia/Beirut"
	if ok, out := s.setup(t, good+"no\n2098-03-30\n"); !ok || !strings.Contains(s.env(t), "\nBESFORT_ENTRA_SECRET_ENDS='2098-03-30'\n") {
		t.Errorf("the question refuses it: %s", out)
	}
	if ok, out := s.setup(t, ""); !ok {
		t.Errorf("an update would stop: %s", out)
	}
}

// Whoever mixes up the two lines must not see the secret on the screen. And Compose takes a comment right behind the = for
// the value, so the app would not start with it.
func TestTheLineForTheDay(t *testing.T) {
	t.Parallel()
	for line, fine := range map[string]bool{"BESFORT_ENTRA_SECRET_ENDS='" + secret + "'": false, "BESFORT_ENTRA_SECRET_ENDS= # later": false} {
		s := newServer(t)
		if ok, out := s.setup(t, good); !ok {
			t.Fatal(out)
		}
		s.write(t, ".env", s.env(t)+line+"\n")
		if ok, out := s.setup(t, ""); ok != fine { // setup itself looks for the secret
			t.Errorf("%s: %s", line, out)
		}
	}
}
