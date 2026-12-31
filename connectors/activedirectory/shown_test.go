// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/mock/directory"
)

// Two domains that differ only in texts that the relay hides give the same answers, whatever somebody looks for.
func TestAnswersComeFromWhatIsShown(t *testing.T) {
	t.Parallel()
	words := []string{"Ahorn password=Quelle77xQ", "zeder password=Moor42yW"} // one before the other names, one behind them
	texts := []string{"password", "word=q", "word=m", "quelle77xq", "Moor42yW", "ahor", "zede", "a", "z", "7", "2", words[0], words[1]}
	club, users := directory.GroupDN("Rowing Club"), []string{}
	for i := range 13 { // more than a domain should have as its administrators, so the review names them
		users = append(users, directory.UserDN(i))
	}
	questions := [][2]string{{"get_directory_group_members", `{"group":"Domain Admins"}`}, {"list_privileged_accounts", `{}`}, {"review_directory", `{"limit":200}`}}
	for _, tool := range []string{"list_directory_users", "list_directory_groups", "list_directory_computers"} {
		questions = append(questions, [2]string{tool, `{}`})
		for _, text := range texts {
			questions = append(questions, [2]string{tool, fmt.Sprintf(`{"search":%q}`, text)})
		}
	}
	for _, name := range append(texts, "Rowing Club", club, directory.GroupDN(words[0]), directory.GroupDN(words[1])) {
		questions = append(questions, [2]string{"get_directory_group_members", fmt.Sprintf(`{"group":%q}`, name)})
	}
	answers := map[[2]string]string{}
	for i, word := range words {
		l := newLab(t, 30)
		hidden := directory.GroupDN(word)
		for _, text := range []string{word, hidden} {
			if _, reason := guard.Text(t.Context(), text); reason == "" {
				t.Fatalf("%s is shown, so this test says nothing", text)
			}
		}
		third := "CN=" + word + ",OU=Boats," + directory.Base
		for dn, name := range map[string]string{club: word, hidden: "Rowing Team", third: word} { // the first two are in each other
			for attribute, value := range map[string]string{"objectClass": "group", "objectCategory": "group", "groupType": "-2147483646", "sAMAccountName": name} {
				l.dir.Set(dn, attribute, value)
			}
		}
		l.dir.Set(hidden, "cn", word)
		l.dir.Set(club, "cn", "Rowing Club")
		l.dir.Set(club, "member", hidden)
		l.dir.Set(hidden, "member", club)
		l.dir.Set("CN=Domain Admins,CN=Users,"+directory.Base, "member", users...)
		for dn, attribute := range map[string]string{users[1]: "displayName", users[2]: "userPrincipalName", users[3]: "sAMAccountName", "CN=PC01,CN=Computers," + directory.Base: "operatingSystem",
			directory.UserDN(20): "displayName", "CN=PC04,CN=Computers," + directory.Base: "operatingSystem"} {
			l.dir.Set(dn, attribute, word)
		}
		for _, dn := range []string{directory.UserDN(20), "CN=PC04,CN=Computers," + directory.Base} { // the notes count those
			l.dir.Set(dn, "userAccountControl")
		}
		l.dir.Set("CN=PC05,CN=Computers,"+directory.Base, "operatingSystem", words[0]) // once the same as the others
		l.dir.Set("CN=PC02,CN=Computers,"+directory.Base, "sAMAccountName", word+"$")
		l.dir.Set("CN=PC03,CN=Computers,"+directory.Base, "operatingSystem", "Linux") // also once
		for _, q := range questions {
			got, err := call[json.RawMessage](l, l.conn, q[0], q[1])
			answer := string(got)
			if err != nil {
				answer, _ = guard.Error(err)
			}
			if low := strings.ToLower(answer); strings.Contains(low, "ahorn") || strings.Contains(low, "zeder") {
				t.Errorf("%s %s shows a hidden text: %.300s", q[0], q[1], answer)
			}
			if i == 0 {
				answers[q] = answer
			} else if answers[q] != answer {
				t.Errorf("%s %s depends on a hidden text:\n%.600s\n%.600s", q[0], q[1], answers[q], answer)
			}
		}
	}
}

// An object with a hidden text is still there, and what is shown of it can be found.
func TestFindsWhatIsShown(t *testing.T) {
	t.Parallel()
	l := newLab(t, 30)
	user, group := directory.UserDN(1), directory.GroupDN("Rowing Club")
	all := must(call[accounts](l, l.conn, "list_directory_users", `{}`)).Total
	l.dir.Set(user, "displayName", "password=Ahorn77xQ")
	for attribute, value := range map[string]string{"objectClass": "group", "objectCategory": "group", "groupType": "2", "cn": "Rowing Club", "sAMAccountName": "password=Ahorn77xQ", "member": user} {
		l.dir.Set(group, attribute, value)
	}
	for text, want := range map[string]int{"USER1@": 1, "ser1@BIRK": 1, "ahorn": 0, "password": 0, "user1@birkholm.example": 1} {
		if p := must(call[accounts](l, l.conn, "list_directory_users", fmt.Sprintf(`{"search":%q}`, text))); p.Total != want {
			t.Errorf("%q finds %d users, not %d", text, p.Total, want)
		}
	}
	for attribute, value := range map[string]string{"objectClass": "group", "objectCategory": "group", "groupType": "2", "cn": "Harbor", "sAMAccountName": "boats"} {
		l.dir.Set("CN=Harbor,OU=password=Ahorn77xQ,"+directory.Base, attribute, value)
	}
	for text, want := range map[string]int{"rowing": 1, "ahorn": 0, "BOATS": 1, "harbor": 0} { // the last one stands only in a DN that is hidden
		if p := must(call[activedirectory.Page[activedirectory.Group]](l, l.conn, "list_directory_groups", fmt.Sprintf(`{"search":%q}`, text))); p.Total != want {
			t.Errorf("%q finds %d groups, not %d", text, p.Total, want)
		}
	}
	for _, unit := range []string{"B", "A"} {
		for attribute, value := range map[string]string{"objectClass": "group", "objectCategory": "group", "groupType": "2", "cn": "Twin", "sAMAccountName": "twin"} {
			l.dir.Set("CN=Twin,OU="+unit+","+directory.Base, attribute, value)
		}
	}
	if all := must(call[activedirectory.Page[activedirectory.Group]](l, l.conn, "list_directory_groups", `{}`)).Items; !slices.IsSortedFunc(all, func(a, b activedirectory.Group) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.DN, b.DN))
	}) {
		t.Errorf("the groups are not sorted by name: %+v", all)
	}
	for name, want := range map[string]bool{"Rowing Club": true, group: true, "rowing club": true, "Rowing": false, "password=Ahorn77xQ": false} {
		if p, err := call[members](l, l.conn, "get_directory_group_members", fmt.Sprintf(`{"group":%q}`, name)); (err == nil) != want || want && p.Total != 1 {
			t.Errorf("the group %q: %v, %+v", name, err, p)
		}
	}
	if p := must(call[accounts](l, l.conn, "list_directory_users", `{}`)); p.Total != all {
		t.Errorf("%d users are listed, not %d", p.Total, all)
	}
}

// A name counts only when the domain controller sent it and the relay shows it. Otherwise only what is shown of the
// object decides.
func TestANameCountsAsItWasSent(t *testing.T) {
	t.Parallel()
	const hidden = "password=Anna77xQ oo"
	user, group, computer := directory.UserDN(1), "CN=Anna,OU=Boats,"+directory.Base, "CN=PC01,CN=Computers,"+directory.Base
	aGroup := map[string]string{"objectClass": "group", "objectCategory": "group", "groupType": "2"}
	dollar, behind := map[string]string{"objectClass": "group", "objectCategory": "group", "groupType": "2", "cn": "Boats", "sAMAccountName": "Boats$"}, "CN=Boats,OU=password=Ahorn77xQ,"+directory.Base
	for name, c := range map[string]struct {
		tool, argument, text string
		dn                   string
		change               map[string]string // an empty value: the domain controller doesn't send the attribute
		hides                string            // the attribute with the hidden text
		want                 bool
	}{
		"a user without a name":           {"list_directory_users", "search", "anna", "CN=Anna Berg,OU=People," + directory.Base, map[string]string{"objectClass": "user", "sAMAccountType": "805306368"}, "displayName", false},
		"a user with a special space":     {"list_directory_users", "search", "n b", user, map[string]string{"displayName": "Ann\u00a0Berg"}, "userPrincipalName", false},
		"an invisible character":          {"list_directory_users", "search", "oo", user, map[string]string{"displayName": "Mo\u200bor"}, "userPrincipalName", false},
		"a user with a name":              {"list_directory_users", "search", "moor", user, map[string]string{"displayName": "Moor"}, "userPrincipalName", true},
		"a computer without a name":       {"list_directory_computers", "search", "pc01", computer, map[string]string{"sAMAccountName": ""}, "operatingSystem", false},
		"a computer with a name":          {"list_directory_computers", "search", "pc01", computer, nil, "operatingSystem", true},
		"a group without a common name":   {"list_directory_groups", "search", "anna", group, aGroup, "sAMAccountName", false},
		"its members":                     {"get_directory_group_members", "group", "Anna", group, aGroup, "sAMAccountName", false},
		"a group with a common name":      {"list_directory_groups", "search", "anna", group, map[string]string{"cn": "Anna"}, "sAMAccountName", true},
		"the members of that":             {"get_directory_group_members", "group", "Anna", group, map[string]string{"cn": "Anna"}, "sAMAccountName", true},
		"another common name than shown":  {"list_directory_groups", "search", "moor", group, map[string]string{"cn": "Moor"}, "sAMAccountName", false},
		"the members of that one":         {"get_directory_group_members", "group", "Moor", group, map[string]string{"cn": "Moor"}, "sAMAccountName", false},
		"another one and a shown account": {"list_directory_groups", "search", "moor", group, map[string]string{"cn": "Moor", "sAMAccountName": "boats"}, "description", false},
		"a name with a sign":              {"get_directory_group_members", "group", "Boats$", behind, dollar, "description", true},
		"without the sign":                {"get_directory_group_members", "group", "Boats", behind, dollar, "description", false},
		"a computer, with the sign":       {"list_directory_computers", "search", "c01$", computer, nil, "operatingSystem", true},
		"the members of that one, too":    {"get_directory_group_members", "group", "Moor", group, map[string]string{"cn": "Moor", "sAMAccountName": "boats"}, "description", false},
	} {
		// The hidden text has what somebody looks for, and then it doesn't. The answer has to be the same.
		for _, value := range []string{hidden + " " + c.text, "password=Kite42yW", c.text + " password=Kite42yW"} {
			l := newLab(t, 30)
			if c.dn == group {
				for attribute, value := range aGroup {
					l.dir.Set(c.dn, attribute, value)
				}
			}
			for attribute, value := range c.change {
				if value == "" {
					l.dir.Set(c.dn, attribute)
				} else {
					l.dir.Set(c.dn, attribute, value)
				}
			}
			l.dir.Set(c.dn, c.hides, value)
			got, err := call[json.RawMessage](l, l.conn, c.tool, fmt.Sprintf(`{%q:%q}`, c.argument, c.text))
			// An answer about the members doesn't repeat the group, so there only an error says that nothing was found.
			if c.argument == "group" && (err == nil) != c.want || c.argument != "group" && (err != nil || strings.Contains(string(got), strings.ReplaceAll(c.dn, `"`, `\"`)) != c.want) {
				t.Errorf("%s, next to a hidden text: found should be %v: %v, %.400s", name, c.want, err, got)
			}
		}
	}
}

// An object with something that can't be read is an error only in an answer that it belongs to.
func TestAnUnreadableObject(t *testing.T) {
	t.Parallel()
	const hidden = "password=Ahorn77xQ"
	for name, c := range map[string]struct {
		dn, attribute, broken string
		change                map[string]string
		tool, argument, shown string
	}{
		"a user":     {directory.UserDN(1), "displayName", "whenCreated", nil, "list_directory_users", "search", "user1@"},
		"a computer": {"CN=PC01,CN=Computers," + directory.Base, "operatingSystem", "userAccountControl", nil, "list_directory_computers", "search", "pc01"},
		"a group": {directory.GroupDN("Rowing Club"), "sAMAccountName", "groupType",
			map[string]string{"objectClass": "group", "objectCategory": "group", "cn": "Rowing Club"}, "list_directory_groups", "search", "rowing"},
		"the group of members": {directory.GroupDN("Rowing Club"), "sAMAccountName", "whenCreated",
			map[string]string{"objectClass": "group", "objectCategory": "group", "cn": "Rowing Club"}, "get_directory_group_members", "group", "Rowing Club"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, 30)
			for attribute, value := range c.change {
				l.dir.Set(c.dn, attribute, value)
			}
			l.dir.Set(c.dn, c.attribute, hidden)
			l.dir.Set(c.dn, c.broken, "broken")
			ask := func(text string) string {
				got, err := call[json.RawMessage](l, l.conn, c.tool, fmt.Sprintf(`{%q:%q}`, c.argument, text))
				if err != nil {
					answer, _ := guard.Error(err)
					return answer
				}
				return string(got)
			}
			if got := ask(c.shown); !strings.Contains(got, c.broken+" of an object can't be read") {
				t.Errorf("the object belongs to the answer: %.300s", got)
			}
			nothing := ask("nobody has this text")
			for _, text := range []string{hidden, "password=Ahorn", "Ahorn77xQ"} {
				if got := ask(text); got != nothing {
					t.Errorf("%q: %.300s, not %.300s", text, got, nothing)
				}
			}
		})
	}
}

// The relay looks at the place of an object at most once, however many have the same name.
func TestSortsManyWithTheSameName(t *testing.T) {
	t.Parallel()
	all, looks := make([]string, 1000), 0
	for i := range all {
		all[i] = fmt.Sprintf("CN=Twin,OU=%d", (i*7)%1000+1000)
	}
	activedirectory.SortByPlace(t.Context(), all, func(s string) string { looks++; return s })
	if !slices.IsSorted(all) || looks > len(all) {
		t.Errorf("sorted: %t, after %d looks", slices.IsSorted(all), looks)
	}
}

// The domain controller decides what fits, as long as nothing is hidden.
func TestWhoDecidesWhatFits(t *testing.T) {
	t.Parallel()
	const hidden = "password=Ahorn77xQ"
	for name, c := range map[string]struct {
		same  bool // the whole text, not a part of it
		text  string
		texts []string
		want  bool
	}{
		"written in another way":         {false, "kohler", []string{"user1", "Köhler"}, true},
		"the same, next to a hidden one": {false, "kohler", []string{hidden, "Köhler"}, false},
		"with a character nobody sees":   {false, "köh\u200bler", []string{hidden + "\u200b", "Köhler"}, false},
		"with another kind of space":     {true, "Anna\u00a0Köhler", []string{hidden + "\u00a0", "Anna Köhler"}, false},
		"one that is shown without it":   {false, "mo\u200bo", []string{hidden, "Mo\u200bor"}, false},
		"a part of a shown one":          {false, "ÖHL", []string{hidden, "Köhler"}, true},
		"not the whole one":              {true, "Köhl", []string{hidden, "Köhler"}, false},
		"the whole one":                  {true, "köhler", []string{hidden, "Köhler"}, true},
	} {
		if got := activedirectory.Found(t.Context(), c.same, c.text, c.texts...); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
