// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/microsoft"
	mock "github.com/besfort-ai/besfort/mock/azure"
	"github.com/besfort-ai/besfort/mock/entra"
)

const (
	host    = "https://management.azure.com"
	subs    = host + "/subscriptions?api-version=2022-12-01"
	notNext = "the answer is not complete: the address of its next page is not one of this list"
)

var (
	rolesAt = host + "/subscriptions/" + mock.ID(1) + "/providers/Microsoft.Authorization/roleAssignments"
	own     = rolesAt + "?%24filter=principalId+eq+%27" + mock.ObjectID + "%27&api-version=2022-04-01"
	netAt   = host + "/subscriptions/" + mock.ID(1) + "/providers/Microsoft.Network/"
	nets    = netAt + "networkSecurityGroups?api-version=2026-03-01"
	apps    = netAt + "applicationSecurityGroups?api-version=2026-03-01"
	ips     = netAt + "publicIPAddresses?api-version=2026-03-01"
	cards   = netAt + "networkInterfaces?api-version=2026-03-01"
	virtual = netAt + "virtualNetworks?api-version=2026-03-01"
	routes  = netAt + "routeTables?api-version=2026-03-01"
	groups  = rolesAt + "?%24filter=assignedTo%28%27" + mock.ObjectID + "%27%29&api-version=2022-04-01"
)

// Of Azure Resource Manager, the relay reads eight lists, and nothing around them.
func TestOnlyTheseLists(t *testing.T) {
	l := start(t)
	send := func(method, address, body string, change func(*http.Request)) error {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := must(http.NewRequest(method, address, r))
		req.Header = http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer made-up"}}
		if change != nil {
			change(req)
		}
		res, err := l.cl.Transport().RoundTrip(req)
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	refused := func(method, address, body string, change func(*http.Request)) {
		t.Helper()
		if err := send(method, address, body, change); !errors.Is(err, microsoft.ErrNotReadOnly) {
			t.Errorf("%s %s: %v", method, address, err)
		}
	}
	const page = "%24skiptoken=aZ09._~-%2B%2F%3D%3A%3B%2C%21&api-version"
	rights := []string{subs, own, groups, nets, apps, ips, cards, virtual, routes, strings.Replace(virtual, "api-version", page, 1), strings.Replace(routes, "api-version", page, 1), strings.Replace(ips, "api-version", page, 1), strings.Replace(cards, "api-version", page, 1), strings.Replace(nets, "api-version", page, 1), strings.Replace(apps, "api-version", page, 1), strings.Replace(subs, "api-version", page, 1), strings.Replace(own, "api-version", page, 1), strings.Replace(groups, "api-version", strings.Replace(page, "token", "Token", 1), 1)}
	for _, address := range rights {
		for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE", "get"} {
			refused(method, address, "", nil)
		}
		refused("GET", address, "x", nil)
		for from, tos := range map[string][]string{
			host:            {"http://management.azure.com", "https://management.azure.com.example", "https://management.azure.com:443", "https://management.azure.com:444", "https://a:b@management.azure.com", "https://management.usgovcloudapi.net", "https://graph.microsoft.com", "https://login.microsoftonline.com", "https://127.0.0.1"},
			"/subscription": {"//subscription", "/Subscription", "/x/../subscription", "/%73ubscription", "/v1.0/subscription", "/providers/Microsoft.Management/managementGroups/x/subscription"}, "?": {"/?", "/x?", "%2F?", "/listKeys?", "?x=1&", "?&"},
			"api-version": {"api-Version", "tenantId=x&api-version", "%24expand=x&api-version", "%24skiptoken=&api-version", "%24skiptoken=a%26b&api-version", "%24skiptoken=a%20b&api-version", "%24skiptoken=a+b&api-version", "%24skiptoken=a%0A&api-version", "%24skip=1&api-version", "$skiptoken=a&api-version", "%24skiptoken=" + strings.Repeat("a", 5<<10) + "&api-version"},
			"=202":        {"=201", "=", "=2022-04-01&api-version=202"}, "-01": {"-01-preview", "-01&", "-01&x=1", "-01%0A"},
		} {
			for _, to := range tos {
				if strings.Contains(address, "skip") && strings.Contains(to, "skiptoken=") {
					to = strings.Replace(to, "&api-version", "&%24skiptoken=b&api-version", 1)
				}
				refused("GET", strings.ReplaceAll(address, from, to), "", nil)
			}
		}
		for what, change := range map[string]func(*http.Request){
			"Host": func(r *http.Request) { r.Host = "other.example" }, "opaque": func(r *http.Request) { r.URL.Opaque = "//" + r.URL.Host + "/x" }, "override": func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "DELETE") },
			"no token": func(r *http.Request) { r.Header.Del("Authorization") }, "another key": func(r *http.Request) { r.Header.Set("Authorization", "Basic bWFkZTp1cA==") }, "Accept": func(r *http.Request) { r.Header.Set("Accept", "*/*") },
		} {
			t.Log(what)
			refused("GET", address, "", change)
		}
	}
	for _, address := range []string{
		host, host + "/", host + "/subscriptions", host + "/subscriptions/" + mock.ID(1) + "?api-version=2022-12-01", rolesAt + "?api-version=2022-04-01", rolesAt + "/" + mock.ID(1) + "?api-version=2022-04-01", strings.Replace(own, "2022-04-01", "2022-12-01", 1), strings.Replace(subs, "12-01", "04-01", 1),
		host + "/subscriptions/" + mock.ID(1) + "/resourcegroups?api-version=2022-12-01", strings.Replace(own, "roleAssignments", "roleDefinitions", 1), strings.Replace(own, "/providers", "/resourceGroups/x/providers", 1), strings.Replace(own, mock.ID(1), "x", 1), strings.Replace(own, mock.ID(1)+"/", "", 1),
		strings.Replace(own, "+eq+", "+ne+", 1), strings.Replace(own, mock.ObjectID, "x", 1), strings.Replace(own, "%27&", "%27+or+1+eq+1&", 1), strings.Replace(groups, "assignedTo", "atScope", 1), strings.Replace(groups, "assignedTo%28%27"+mock.ObjectID+"%27%29", "atScope%28%29", 1), strings.Replace(own, "%24filter", "$filter", 1),
		netAt + "networkSecurityGroups/web?api-version=2026-03-01", netAt + "networkSecurityGroups/web/securityRules?api-version=2026-03-01", netAt + "networkInterfaces/web?api-version=2026-03-01", netAt + "networkInterfaces/web/effectiveNetworkSecurityGroups?api-version=2026-03-01", strings.Replace(cards, "networkI", "networki", 1), strings.Replace(cards, "2026-03-01", "2022-12-01", 1), netAt + "virtualNetworks/office?api-version=2026-03-01", netAt + "virtualNetworks/office/subnets?api-version=2026-03-01", netAt + "routeTables/all/routes?api-version=2026-03-01", netAt + "loadBalancers?api-version=2026-03-01", netAt + "publicIPAddresses/web?api-version=2026-03-01", netAt + "publicIPPrefixes?api-version=2026-03-01", strings.Replace(ips, "/providers", "/resourceGroups/x/providers", 1), netAt + "virtualNetworkGateways?api-version=2026-03-01", netAt + "connections?api-version=2026-03-01",
		netAt + "?api-version=2026-03-01", strings.Replace(nets, "networkS", "networks", 1), strings.Replace(nets, "/providers", "/resourceGroups/x/providers", 1), strings.Replace(nets, "Microsoft.Network", "Microsoft_Network", 1), strings.Replace(nets, mock.ID(1), "x", 1), strings.Replace(nets, "2026-03-01", "2022-12-01", 1), strings.Replace(apps, "2026-03-01", "2025-05-01", 1),
		strings.Replace(nets, "?", "?%24expand=subnets&", 1), nets + "&%24filter=x", strings.Replace(nets, "networkSecurityGroups", "networkSecurityGroups/applicationSecurityGroups", 1),
	} {
		refused("GET", address, "", nil)
	}
	// The scope has two slashes, by Microsoft's guide. With one, or for Microsoft Graph, nothing goes out.
	for _, scope := range []string{host + "/.default", "https://graph.microsoft.com/.default", host + "//.default https://graph.microsoft.com/.default", host + "//.default"} {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {entra.App}, "scope": {scope}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {"a.b.c"}}
		err := send("POST", "https://login.microsoftonline.com/"+entra.Directory+"/oauth2/v2.0/token", form.Encode(), func(r *http.Request) {
			r.Header = http.Header{"Accept": {"application/json"}, "Content-Type": {"application/x-www-form-urlencoded"}}
		})
		if errors.Is(err, microsoft.ErrNotReadOnly) != (scope != host+"//.default") {
			t.Errorf("a sign-in for %s: %v", scope, err)
		}
	}
	if n := l.reads.Load(); n != 0 {
		t.Errorf("%d requests arrived", n)
	}
	for _, address := range rights {
		if err := send("GET", address, "", nil); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	if n := l.reads.Load(); int(n) != len(rights) {
		t.Errorf("%d requests arrived", n)
	}
}

// The relay follows a next page only when it is one of the same list, and then sends an address of its own.
func TestNextPage(t *testing.T) {
	const next = subs + "&$skiptoken="
	for link, want := range map[string]string{
		"": "", next + "abc": "%24skiptoken=abc", host + "/subscriptions?%24skipToken=a%2Fb%3D%3D&api-version=2022-12-01": "%24skipToken=a%2Fb%3D%3D", strings.Replace(next, "/subscriptions", "/Subscriptions", 1) + "abc": "%24skiptoken=abc", next + "abc&": "%24skiptoken=abc", next + strings.Repeat("a", 5000): "%24skiptoken=" + strings.Repeat("a", 5000),
		"http://nextlink": notNext, "quoted": notNext, "/subscriptions?api-version=2022-12-01&$skiptoken=abc": notNext, "https://[quoted": notNext, next: notNext, subs: notNext, next + "a%zz": notNext,
		strings.Replace(next, "https", "http", 1) + "abc": notNext, strings.Replace(next, "azure.com", "azure.com.quoted.example", 1) + "abc": notNext, strings.Replace(next, "management", "graph", 1) + "abc": notNext, strings.Replace(next, "azure.com", "azure.com:444", 1) + "abc": notNext, strings.Replace(next, "management", "a:b@management", 1) + "abc": notNext, strings.Replace(next, "management", "quoted@management", 1) + "abc": notNext,
		strings.Replace(next, "subscriptions", "subscriptions/", 1) + "abc": notNext, strings.Replace(next, "subscriptions", "tenants", 1) + "abc": notNext, strings.Replace(next, "subscriptions", "x/../subscriptions", 1) + "abc": notNext, strings.Replace(next, "subscriptions", "%73ubscriptions", 1) + "abc": notNext, strings.Replace(next, "subscriptions", "", 1) + "abc": notNext,
		strings.Replace(next, "2022-12-01", "2021-01-01", 1) + "abc": notNext, strings.Replace(next, "api-version=2022-12-01&", "", 1) + "abc": notNext, next + "abc&api-version=2022-12-01": notNext, next + "abc&api-version=2021-01-01": notNext, next + "abc&$filter=x": notNext, next + "abc&x": notNext, next + "abc&$top=1": notNext, next + "abc;x=1": notNext, next + "abc#quoted": notNext,
		next + "abc&$skiptoken=abd": notNext, next + "abc&$skipToken=abc": notNext, strings.Replace(next, "$skiptoken", "$skip", 1) + "3": notNext, strings.Replace(next, "$skiptoken", "$SKIPTOKEN", 1) + "a": notNext, next + "a%20b": notNext, next + "a%0D%0AX:y": notNext, next + "a%26b%3D1": notNext, next + "a%22": notNext, next + "a%25": notNext, next + "a%C3%A4": notNext, next + strings.Repeat("a", 5<<10): notNext,
	} {
		l := start(t)
		var asked []string
		l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/subscriptions" {
				return false
			}
			page := map[string]any{"value": []any{mock.Subscription(len(asked)+1, "Made-up")}}
			if asked = append(asked, r.URL.RequestURI()); len(asked) == 1 {
				page["nextLink"] = link
			}
			_ = json.NewEncoder(w).Encode(page)
			return true
		}
		if want == notNext {
			if l.fails(link, notNext); len(asked) != 1 {
				t.Errorf("%.200s: %q", link, asked)
			}
			continue
		}
		a, pages := l.must(), 1
		if want != "" {
			pages = 2
		}
		if len(a.Subscriptions) != pages || len(asked) != pages || pages == 2 && asked[1] != "/subscriptions?"+want+"&api-version=2022-12-01" {
			t.Errorf("%.200s: %.300q, %s", link, asked, a.text)
		}
	}
}

// What the relay can't read as a whole is an error, and never a shorter list.
func TestWholeLists(t *testing.T) {
	one := func(n int) string { return string(must(json.Marshal(mock.Subscription(n, "Made-up")))) }
	const next = `,"nextLink":"` + subs + `&$skiptoken=`
	for what, c := range map[string]struct {
		page func(n int) string // from 1 on
		want string
		asks int32
	}{
		"endless":        {func(n int) string { return fmt.Sprintf(`{"value":[]%sp%d"}`, next, n) }, "it has more than 100 pages, the most the relay reads", 100},
		"a page twice":   {func(n int) string { return fmt.Sprintf(`{"value":[]%sp%d"}`, next, n%3) }, "a page of it comes twice", 4},
		"an entry twice": {func(n int) string { return fmt.Sprintf(`{"value":[%s]%sp%d"}`, one(n%2), next, n) }, "an entry stands in it twice", 3},
		"in other letters": {func(int) string {
			return `{"value":[` + one(1) + `,` + strings.ToUpper(strings.ReplaceAll(one(1), `"subscriptionId"`, `"SUBSCRIPTIONID"`)) + `]}`
		}, "an entry stands in it twice", 1},
		"too many": {func(n int) string { return fmt.Sprintf(`{"value":[%s]%sp%d"}`, one(2*n)+","+one(2*n+1), next, n) }, "the list has more than 100 entries, the most the relay reads", 51},
		"large in all": {func(n int) string {
			return fmt.Sprintf(`{"value":[],"x":"%s"%sp%d"}`, strings.Repeat("a", 12<<20), next, n)
		}, "all of it is larger than 32 MB, the most the relay reads", 3},
		"large at once": {func(int) string { return `{"value":[],"x":"` + strings.Repeat("a", 33<<20) + `"}` }, "larger than 32 MB", 1},
		"no list":       {func(int) string { return `{}` }, "it has no list", 1},
		"no list any more": {func(n int) string {
			return map[bool]string{true: `{"value":[]` + next + `a"}`, false: `{"value":null}`}[n == 1]
		}, "it has no list", 2},
		"half":               {func(int) string { return `{"value":[` + one(1) }, "the answer is not complete", 1},
		"another form":       {func(int) string { return `{"value":{"quoted":1}}` }, "the answer is not complete", 1},
		"no ID":              {func(int) string { return `{"value":[{"displayName":"quoted"}]}` }, "an entry has no ID in the form Microsoft uses", 1},
		"an ID that is none": {func(int) string { return `{"value":[{"subscriptionId":"` + mock.ID(1) + `/../x"}]}` }, "an entry has no ID in the form Microsoft uses", 1},
	} {
		l, n := start(t), 0
		l.spoil = func(w http.ResponseWriter, _ *http.Request) bool {
			n++
			_, _ = io.WriteString(w, c.page(n))
			return true
		}
		if l.fails(what, c.want); l.reads.Load() != c.asks {
			t.Errorf("%s: %d requests", what, l.reads.Load())
		}
	}
}

// The largest answer: as many subscriptions as the relay looks at, in small pages, with long names.
func TestLargestAnswer(t *testing.T) {
	l := start(t)
	l.PageSize, l.Subscriptions, l.Assignments = 7, nil, map[string][]entra.Object{}
	for n := range 100 {
		l.Subscriptions = append(l.Subscriptions, mock.Subscription(100-n, fmt.Sprintf("Made-up %d ", n)+strings.Repeat("long ", 12)))
		for i := range 8 { // so the roles have two pages
			l.Assignments[mock.ID(100-n)] = append(l.Assignments[mock.ID(100-n)], mock.Assignment(i, 100-n, mock.ID(i)))
		}
	}
	a := l.must()
	if len(a.Subscriptions) != 100 || l.Wrong() != 0 || l.reads.Load() != 15+100*4 {
		t.Errorf("%d subscriptions, %d requests", len(a.Subscriptions), l.reads.Load())
	}
	for i, s := range a.Subscriptions {
		if s.ID != mock.ID(i+1) || s.Used || !strings.Contains(s.Reason, "(and 3 more)") {
			t.Fatalf("%d: %+v", i, s)
		}
	}
}
