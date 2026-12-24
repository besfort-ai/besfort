package extra

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/besfort-ai/besfort/internal/store"
)

func TestCheck(t *testing.T) {
	serve := func(context.Context, Visit) (Answer, error) { return Answer{}, nil }
	page := func(pattern, role, menu string) Part {
		return Part{Name: "stock", Pages: []Page{{Pattern: pattern, Role: role, Title: "Stock", Menu: menu, Serve: serve}}}
	}
	files := fstest.MapFS{}
	for name, c := range map[string]struct {
		parts []Part
		want  string // empty: nothing is wrong
	}{
		"none":                 {},
		"right":                {[]Part{page("GET /stock", store.Viewer, "Stock"), {Name: "other"}}, ""},
		"for admins":           {[]Part{page("POST /stock/{id}/order", store.Admin, "")}, ""},
		"no role":              {[]Part{page("GET /stock", "", "Stock")}, "does not say who may open it"},
		"an unknown role":      {[]Part{page("GET /stock", "everybody", "Stock")}, "does not say who may open it"},
		"no method":            {[]Part{page("/stock", store.Viewer, "")}, "has to look like"},
		"another method":       {[]Part{page("DELETE /stock", store.Viewer, "")}, "has to look like"},
		"another address":      {[]Part{page("GET /audit", store.Viewer, "")}, "has to look like"},
		"begins the same":      {[]Part{page("GET /stocks", store.Viewer, "")}, "has to look like"},
		"another server":       {[]Part{page("GET example.com/stock", store.Viewer, "")}, "has to look like"},
		"a form in the menu":   {[]Part{page("POST /stock", store.Viewer, "Stock")}, "can't be in the menu"},
		"no address for menu":  {[]Part{page("GET /stock/{id}", store.Viewer, "Stock")}, "can't be in the menu"},
		"no function":          {[]Part{{Name: "stock", Pages: []Page{{Pattern: "GET /stock", Role: store.Viewer, Title: "Stock"}}}}, "needs a title and a function"},
		"no title":             {[]Part{{Name: "stock", Pages: []Page{{Pattern: "GET /stock", Role: store.Viewer, Serve: serve}}}}, "needs a title and a function"},
		"no name":              {[]Part{{}}, "a name has 2 to 20"},
		"a name with a sign":   {[]Part{{Name: "stock_a"}}, "a name has 2 to 20"},
		"twice":                {[]Part{{Name: "stock"}, {Name: "stock"}}, "two with this name"},
		"tables, no rights":    {[]Part{{Name: "stock", Migrations: files}}, "belong together"},
		"rights, no tables":    {[]Part{{Name: "stock", Rights: map[string]string{"stock_items": "SELECT"}}}, "belong together"},
		"a table of the app":   {[]Part{{Name: "stock", Migrations: files, Rights: map[string]string{"users": "DELETE"}}}, "has to begin with stock_"},
		"its table of version": {[]Part{{Name: "stock", Migrations: files, Rights: map[string]string{"stock_db_version": "DELETE"}}}, "can't be stock_db_version"},
	} {
		if err := Check(c.parts); (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
