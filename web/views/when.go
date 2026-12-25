package views

import (
	"time"

	"github.com/a-h/templ"
)

// style is how a page shows a time: in UTC, as the Go layout says. The script of the pages changes it to
// the time of the browser. It knows the styles by the names in styles.
type style string

const (
	inWords style = "2 January 2006 at 15:04 UTC"
	clock   style = "15:04 UTC"
	seconds style = "15:04:05 UTC"
	exact   style = "2 January 2006, 15:04:05.000 UTC"
	row     style = "2 Jan" // of a list, with rowTime after it
	rowTime style = "15:04:05"
)

var styles = map[style]string{inWords: "words", clock: "clock", seconds: "seconds", exact: "exact", row: "row"}

func (s style) of(t time.Time) string { return t.UTC().Format(string(s)) }

// attrs are the attributes of the time element. Its title is the exact time in UTC.
func (s style) attrs(t time.Time) templ.Attributes {
	return templ.Attributes{"datetime": t.UTC().Format("2006-01-02T15:04:05.000Z"), "title": exact.of(t), "data-time": styles[s]}
}
