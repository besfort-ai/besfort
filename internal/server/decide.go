package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/web/views"
)

// decideTool has the tool that says which rule of a type of firewall decides about some traffic.
var decideTool = map[string]string{"FortiGate": "find_deciding_rule"}

const decidePath = "/devices/rule"

// decideRule asks which rule of a firewall decides about some traffic, and shows the answer. Neither is in an address,
// and only the audit trail stores what was asked, as for every call.
func (s *Server) decideRule(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.pageLimit)
	defer cancel()
	u := s.needUser(w, r.WithContext(ctx))
	if u == nil {
		return
	}
	devices := views.Way{URL: "/devices", Text: "See the devices"}
	if err := r.ParseForm(); err != nil { // smallForms says how large it can be
		s.problemWay(w, r, http.StatusBadRequest, "Nothing was asked", "The form is too large or broke off. Ask again on the page of the device.", devices)
		return
	}
	name, kind, tool := s.toolFor(u.TenantID, r.PostForm, decideTool)
	if tool == "" {
		s.problemWay(w, r, http.StatusNotFound, "Nothing to ask", "The relay does not know this device, or cannot say which of its rules decides. Look at the page \"Devices\" again.", devices)
		return
	}
	v := views.Decision{Question: views.RuleQuestion{Device: name, Type: kind, Fields: map[string]string{}}, At: time.Now().UTC()}
	q, status := &v.Question, http.StatusOK
	args := map[string]any{"device": name}
	for field := range views.RuleFields {
		if text := strings.TrimSpace(r.PostForm.Get(field)); text != "" {
			q.Fields[field], args[field] = text, text
		}
	}
	if args["port"], q.Wrong = wrongQuestion(q.Fields); len(q.Wrong) > 0 {
		status = http.StatusBadRequest
	} else if b, err := json.Marshal(args); err != nil {
		v.Problem = cantReadDecision
	} else {
		readDecision(&v, s.askRelay(w, r, *u, tool, b, false))
	}
	ctx, cancel = context.WithTimeout(r.Context(), s.pageLimit)
	defer cancel()
	r = r.WithContext(ctx)
	v.Called = s.called(ctx, u.TenantID)[name].Name
	if p, ok := s.userPage(w, r, u, "Which rule decides on "+name, "devices"); ok {
		s.render(w, r, status, views.DecisionPage(p, viewUser(*u), v))
	}
}

// wrongQuestion says at each field what is wrong in it. Whether an address is one, the relay says: it can have words of
// its own that stand for one.
func wrongQuestion(fields map[string]string) (port int, wrong map[string]string) {
	wrong = map[string]string{}
	for _, field := range []string{"source_ip", "destination_ip"} {
		if fields[field] == "" {
			wrong[field] = "Write an IP address, such as 10.0.0.5."
		}
	}
	port, err := strconv.Atoi(fields["port"])
	if err != nil || port < 1 || port > 65535 {
		wrong["port"] = "A port is a number from 1 to 65535."
	}
	if p := fields["protocol"]; p != "tcp" && p != "udp" {
		wrong["protocol"] = "Choose TCP or UDP."
	}
	for field, text := range fields {
		if utf8.RuneCountInString(text) > 100 {
			wrong[field] = "This is too long."
		}
	}
	return port, wrong
}

const (
	cantReadDecision = "Besfort can't read this answer, so it doesn't say which rule decides. The relay can be older or newer than Besfort expects. Whoever runs the relay's computer updates the relay, and whoever runs the server updates Besfort. Then ask again."

	tooLargeDecision = "The answer is too large for the relay to send, so Besfort can't show which rule decides. That happens when a rule has thousands of names in it. Look at the rules on the firewall itself."
	otherDecision    = "The relay answered about another device, so Besfort doesn't show it. Ask again. If it stays like this, whoever runs the relay's computer looks at the relay."

	mostRules     = 50     // in one list; the relay sends at most 20
	mostWords     = 50     // in a list of a rule
	longestName   = 500    // bytes
	longestNote   = 20_000 // bytes
	longestNotice = 2_000  // letters
	largestPlace  = 1_000_000
)

// fewRules is a list of rules in an answer. All of it is on the page, so one that is too long is no answer.
type fewRules []views.DecidingRule

func (l *fewRules) UnmarshalJSON(b []byte) error {
	var all []struct{} // takes no memory for what is in it
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	if len(all) > mostRules {
		return errors.New("this is no answer about a rule")
	}
	return json.Unmarshal(b, (*[]views.DecidingRule)(l))
}

type decision struct {
	Truncated   bool                `json:"truncated"`
	Device      string              `json:"device"`
	Version     string              `json:"version_note"`
	From        string              `json:"from_interface"`
	To          string              `json:"to_interface"`
	Result      string              `json:"result"`
	Rule        *views.DecidingRule `json:"rule"`
	Place       int                 `json:"place"`
	Before      fewRules            `json:"may_come_first"`
	MoreBefore  int                 `json:"more_may_come_first"`
	Near        fewRules            `json:"nearly"`
	Virtual     fewRules            `json:"virtual_ip_rules"`
	MoreVirtual int                 `json:"more_virtual_ip_rules"`
	Checked     *int                `json:"rules_checked"`
	Note        string              `json:"decision_note"`
}

// readDecision turns the relay's answer into what the page shows. Everything in it can come from the device, so it stays
// text. A yes or a no that contradicts itself is not shown: nobody could tell which half is true.
func readDecision(v *views.Decision, res link.Result) {
	if len(res.Texts) == 0 {
		v.Problem = cantReadDecision
		return
	}
	if res.Failed {
		if v.Question.Wrong = wrongFields(res.Texts[0]); v.Question.Wrong == nil {
			v.Problem = failure(res.Texts[0])
		}
		return
	}
	var d decision
	err := json.Unmarshal([]byte(res.Texts[0]), &d)
	switch {
	case err == nil && d.Truncated:
		v.Problem = tooLargeDecision
	case err == nil && d.Device != "" && d.Device != v.Question.Device:
		v.Problem = otherDecision
	case err != nil || !d.whole() || d.Result != views.NotKnown && !d.certain():
		v.Problem = cantReadDecision
	default:
		v.Result, v.Rule, v.Before, v.Near, v.Virtual = d.Result, d.Rule, d.Before, d.Near, d.Virtual
		v.MoreBefore, v.MoreVirtual, v.Checked = d.MoreBefore, d.MoreVirtual, *d.Checked
		v.From, v.To, v.Note, v.Version, v.Removed, v.Hidden = d.From, d.To, d.Note, d.Version, removed(res.Texts[1:]), hiddenNotice(res.Texts[1:])
	}
}

// hiddenNotice is what the relay says about the names that stand in for hidden ones, or "" when it hides nothing.
func hiddenNotice(beside []string) string {
	for _, text := range beside {
		var n struct {
			Notice string `json:"hidden_notice"`
		}
		if _ = json.Unmarshal([]byte(text), &n); n.Notice != "" {
			said := []rune(n.Notice)
			return string(said[:min(len(said), longestNotice)])
		}
	}
	return ""
}

// whole says whether everything is there that the page needs, and no text, list or number is one that no relay would send.
func (d *decision) whole() bool {
	if d.Rule != nil {
		d.Rule.Place = d.Place
	}
	for _, r := range slices.Concat(d.named(), d.Virtual) {
		words := slices.Concat([]string{r.Name, r.Action, r.Why, r.VirtualIP, r.InsidePorts}, r.Unsure, r.Inside)
		if r.Place < 1 || r.Place > largestPlace || r.ID != nil && *r.ID < 0 || r.MoreInside < 0 || len(words) > mostWords ||
			slices.ContainsFunc(words, func(s string) bool { return len(s) > longestName }) {
			return false
		}
	}
	return d.From != "" && d.To != "" && len(d.From) <= longestName && len(d.To) <= longestName && len(d.Version) <= longestNote &&
		d.Note != "" && len(d.Note) <= longestNote && d.Checked != nil && *d.Checked >= 0 && d.MoreBefore >= 0 && d.MoreVirtual >= 0
}

// named are the rules that the answer sorts by whether they fit.
func (d *decision) named() []views.DecidingRule {
	rules := slices.Concat(d.Before, d.Near)
	if d.Rule != nil {
		rules = append(rules, *d.Rule)
	}
	return rules
}

// certain says whether the answer holds together as a yes or a no. "Not known" needs none of this.
func (d *decision) certain() bool {
	// The result is one that Besfort knows. What no rule fits, the firewall blocks.
	if d.Result != views.Deny && (d.Result != views.Accept && d.Result != views.VPN || d.Rule == nil) {
		return false
	}
	// Nothing besides these rules has a say.
	if len(d.Virtual) > 0 || d.MoreVirtual > 0 || strings.HasPrefix(d.Note, "Not known") {
		return false
	}
	// Each rule that was looked at is in one group only: it decides, it can come first, or it nearly fits.
	places := map[int]bool{}
	for _, r := range d.named() {
		places[r.Place] = true
	}
	if len(places) < len(d.named()) || len(places)+d.MoreBefore > *d.Checked || d.MoreBefore > 0 && len(d.Before) == 0 {
		return false
	}
	// The one that decides fits for sure and does what the result says.
	if d.Rule == nil && d.Place != 0 || d.Rule != nil && (d.Rule.Action != d.Result || len(d.Rule.Unsure) > 0 || d.Rule.Why != "") {
		return false
	}
	below := func(r views.DecidingRule) bool { return d.Rule != nil && r.Place > d.Place }
	// Those that can come first stand above it, have something unsure, and do the same.
	for _, r := range d.Before {
		if below(r) || len(r.Unsure) == 0 || r.Action != d.Result {
			return false
		}
	}
	// The others miss something, or they come too late.
	for _, r := range d.Near {
		if r.Why == "" || !strings.HasPrefix(r.Why, "everything fits but ") && !below(r) {
			return false
		}
	}
	return true
}

var (
	wrongField = regexp.MustCompile(`^(source_ip|destination_ip|port|protocol|from_interface|to_interface)\b`)
	// The relay writes for an AI client, which knows the names of the fields and can ask for the interfaces.
	forPeople = strings.NewReplacer("list_interfaces shows the interfaces; for the internet, take the one that leads there", "For the internet, take the one that leads there.",
		"; list_interfaces shows the names of the interfaces", ".", "source_ip", quoted("source_ip"), "destination_ip", quoted("destination_ip"),
		"from_interface", quoted("from_interface"), "to_interface", quoted("to_interface"))
)

func quoted(field string) string { return `"` + views.RuleFields[field] + `"` }

// wrongFields says at which fields something is wrong or missing, or nil when the relay had another reason.
func wrongFields(reason string) map[string]string {
	const says = "invalid arguments: "
	text, ok := strings.CutPrefix(reason, says)
	if !ok {
		return nil
	}
	wrong := map[string]string{}
	for part := range strings.SplitSeq(text, says) {
		m := wrongField.FindString(part)
		if m == "" {
			return nil
		}
		said := []rune(forPeople.Replace(strings.TrimPrefix(strings.TrimSpace(part), m+": ")))
		wrong[m] = string(said[:min(len(said), 500)])
	}
	return wrong
}
