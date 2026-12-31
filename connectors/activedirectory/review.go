// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Limits of the checks. Microsoft names 90 and 180 days in its own assessments.
const (
	inactiveDays = 90
	unusedDays   = 30
	adminPwdDays = 365
	krbtgtDays   = 180
	manyAdmins   = 5
	shortLength  = 8 // Microsoft asks for at least 8
)

// Report is the result of the domain review. The relay computes it; the model only explains it.
type Report struct {
	Summary     string         `json:"summary,omitempty"` // how bad it is, about the whole review
	Device      string         `json:"device"`
	Domain      string         `json:"domain,omitempty"`
	GeneratedAt time.Time      `json:"generated_at"`
	Users       int            `json:"users_reviewed"`
	Enabled     int            `json:"users_enabled"`
	Computers   int            `json:"computers_reviewed"`
	Counts      map[string]int `json:"counts"`
	CountsByID  map[string]int `json:"counts_by_id"`
	// NotChecked are checks without an answer, or with one that has gaps.
	NotChecked []Gap            `json:"not_checked"`
	Findings   []checks.Finding `json:"findings"`
	Checks     []*checks.Check  `json:"checks"`
	Notes      []string         `json:"notes"`

	base string                    // the directory's own name of the domain
	mark func(any) (string, error) // makes fingerprints, nil when nobody asked for them

	admins map[string][]uint32 // the numbers of the admin groups that somebody is in, by the place in the directory
	unsure bool                // somebody can be in an admin group without the relay seeing it

	unread []string // what could not be judged and stands only in the notes, for the summary
}

// Gap says what a check could not look at, and why.
type Gap = checks.Gap

// ReviewPage is a part of a report. Everything but the findings is about the whole report.
type ReviewPage struct {
	*Report
	Total  int  `json:"total"`
	Offset int  `json:"offset"`
	More   bool `json:"more"`
}

// WithoutObjects is the same page without them, for when it gets too large.
func (p *ReviewPage) WithoutObjects() any {
	part, report := *p, *p.Report
	report.Findings = checks.WithoutObjects(report.Findings)
	part.Report = &report
	return &part
}

// Page returns some of the findings.
func (r *Report) Page(ctx context.Context, a ReviewArgs) (*ReviewPage, error) {
	part := *r
	if a.Check != "" {
		one, err := Checks.Find(a.Check)
		if err != nil {
			return nil, err
		}
		part.Checks = []*checks.Check{one}
		part.Findings, part.NotChecked, part.Notes = checks.Only(one, r.Findings, r.NotChecked, r.Notes, func(f checks.Finding) string { return f.ID }, func(g Gap) string { return g.ID })
	}
	p, err := page(r.Device, part.Findings, a.PageArgs)
	if err != nil {
		return nil, err
	}
	part.Findings = p.Items
	if r.mark != nil {
		part.Findings = checks.WithObjects(ctx, r.Device, p.Items, r.mark)
	}
	return &ReviewPage{Report: &part, Total: p.Total, Offset: p.Offset, More: p.More}, nil
}

// Review reads one domain and runs all checks.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	return with(ctx, c, device, func(s *session) (*Report, error) { return s.review(ctx, c.now()) })
}

// found adds a finding. The caller says at once what it is about: the next one can move the list.
func (r *Report) found(c *checks.Check, severity checks.Severity, object, title, detail string) *checks.Finding {
	f := c.Found(object, title, detail)
	f.Severity = severity
	r.Findings = append(r.Findings, f)
	return &r.Findings[len(r.Findings)-1]
}

// id is the number of an account or a group. It stays when somebody changes the name, and a new account with the old name
// has another one. It is empty when the directory didn't send it.
func (a Account) id() string { return hex.EncodeToString(a.sid) }

// rights are the numbers of the admin groups somebody is in.
func (p Privileged) rights() []uint32 {
	var list []uint32
	for _, g := range p.Groups {
		list = append(list, g.rid)
	}
	slices.Sort(list)
	return slices.Compact(list)
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		r.NotChecked = append(r.NotChecked, Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

// review reads step by step. A step that fails leaves its checks open, and the report says so.
func (s *session) review(ctx context.Context, now time.Time) (*Report, error) {
	r := &Report{
		base: strings.ToLower(s.base), mark: sdk.Fingerprint(ctx),
		Device: s.c.cfg.Name, GeneratedAt: now, Counts: map[string]int{}, CountsByID: map[string]int{}, NotChecked: []Gap{}, Findings: []checks.Finding{},
		Notes: []string{
			"Disabled accounts count only when they are still in an admin group (" + checkDisabledAdmin.ID + ").",
			"The relay read the directory only, with the rights of its own account. No finding does not mean that everything is fine.",
		},
	}
	why := func(err error) string { text, _ := guard.Error(err); return text }

	domain, errDomain := s.domain()
	if errDomain == nil {
		r.Domain = domain.Domain
		r.passwordRules(domain)
		if domain.Reversible {
			object := "domain " + checks.Name(domain.Domain)
			r.found(checkReversible, checkReversible.Severity, object, "The whole domain stores passwords so that they can be turned back",
				"The password rules of the domain have \"Store passwords using reversible encryption\" turned on.").About(object, r.base)
		}
	} else {
		r.gap("The password rules of the domain: "+why(errDomain), checkReversible, checkPasswordRules)
	}
	perUser := []*checks.Check{checkNeverExpires, checkNoPassword, checkReversible, checkNoPreauth, checkDES, checkInactive, checkNeverUsed, checkDescription, checkDelegation}
	perAdmin := []*checks.Check{checkDisabledAdmin, checkOldAdmin, checkAdminService, checkEverybody}
	age := s.signInAge()
	if age.why == "" {
		r.Notes = append(r.Notes, fmt.Sprintf("The last sign-in can be up to %d days too old in the directory. So an account counts as not used only when the directory says %d days.", age.days, inactiveDays+age.days))
	}
	admins, wide, missing, empty, errAdmins := s.privileged()
	users, errUsers := s.accounts("(sAMAccountType=805306368)", nil)
	if errDomain != nil && errAdmins != nil && errUsers != nil {
		return nil, errUsers // nothing could be read
	}

	// Somebody who gets into a group that the relay can't see would keep an accepted finding, so then nobody can accept it.
	r.unsure = errAdmins != nil || len(empty) > 0 || hiddenGroups(missing) != ""
	if errAdmins != nil {
		r.gap(why(errAdmins), append([]*checks.Check{checkManyAdmins}, perAdmin...)...)
		r.Notes = append(r.Notes, "Who is an administrator could not be read. So accounts of administrators have the severity of ordinary ones.")
	} else {
		r.admins = map[string][]uint32{}
		for _, a := range admins {
			r.admins[a.DN] = a.rights()
		}
		r.administrators(ctx, admins, now)
		for _, g := range wide {
			object := "group " + checks.Name(g.Name)
			r.found(checkEverybody, checkEverybody.Severity, object, "Everybody in "+checks.Name(g.Name)+" has the rights of an administrator", g.in()+" "+everybodyIn(g.Account)).About(object, g.id(), g.rights()).Unclear(r.unsure)
		}
		// They count here too, even when the list of users has them as well.
		if n := howMany(admins, func(a Privileged) bool {
			return (a.StateUnknown && !a.signsIn() || a.Kind == kindHidden) && s.own(a.DN)
		}); n > 0 {
			r.gap(fmt.Sprintf("Members of admin groups in this domain that the relay's account can't read: %d.", n), perUser...)
		}
		if hidden := hiddenGroups(missing); hidden != "" {
			r.gap(hidden, perAdmin...)
		}
		r.Notes = append(r.Notes, whichAdmins(missing)...)
		if len(empty) > 0 {
			r.gap(nobodyIn(empty), append([]*checks.Check{checkManyAdmins}, perAdmin...)...)
		}
	}
	if errUsers != nil {
		r.gap(why(errUsers), append(perUser, checkKrbtgt)...)
	} else {
		r.users(users, perUser, age, now)
	}
	if computers, err := s.accounts("(sAMAccountType=805306369)", nil); err != nil {
		r.gap(why(err), checkOldWindows, checkOldComputer, checkDelegation)
	} else {
		r.computers(computers, age, now)
	}
	for _, step := range []struct {
		check *checks.Check
		run   func(*Report) error
	}{{checkQuota, s.quota}, {checkRecycleBin, s.recycleBin}, {checkCircle, s.circles}} {
		if err := step.run(r); err != nil {
			r.gap(why(err), step.check)
		}
	}
	err := checks.Sentences(ctx, r.Findings, r.NotChecked, r.Notes) // first, so that the order comes from what is shown
	r.finish()
	r.Summary = checks.Summary(r.Checks, append(checks.GapTitles(r.NotChecked), r.unread...), r.Findings)
	return r, err
}

// own reports whether somebody is in this domain, and not in one below it or only listed here for another one.
func (s *session) own(dn string) bool {
	base, err := ldap.ParseDN(s.base)
	who, err2 := ldap.ParseDN(dn)
	if err != nil || err2 != nil || !base.AncestorOfFold(who) {
		return false
	}
	top := who.RDNs[len(who.RDNs)-len(base.RDNs)-1].Attributes[0]
	return !strings.EqualFold(top.Type, "DC") && !strings.EqualFold(top.Value, "ForeignSecurityPrincipals")
}

// in says which admin groups somebody is in.
func (p Privileged) in() string {
	var groups []string
	for _, g := range p.Groups {
		groups = append(groups, strings.Join(checks.Names(append([]string{g.Group}, g.Through...)), " through "))
	}
	return "It is in " + strings.Join(groups, ", ") + "."
}

func howMany[T any](all []T, is func(T) bool) (n int) {
	for _, one := range all {
		if is(one) {
			n++
		}
	}
	return n
}

// users runs the checks that look at one account at a time: those in perUser, and the one for krbtgt.
func (r *Report) users(all []Account, perUser []*checks.Check, passedOn *signInAge, now time.Time) {
	r.Users = len(all)
	unknown, noSignIn, ahead, noCreated, signIns, krbtgt := 0, 0, 0, 0, false, false
	for _, u := range all {
		if len(u.sid) == 28 && binary.LittleEndian.Uint32(u.sid[24:]) == 502 {
			krbtgt = true
			switch age, known := days(u.PwdLastSet, now); {
			case !known:
				r.gap("The age of the password could not be read.", checkKrbtgt)
			case age > krbtgtDays:
				r.found(checkKrbtgt, checkKrbtgt.Severity, "user "+checks.Name(u.Name), fmt.Sprintf("The password of krbtgt is %d days old", age), "It was last changed on "+u.PwdLastSet.Format("2 January 2006")+".").About("user "+checks.Name(u.Name), u.id())
			}
			continue
		}
		signIns = signIns || u.LastSignIn != nil || u.signInAhead
		if u.StateUnknown || u.Kind == kindHidden {
			unknown++
			continue
		}
		if u.disabled() {
			continue
		}
		r.Enabled++
		name := checks.Name(u.Name)
		object, who := "user "+name, "The account "+name
		rights, admin := r.admins[u.DN]
		if admin {
			who = "The administrator " + name
		}
		// Somebody who accepted an ordinary account, or one with a few rights, did not accept an administrator of the whole
		// domain. So the groups count for every check.
		found := func(c *checks.Check, ordinary, administrator checks.Severity, title, detail string, values ...any) {
			severity := ordinary
			if admin {
				severity = administrator
			}
			r.found(c, severity, object, title, detail).About(object, u.id(), append(values, rights)...).Unclear(r.unsure)
		}
		if u.NeverExpires {
			detail := "The date of the last change could not be read."
			switch {
			case u.PwdLastSet != nil:
				detail = "It was last changed on " + u.PwdLastSet.Format("2 January 2006") + "."
			case u.MustChange:
				detail = "It has to be changed at the next sign-in, or nobody ever set it."
			}
			found(checkNeverExpires, checks.Low, checks.Medium, "The password of "+name+" never expires", detail)
		}
		for _, f := range []struct {
			flag   int64
			check  *checks.Check
			title  string
			detail string
		}{
			{0x20, checkNoPassword, who + " needs no password", "The account has the option PASSWD_NOTREQD. This does not say that its password is empty now."},
			{0x80, checkReversible, "The password of " + name + " is stored so that it can be turned back", "The account has the option \"Store password using reversible encryption\"."},
			{0x400000, checkNoPreauth, who + " signs in without Kerberos pre-authentication", "The account has the option \"Do not require Kerberos preauthentication\"."},
			{0x200000, checkDES, who + " may only use DES encryption", "The account has the option \"Use only Kerberos DES encryption types for this account\"."},
			{trustedForDelegation, checkDelegation, who + " is trusted for delegation to every service", "The account has the option \"Trust this user for delegation to any service\"."},
		} {
			if u.flags&f.flag != 0 {
				found(f.check, f.check.Severity, checks.High, f.title, f.detail)
			}
		}
		last, signedIn := days(u.LastSignIn, now)
		age, made := days(u.Created, now)
		switch {
		case passedOn.why != "": // said below
		case u.SignInUnknown:
			noSignIn++
			if u.signInAhead {
				ahead++
			}
		case !signedIn && !made:
			noCreated++
		case signedIn && last > inactiveDays+passedOn.days:
			found(checkInactive, checks.Low, checks.Medium, fmt.Sprintf("%s was not used for more than %d days", who, inactiveDays), "The last sign-in in the directory is from "+u.LastSignIn.Format("2 January 2006")+".")
		case !signedIn && age > unusedDays:
			found(checkNeverUsed, checks.Low, checks.Medium, who+" was never used", "It was made on "+u.Created.Format("2 January 2006")+".")
		}
		if u.passwordInText {
			found(checkDescription, checks.Medium, checks.High, "The description of "+name+" may hold a password", "The relay does not show the description.", u.textMark)
		}
	}
	// The relay itself signs in with an account of the domain, so there is always one that is enabled and signs in.
	switch {
	case unknown > 0:
		r.gap(fmt.Sprintf("The relay's account may not read the state of %d of %d users.", unknown, len(all)), perUser...)
	case r.Enabled == 0:
		r.gap("The relay's account can't see any enabled user, not even itself.", perUser...)
	}
	switch {
	case r.Enabled == 0: // said above
	case passedOn.why != "":
		r.gap(passedOn.why+" So nobody can tell here who is unused.", checkInactive, checkNeverUsed)
	case signIns:
		if noSignIn > 0 {
			r.gap(whyUnknown(noSignIn, ahead, fmt.Sprintf("%d of %d enabled users", noSignIn, r.Enabled))+" They can be unused.", checkInactive, checkNeverUsed)
		}
		if noCreated > 0 {
			r.gap(fmt.Sprintf("Users who never signed in, and the relay's account can't see since when they are there: %d.", noCreated), checkNeverUsed)
		}
	default:
		r.Findings = slices.DeleteFunc(r.Findings, func(f checks.Finding) bool { return f.ID == checkNeverUsed.ID })
		r.gap("The relay's account can't see the last sign-in of anybody.", checkInactive, checkNeverUsed)
	}
	if !krbtgt {
		r.gap("The relay's account can't see the account krbtgt.", checkKrbtgt)
	}
}

// administrators runs the checks on everybody in an admin group.
func (r *Report) administrators(ctx context.Context, all []Privileged, now time.Time) {
	var domainAdmins []string
	var members []Account
	domainAdminsName := ""
	unknown, unknownDomain, noDate := 0, 0, 0
	for _, a := range all {
		inDomainAdmins := false
		for _, g := range a.Groups {
			if g.rid == domainAdminsNumber {
				inDomainAdmins, domainAdminsName = true, g.Group
			}
		}
		if a.StateUnknown || a.Kind == kindForeign || a.Kind == kindHidden {
			unknown++
			if inDomainAdmins {
				unknownDomain++
			}
			continue
		}
		name := checks.Name(a.Name)
		object, in := a.Kind+" "+name, a.in()
		if a.Kind == kindBuiltin {
			r.identity(a, object, in)
			continue
		}
		if !a.signsIn() {
			continue
		}
		if a.disabled() {
			r.found(checkDisabledAdmin, checkDisabledAdmin.Severity, object, "The disabled account "+name+" is still in an admin group", in).About(object, a.id(), a.rights()).Unclear(r.unsure)
			continue
		}
		if inDomainAdmins {
			domainAdmins, members = append(domainAdmins, a.Name), append(members, a.Account)
		}
		if a.Kind != kindUser {
			continue // Windows looks after the password of a computer or a managed service account
		}
		if age, known := days(a.PwdLastSet, now); known && age > adminPwdDays {
			r.found(checkOldAdmin, checkOldAdmin.Severity, object, fmt.Sprintf("The password of the administrator %s is %d days old", name, age), in).About(object, a.id(), a.rights()).Unclear(r.unsure)
		} else if !known && !a.MustChange {
			noDate++
		}
		if a.service {
			r.found(checkAdminService, checkAdminService.Severity, object, "The administrator "+name+" has a service name", in).About(object, a.id(), a.rights()).Unclear(r.unsure)
		}
	}
	if n := len(domainAdmins); n > manyAdmins {
		sortShown(ctx, domainAdmins, itself, nil)
		names := strings.Join(checks.Names(domainAdmins[:min(n, 20)]), ", ")
		if n > 20 {
			names += fmt.Sprintf(" and %d more", n-20)
		}
		f := r.found(checkManyAdmins, checkManyAdmins.Severity, "group "+checks.Name(domainAdminsName), fmt.Sprintf("%s has %d enabled members", checks.Name(domainAdminsName), n), "Also through other groups: "+names+".")
		for _, m := range members { // each for itself, so that one more makes it a new finding, and one less does not
			f.About(m.Kind+" "+checks.Name(m.Name), m.id())
		}
		f.Unclear(unknownDomain > 0)
	}
	if unknownDomain > 0 {
		r.gap(fmt.Sprintf("Members of Domain Admins whose state the relay can't see: %d.", unknownDomain), checkManyAdmins)
	}
	if unknown > 0 {
		r.gap(fmt.Sprintf("Members of admin groups whose state the relay can't see: %d. They may be in another domain, or be a whole group.", unknown), checkDisabledAdmin, checkOldAdmin, checkAdminService, checkEverybody)
	}
	if noDate > 0 {
		r.gap(fmt.Sprintf("The age of the password of %d administrators could not be read.", noDate), checkOldAdmin)
	}
}

// identity is for one that stands for many people, or for a part of Windows, in an admin group.
func (r *Report) identity(a Privileged, object, in string) {
	switch name := a.Name; name {
	case "System", "Enterprise Domain Controllers": // they have these rights anyway
	case "Everyone", "Network", "Interactive", "Anonymous Logon", "Authenticated Users", "Remote Interactive Logon", "This Organization", "IUSR":
		r.found(checkEverybody, checkEverybody.Severity, object, name+" has the rights of an administrator", in+" It is not a single account, but stands for many people.").About(object, a.id(), a.rights()).Unclear(r.unsure)
	default:
		r.gap("The relay doesn't know who "+checks.Name(name)+" stands for. "+in, checkEverybody)
	}
}

// days is how long ago something was. It is false when nobody knows, also for a date in the future.
func days(t *time.Time, now time.Time) (int, bool) {
	if t == nil || t.After(now.AddDate(0, 0, 1)) {
		return 0, false
	}
	return int(now.Sub(*t) / (24 * time.Hour)), true
}

func (r *Report) finish() {
	slices.SortStableFunc(r.Findings, func(a, b checks.Finding) int {
		return cmp.Or(slices.Index(checks.Severities, a.Severity)-slices.Index(checks.Severities, b.Severity), strings.Compare(a.ID, b.ID),
			strings.Compare(strings.ToLower(a.Object), strings.ToLower(b.Object)))
	})
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByID[f.ID]++
	}
	r.Notes = append(r.Notes, "The review covers only what the relay's account may see in the domain.")
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f checks.Finding) string { return f.ID })
}

// Markdown is the report for people. What could not be checked stands at the top.
func (r *Report) Markdown() string {
	heading := "# Active Directory review: " + checks.InMarkdown(r.Device) + "\n\n"
	if r.Domain != "" {
		heading += "Domain " + checks.InMarkdown(r.Domain) + ". "
	}
	heading += fmt.Sprintf("Generated %s. %d users, %d enabled, %d computers.", r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Users, r.Enabled, r.Computers)
	return checks.Report{Heading: heading, Counts: r.Counts, NotChecked: r.NotChecked, Findings: r.Findings, Checks: r.Checks, Notes: r.Notes}.Markdown()
}
