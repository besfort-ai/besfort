// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/internal/checks"
)

// Options of an account, from userAccountControl.
const (
	trustedForDelegation = 0x80000
	readOnlyController   = 0x4000000
)

// computers runs the checks on every computer that is not disabled.
func (r *Report) computers(all []Account, passedOn *signInAge, now time.Time) {
	unknown, silent, unjudged, noSignIn, ahead, noCreated, others, signIns, old := 0, 0, 0, 0, 0, 0, 0, false, false
	var unused []checks.Finding
	notUsed := func(p Account, object, title, detail string) {
		f := checkOldComputer.Found(object, title, detail)
		unused = append(unused, *f.About(object, p.id()))
	}
	for _, p := range all {
		if p.Kind == kindComputer { // the directory keeps managed service accounts among them
			r.Computers++
		}
		signIns = signIns || p.LastSignIn != nil || p.signInAhead
		if p.StateUnknown || p.Kind == kindHidden {
			unknown++
			continue
		}
		if p.disabled() {
			continue
		}
		name := checks.Name(p.Name)
		object := p.Kind + " " + name
		if p.flags&trustedForDelegation != 0 && !p.DomainControl && p.flags&readOnlyController == 0 {
			r.found(checkDelegation, checkDelegation.Severity, object, name+" is trusted for delegation to every service", "The account has the option \"Trust this computer for delegation to any service\".").About(object, p.id(), r.admins[p.DN]).Unclear(r.unsure)
		}
		if p.Kind != kindComputer {
			continue // a managed service account has no Windows, and Windows looks after its password
		}
		if p.judge(now); p.SupportUnsure && p.System != "" {
			unjudged++
		}
		if p.SupportEnded != "" {
			old = true
			severity := checkOldWindows.Severity
			if strings.Contains(p.System, "Server") {
				severity = checks.High
			}
			r.found(checkOldWindows, severity, object, name+" runs "+checks.Name(p.System), "Microsoft's free updates for "+cmp.Or(p.release, "it")+" ended on "+longDate(p.SupportEnded)+".").About(object, p.id(), p.System, p.release, "ended")
		}
		if p.SupportEnds != "" {
			r.found(checkOldWindows, checkOldWindows.Severity, object, name+" runs "+checks.Name(p.System), "Microsoft's free updates for "+cmp.Or(p.release, "it")+" end on "+longDate(p.SupportEnds)+".").About(object, p.id(), p.System, p.release, "ends")
		}
		if p.System == "" && !standsForMore(p) && (p.LastSignIn != nil || p.SignInUnknown) { // without a sign-in, nobody has set it up yet
			silent++
		}
		last, signedIn := days(p.LastSignIn, now)
		age, made := days(p.Created, now)
		switch {
		case standsForMore(p):
			others++
		case passedOn.why != "": // said below
		case p.SignInUnknown:
			noSignIn++
			if p.signInAhead {
				ahead++
			}
		case !signedIn && !made:
			noCreated++
		case signedIn && last > inactiveDays+passedOn.days:
			notUsed(p, object, fmt.Sprintf("%s was not used for more than %d days", name, inactiveDays), "The last sign-in in the directory is from "+p.LastSignIn.Format("2 January 2006")+".")
		case !signedIn && age > inactiveDays:
			notUsed(p, object, name+" was never used", "Its account was made on "+p.Created.Format("2 January 2006")+".")
		}
	}
	if old { // first, because it says where to begin
		r.Notes = slices.Insert(r.Notes, 0, "Of the computers that get no more free updates ("+checkOldWindows.ID+"), one that a firewall opens to the internet comes first, before everything else. If the relay reads a FortiGate or an OPNsense too, the review of that firewall names what is open there in open_to_internet.")
	}
	if unknown > 0 {
		r.gap(fmt.Sprintf("The relay's account may not read the state of %d computers.", unknown), checkOldWindows, checkOldComputer, checkDelegation)
	}
	if silent > 0 {
		r.gap(fmt.Sprintf("The directory does not say which system runs on %d computers.", silent), checkOldWindows)
	}
	switch {
	case r.Computers == 0: // the domain controller is a computer itself
		r.gap("The relay's account can't see any computer.", checkOldWindows, checkOldComputer, checkDelegation)
	case passedOn.why != "":
		r.gap(passedOn.why+" So nobody can tell here which computers are unused.", checkOldComputer)
	case !signIns:
		r.gap("The relay's account can't see the last sign-in of any computer.", checkOldComputer)
	default:
		r.Findings = append(r.Findings, unused...)
		if noSignIn > 0 {
			r.gap(whyUnknown(noSignIn, ahead, fmt.Sprintf("%d computers", noSignIn))+" They can be unused.", checkOldComputer)
		}
		if noCreated > 0 {
			r.gap(fmt.Sprintf("Computers that never signed in, and the relay's account can't see since when they are there: %d.", noCreated), checkOldComputer)
		}
	}
	if others > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("Accounts that are no single computer don't count as unused (%s). There are %d: names of a cluster, storage accounts of Azure, AZUREADSSOACC and AzureADKerberos for the sign-in with Microsoft Entra ID, and accounts with a service name that never signed in. They can be in use without a sign-in in the directory.", checkOldComputer.ID, others))
	}
	if unjudged > 0 {
		r.unread = append(r.unread, "whether some computers still get free updates")
		r.Notes = append(r.Notes, fmt.Sprintf("The relay can't tell for %d computers whether they still get free updates (%s). The list of computers names their systems.", unjudged, checkOldWindows.ID))
	}
}

// longDate turns 2027-10-12 into 12 October 2027, as the other findings have it.
func longDate(date string) string {
	t, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return date
	}
	return t.Format("2 January 2006")
}

// standsForMore is for the name of a cluster, for a cloud service, and for one account that several servers share.
// Such an account is in use without a sign-in.
func standsForMore(p Account) bool {
	return p.noComputer || p.serves && p.LastSignIn == nil && !p.SignInUnknown
}

func (r *Report) passwordRules(d *Domain) {
	short, open := d.MinLength < shortLength, d.LockAfter == 0
	severity := checkPasswordRules.Severity
	if short && open {
		severity = checks.High
	}
	object := "domain " + checks.Name(d.Domain)
	// Each has a name of its own. With one name for both, a server would keep only the last one that somebody accepted.
	if short {
		r.found(checkPasswordRules, severity, object, fmt.Sprintf("Passwords can have only %d characters", d.MinLength), "This is the minimum length in the rules for the whole domain.").About(object+", minimum length", r.base, d.MinLength)
	}
	if open {
		r.found(checkPasswordRules, severity, object, "Accounts are never locked after wrong passwords", "The rules for the whole domain have no limit for wrong attempts.").About(object+", lockout", r.base)
	}
	r.Notes = append(r.Notes, "Single groups can have password rules of their own. Only admins can read them, so "+checkPasswordRules.ID+" and "+checkReversible.ID+" look at the rules for the whole domain.")
}

func (s *session) quota(r *Report) error {
	var e *ldap.Entry
	const attribute = "ms-DS-MachineAccountQuota"
	if err := s.search(s.base, ldap.ScopeBaseObject, "(objectClass=*)", []string{attribute}, func(found *ldap.Entry) error { e = found; return nil }); err != nil {
		return err
	}
	if e == nil {
		return broken(attribute)
	}
	n, ok, err := number(e, attribute)
	if err != nil {
		return broken(attribute)
	}
	if !ok {
		return errors.New(attribute + " has no value, or the relay's account may not read it. No value can mean that there is no limit")
	}
	if n > 0 {
		object := "domain " + checks.Name(firstName(s.base))
		r.found(checkQuota, checkQuota.Severity, object, fmt.Sprintf("Every account may add up to %d computers to the domain", n), fmt.Sprintf("%s is %d. Whether the policy \"Add workstations to domain\" allows it only to some people, the relay can't see.", attribute, n)).About(object, r.base, n)
	}
	return nil
}

func (s *session) recycleBin(r *Report) error {
	configuration := s.root.GetEqualFoldAttributeValue("configurationNamingContext")
	if configuration == "" {
		return broken("configurationNamingContext")
	}
	var e *ldap.Entry
	err := s.search("CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,"+configuration, ldap.ScopeBaseObject, "(objectClass=*)",
		[]string{"msDS-EnabledFeatureBL"}, func(found *ldap.Entry) error { e = found; return nil })
	if err != nil {
		return err
	}
	if e == nil { // also when the account may not see it
		return broken("objectClass")
	}
	if e.GetEqualFoldAttributeValue("msDS-EnabledFeatureBL") == "" { // the places where it is on
		object := "domain " + checks.Name(firstName(s.base))
		r.found(checkRecycleBin, checkRecycleBin.Severity, object, "The recycle bin of Active Directory is off", "Deleted users and groups come back only from a backup.").About(object, r.base)
	}
	return nil
}

// circles finds groups that contain each other, also over several steps.
func (s *session) circles(r *Report) error {
	all, nested := map[string]*nestedGroup{}, false
	var order []string
	err := s.search(s.base, ldap.ScopeWholeSubtree, "(objectCategory=group)", []string{"sAMAccountName", "objectSid", "memberOf"}, func(e *ldap.Entry) error {
		g := &nestedGroup{name: e.GetEqualFoldAttributeValue("sAMAccountName")}
		if g.name == "" {
			g.name = firstName(e.DN)
		}
		sid := e.GetEqualFoldRawAttributeValue("objectSid")
		g.id = hex.EncodeToString(sid)
		if len(sid) == 28 || len(sid) == 16 {
			rid := binary.LittleEndian.Uint32(sid[len(sid)-4:])
			for _, a := range adminGroups {
				g.admin = g.admin || a.rid == rid && a.builtin == (len(sid) == 16)
			}
		}
		for _, a := range e.Attributes {
			name, _, part := strings.Cut(strings.ToLower(a.Name), ";range=")
			if part {
				return broken("memberOf") // only a part of a very long list
			}
			if name == "memberof" {
				for _, dn := range a.Values {
					g.in = append(g.in, strings.ToLower(dn))
				}
			}
		}
		nested = nested || len(g.in) > 0
		all[strings.ToLower(e.DN)] = g
		order = append(order, strings.ToLower(e.DN))
		return nil
	})
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return broken("objectCategory")
	}
	if !nested { // in every domain, Domain Admins is in Administrators
		return errors.New("the relay's account can't see which groups are in others (memberOf)")
	}
	found, err := inCircles(s.ctx, all, order)
	if err != nil {
		return err
	}
	for _, circle := range found {
		var names []string
		severity := checkCircle.Severity
		for _, m := range circle {
			names = append(names, m.name)
			if m.admin {
				severity = checks.Medium
			}
		}
		sortShown(s.ctx, names, itself, nil)
		list := strings.Join(checks.Names(names[:min(len(names), 20)]), ", ")
		if len(names) > 20 {
			list += fmt.Sprintf(" and %d more", len(names)-20)
		}
		f := r.found(checkCircle, severity, "group "+checks.Name(names[0]), fmt.Sprintf("%d groups contain each other", len(names)), "Directly or through each other: "+list+".")
		for _, m := range circle {
			f.About("group "+checks.Name(m.name), m.id)
		}
	}
	return nil
}

// nestedGroup is a group with the groups it is in.
type nestedGroup struct {
	name, id      string
	admin         bool
	in            []string
	number, reach int // for inCircles, 0: not seen yet
	waiting       bool
}

// inCircles is Tarjan's search for everything that reaches itself, each circle once. order holds the names of all.
func inCircles(ctx context.Context, all map[string]*nestedGroup, order []string) (circles [][]*nestedGroup, err error) {
	count := 0
	var stack []*nestedGroup
	var visit func(*nestedGroup)
	visit = func(g *nestedGroup) {
		if ctx.Err() != nil {
			return
		}
		count++
		g.number, g.reach, g.waiting = count, count, true
		stack = append(stack, g)
		for _, dn := range g.in {
			next := all[dn]
			switch {
			case next == nil: // in another domain
			case next.number == 0:
				visit(next)
				g.reach = min(g.reach, next.reach)
			case next.waiting:
				g.reach = min(g.reach, next.number)
			}
		}
		if ctx.Err() != nil || g.reach != g.number {
			return
		}
		at := len(stack) - 1 // from the end, because a long row of groups can stand before it
		for stack[at] != g {
			at--
		}
		circle := slices.Clone(stack[at:])
		stack = stack[:at]
		for _, m := range circle {
			m.waiting = false
		}
		if len(circle) > 1 {
			circles = append(circles, circle)
		}
	}
	for _, dn := range order {
		if all[dn].number == 0 {
			visit(all[dn])
		}
	}
	return circles, ctx.Err()
}
