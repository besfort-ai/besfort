// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/change"
	"github.com/besfort-ai/relay/internal/rules"
)

// Way is one of the relay's own connections. Through says whether it gets through with these rules and aliases, in the words of
// OPNsense and in their order.
type Way struct {
	From, To netip.Addr
	Port     int
	Through  func(ctx context.Context, rules, aliases []map[string]any) rules.Answer
}

var errLoses = errors.New("after this change, the relay might not reach the firewall or its Besfort server any more. So it can only be done on the device")

// lists are what the ways depend on.
type lists struct{ rules, aliases []row }

// keepsWay refuses steps that take the relay a way that it has now. told is true when that is sure for all of its ways. Then
// a rule may also be about a port that the relay uses itself.
func keepsWay(ctx context.Context, ways []Way, now lists, steps []change.Step) (told bool, err error) {
	if len(ways) == 0 {
		return false, nil
	}
	next := now
	for _, s := range steps {
		if next, err = next.after(s); err != nil {
			return false, nil //nolint:nilerr // nobody can tell, and then the ports decide
		}
	}
	for _, w := range ways {
		if w.Through(ctx, now.rules, now.aliases) != rules.Yes {
			return false, ctx.Err()
		}
	}
	for _, w := range ways {
		if w.Through(ctx, next.rules, next.aliases) != rules.Yes {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			return false, errLoses
		}
	}
	return !now.unclear(ctx) && !next.unclear(ctx), nil // a step can bring such an alias into a rule
}

var errUnsure = errors.New("nobody can tell what the list would be")

// newRule is the ID of a rule that isn't there yet.
const newRule = "00000000-0000-4000-8000-000000000000"

// after are the lists as they would be after this step.
func (n lists) after(s change.Step) (lists, error) {
	if s.Object == aliasObject {
		return n.afterAlias(s)
	}
	list := slices.Clone(n.rules)
	shown := map[string]string{} // the names of interfaces as people see them
	var things []change.Thing
	for _, r := range n.rules {
		if one, ok := r["interface"].(string); ok && ours(r) && one != "" && !strings.Contains(one, ",") {
			shown[one], _ = r["%interface"].(string)
		}
		if ours(r) {
			things = append(things, change.Thing{Fields: r})
		}
	}
	var now row
	i := slices.IndexFunc(list, func(r row) bool { return s.ID != "" && is(r, "uuid", s.ID) })
	if s.Action != change.Add {
		if i < 0 {
			return n, errUnsure
		}
		now = list[i]
	}
	if s.Action == change.Delete {
		return lists{slices.Delete(list, i, i+1), n.aliases}, nil
	}
	r := maps.Clone(now)
	if s.Action != change.Move {
		fields, err := written(s, now, fieldsOf(n.rules))
		if err != nil {
			return n, err
		}
		if r == nil {
			r = row{"legacy": false, "is_automatic": false}
		}
		maps.Copy(r, fields)
		var names []string
		for one := range strings.SplitSeq(fmt.Sprint(r["interface"]), ",") {
			if one != "" && shown[one] == "" {
				return n, errUnsure
			}
			names = append(names, shown[one])
		}
		r["%interface"] = strings.Join(names, ",")
	}
	group := groupOf(fmt.Sprint(r["interface"]), things)
	switch {
	case s.Action == change.Edit && !is(now, "interface", fmt.Sprint(r["interface"])):
		return n, errUnsure // it can get another place
	case s.Action == change.Edit:
		list[i] = r
		return lists{list, n.aliases}, nil
	case s.Action == change.Move:
		group = fmt.Sprint(now["prio_group"])
		list = slices.Delete(list, i, i+1)
	default:
		r["uuid"], r["prio_group"], r["sort_order"] = newRule, group, group+".0000000"
	}
	at := slices.IndexFunc(list, func(o row) bool { return s.Next != "" && is(o, "uuid", s.Next) })
	if s.Next == "" || at >= 0 && !is(list[at], "prio_group", group) { // the end of its group, before the rules in the old form
		if at = slices.IndexFunc(list, func(o row) bool { return fmt.Sprint(o["sort_order"]) >= group+".1" }); at < 0 {
			at = len(list)
		}
	}
	if at < 0 {
		return n, errUnsure
	}
	return lists{slices.Insert(list, at, r), n.aliases}, nil
}

func (n lists) afterAlias(s change.Step) (lists, error) {
	all, i := slices.Clone(n.aliases), aliasAt(n.aliases, s.ID)
	if s.Action == change.Add {
		r, _, err := aliasRow(s, nil)
		if err != nil {
			return n, err
		}
		return lists{n.rules, append(all, r)}, nil
	}
	if i < 0 {
		return n, errUnsure
	}
	if s.Action == change.Delete {
		return lists{n.rules, slices.Delete(all, i, i+1)}, nil
	}
	r, _, err := aliasRow(s, all[i])
	all[i] = r
	return lists{n.rules, all}, err
}

// canBlock says whether something that passes now can be blocked when this rule changes like that. nil is no rule.
func canBlock(s change.Step, before, after row) bool {
	does := func(r row) string {
		switch {
		case r == nil || !is(r, "enabled", "1"):
			return "nothing"
		case !is(r, "action", "pass") && !is(r, "action", "block") && !is(r, "action", "reject"):
			return "something else" // such as match, which can end the search for a rule that decides
		case !is(r, "action", "pass"):
			return "blocks"
		case !is(r, "gateway", ""):
			return "leads elsewhere" // away from where the routes lead, and nobody looks at that here
		}
		return "passes"
	}
	was, will := does(before), does(after)
	switch {
	case was == "nothing" && will == "nothing":
		return false
	case was == "something else" || will == "something else" || was == "leads elsewhere" || will == "leads elsewhere" || s.Action == change.Move:
		return true
	case s.Action != change.Edit || !slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field != change.Status && v.Field != change.Logging }):
		return was != will && (was == "passes" || will == "blocks")
	}
	return true
}
