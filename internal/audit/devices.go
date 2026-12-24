package audit

import (
	"fmt"
	"slices"
)

// deviceWords says which devices an AI client could read before a change and which it may read now. Nil means every
// device. A record has room for a few names only, so what was added and what was removed come before the whole list:
// two different choices with the same beginning must not look alike.
func deviceWords(before, after []string) (from, to string) {
	count := func(devices []string) string {
		if len(devices) == 1 {
			return "1 device"
		}
		return fmt.Sprintf("%d devices", len(devices))
	}
	all := func(words string, devices []string) string {
		const between = ": "
		if list := namesIn(devices, maxText-len(words)-len(between)); list != "" {
			return words + between + list
		}
		return words
	}
	from, to = "Every device", "Every device"
	if before != nil {
		from = all(count(before), before)
	}
	if after == nil {
		return from, to
	}
	to = count(after)
	if before == nil {
		return from, all(to, after)
	}

	const add, and, remove, end = " (added: ", "; ", "removed: ", ")"
	added, removed := without(after, before), without(before, after)
	room := maxText - len(to+add+and+remove+end)
	// Half of the room for each, and what one of them leaves is for the other.
	a, r := namesIn(added, room), namesIn(removed, room)
	if n, m := len([]rune(a)), len([]rune(r)); n+m > room {
		a, r = namesIn(added, max(room/2, room-m)), namesIn(removed, max(room/2, room-n))
	}
	switch {
	case a != "" && r != "":
		to += add + a + and + remove + r + end
	case a != "":
		to += add + a + end
	case r != "":
		to += " (" + remove + r + end
	}
	return from, all(to, after)
}

// without returns the names that are not in others.
func without(names, others []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(others, n) })
}

// namesIn joins as many names as fit into room characters, and says how many more there are. Secrets are hidden in
// each name by itself, so that one name can't take the others along.
func namesIn(names []string, room int) string {
	const longest = 100 // of one name
	best, list := "", ""
	for i, name := range names {
		name = hideSecrets(name)
		if r := []rune(name); len(r) > longest {
			name = string(r[:longest]) + "…"
		}
		if i > 0 {
			list += ", "
		}
		list += name
		words := list
		if more := len(names) - i - 1; more > 0 {
			words += fmt.Sprintf(" and %d more", more)
		}
		if len([]rune(words)) <= room {
			best = words
		} else if len([]rune(list)) > room {
			break
		}
	}
	return best
}
