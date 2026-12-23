package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
)

// understood are the words of a description (JSON Schema) that known goes by, and those that
// cannot make a value secret. Any other word can, like "$ref" and "allOf", which lead to a mark
// somewhere else. So nothing is kept where one stands.
var understood = strings.Fields(`type properties items writeOnly
	$schema $id $comment $defs definitions title description default examples deprecated readOnly
	required additionalProperties minProperties maxProperties enum const minLength maxLength pattern
	minimum maximum exclusiveMinimum exclusiveMaximum multipleOf minItems maxItems uniqueItems`)

// KnownArgs keeps the arguments that the tool describes and doesn't mark as secret, so a
// record holds nothing that nobody has thought about. description is the JSON Schema of the
// arguments. Without a usable one, no argument is known. Use it before Append, which looks for
// secrets by name and form as well.
func KnownArgs(description, args json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(args)) == 0 {
		return nil
	}
	var s any
	if json.Unmarshal(description, &s) != nil {
		s = nil
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil || dec.More() {
		return args // Append says that it is not valid
	}
	b, err := json.Marshal(known(s, tree))
	if err != nil {
		return args
	}
	return b
}

// DeviceIn returns the device that a call names in its arguments, without secrets. The AI client
// writes this text, so anything can stand there.
func DeviceIn(args json.RawMessage) string {
	var known struct {
		Device string `json:"device"`
	}
	if json.Unmarshal(args, &known) != nil {
		return ""
	}
	return hideSecrets(known.Device)
}

// known keeps what is of a type that the description names. An AI client can also send a text
// where an object belongs, and then nobody knows what is in it.
func known(description, v any) any {
	s, _ := description.(map[string]any)
	if mark, ok := s["writeOnly"]; ok && mark != false {
		return removed
	}
	for word := range s {
		if !slices.Contains(understood, word) {
			return "[not stored: Besfort does not understand how the tool describes it]"
		}
	}
	types, _ := s["type"].([]any)
	if one, ok := s["type"].(string); ok {
		types = []any{one}
	}
	is := func(name string) bool { return slices.Contains(types, any(name)) }
	switch t := v.(type) {
	case nil:
		return nil
	case map[string]any:
		if len(types) > 0 && !is("object") {
			break
		}
		properties, _ := s["properties"].(map[string]any)
		out := map[string]any{}
		unknown := 0
		for _, k := range slices.Sorted(maps.Keys(t)) {
			if p, ok := properties[k]; ok {
				out[k] = known(p, t[k])
			} else {
				unknown++ // not its name either, because that can be anything too
			}
		}
		if unknown > 0 {
			out["[not stored]"] = fmt.Sprintf("%d arguments that the tool does not describe", unknown)
		}
		return out
	case []any:
		if s["items"] == nil || len(types) > 0 && !is("array") {
			break
		}
		for i, child := range t {
			t[i] = known(s["items"], child)
		}
		return t
	case string:
		// A text can stand for an object or a list with a secret in it, when the tool also takes those.
		if is("string") && !is("object") && !is("array") && s["properties"] == nil && s["items"] == nil {
			return t
		}
	case json.Number:
		if f, err := t.Float64(); is("number") || is("integer") && err == nil && f == math.Trunc(f) {
			return t
		}
	case bool:
		if is("boolean") {
			return t
		}
	}
	return "[not stored: not what the tool describes]"
}
