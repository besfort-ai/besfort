package audit_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
)

func TestOnlyDescribedArgumentsAreKept(t *testing.T) {
	const description = `{"type":"object","properties":{
		"limit":{"type":"integer"},
		"unlock":{"type":"string","writeOnly":true},
		"filter":{"type":"object","properties":{"name":{"type":"string"},"code":{"type":"string","writeOnly":true}}},
		"names":{"type":["null","array"],"items":{"type":"string"}},
		"anything":{},
		"either":{"type":["object","string"],"properties":{"code":{"type":"string","writeOnly":true}}},
		"free":{"type":["object","string"],"additionalProperties":{"type":"string","writeOnly":true}},
		"list":{"type":["array","string"]},
		"fields":{"type":"string","properties":{"code":{"type":"string","writeOnly":true}}},
		"several":{"type":["array","string"],"items":{"type":"string","writeOnly":true}},
		"wrong":{"type":"string","items":{"type":"string"}},
		"elsewhere":{"type":"string","$ref":"#/$defs/code"},
		"together":{"type":"object","properties":{"code":{"type":"string"}},"allOf":[{"properties":{"code":{"writeOnly":true}}}]},
		"first":{"type":"array","prefixItems":[{"writeOnly":true}],"items":{"type":"string"}}},
		"$defs":{"code":{"writeOnly":true}}}`
	for args, want := range map[string]string{
		`{"limit":50,"names":["a","b"]}`:                       `{"limit":50,"names":["a","b"]}`,
		`{"limit":12345678901234567890}`:                       `{"limit":12345678901234567890}`,
		`{"unlock":"canary","limit":1}`:                        `{"limit":1,"unlock":"[removed: secret]"}`,
		`{"unlock":{"a":["canary"]}}`:                          `{"unlock":"[removed: secret]"}`,
		`{"filter":{"name":"x","code":"canary","z":"canary"}}`: `{"filter":{"[not stored]":"1 parameter that the tool does not describe","code":"[removed: secret]","name":"x"}}`,
		`{"canary":"canary","limit":{"canary":1}}`:             `{"[not stored]":"1 parameter that the tool does not describe","limit":"[not stored: not what the tool describes]"}`,
		`{"anything":"canary"}`:                                `{"anything":"[not stored: not what the tool describes]"}`,
		`{"limit":["canary"]}`:                                 `{"limit":"[not stored: not what the tool describes]"}`,
		`{"anything":123456}`:                                  `{"anything":"[not stored: not what the tool describes]"}`,
		`{"limit":1.5}`:                                        `{"limit":"[not stored: not what the tool describes]"}`,
		`{"either":"{\"code\":\"canary\"}"}`:                   `{"either":"[not stored: not what the tool describes]"}`,
		`{"free":"{\"zz\":\"canary\"}"}`:                       `{"free":"[not stored: not what the tool describes]"}`,
		`{"list":"[\"canary\"]"}`:                              `{"list":"[not stored: not what the tool describes]"}`,
		`{"fields":"{\"code\":\"canary\"}"}`:                   `{"fields":"[not stored: not what the tool describes]"}`,
		`{"several":"canary"}`:                                 `{"several":"[not stored: not what the tool describes]"}`,
		`{"wrong":"canary"}`:                                   `{"wrong":"[not stored: not what the tool describes]"}`,
		`{"wrong":["canary"]}`:                                 `{"wrong":"[not stored: not what the tool describes]"}`,
		// The mark stands somewhere else.
		`{"elsewhere":"canary"}`:         `{"elsewhere":"[not stored: Besfort does not understand how the tool describes it]"}`,
		`{"together":{"code":"canary"}}`: `{"together":"[not stored: Besfort does not understand how the tool describes it]"}`,
		`{"first":["canary"]}`:           `{"first":"[not stored: Besfort does not understand how the tool describes it]"}`,
		// The AI client sent a text or a list where an object belongs, or the other way round.
		`"{\"unlock\":\"canary\"}"`:             `"[not stored: not what the tool describes]"`,
		`[{"unlock":"canary"}]`:                 `"[not stored: not what the tool describes]"`,
		`{"filter":"{\"code\":\"canary\"}"}`:    `{"filter":"[not stored: not what the tool describes]"}`,
		`{"names":"canary"}`:                    `{"names":"[not stored: not what the tool describes]"}`,
		`{"names":[{"a":"canary"},["canary"]]}`: `{"names":["[not stored: not what the tool describes]","[not stored: not what the tool describes]"]}`,
		`{"names":null,"limit":true}`:           `{"limit":"[not stored: not what the tool describes]","names":null}`,
	} {
		if got := string(audit.KnownArgs(json.RawMessage(description), json.RawMessage(args))); got != want {
			t.Errorf("%s\n is %s\nwant %s", args, got, want)
		}
	}
	for _, unusable := range []string{``, `null`, `true`, `[]`, `{"properties":[]}`, `{`, `{"type":"object","properties":{"a":{"type":"string"}},"allOf":[{"properties":{"a":{"writeOnly":true}}}]}`} {
		if got := string(audit.KnownArgs(json.RawMessage(unusable), json.RawMessage(`{"a":"canary"}`))); strings.Contains(got, "canary") {
			t.Errorf("description %q: %s", unusable, got)
		}
	}
}
