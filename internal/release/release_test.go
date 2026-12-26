package release

import "testing"

func TestDescribe(t *testing.T) {
	const at = "https://github.com/besfort-ai/besfort"
	for _, c := range []struct{ line, commit, text, url string }{
		{"v0.1.0 2026-12-27\n", "1a2b3c4d5e6f", "v0.1.0, 27 Dec 2026", at + "/releases/tag/v0.1.0"},
		{"v10.20.30 2027-01-03\n", "dev", "v10.20.30, 3 Jan 2027", at + "/releases/tag/v10.20.30"},
		{"after v0.1.0\n", "1a2b3c4d5e6f", "after v0.1.0, commit 1a2b3c4d5e6f", at + "/commit/1a2b3c4d5e6f"},
		{"before v0.1.0\n", "1a2b3c4d5e6f+0a0b0c0d0e0f", "before v0.1.0, commit 1a2b3c4d5e6f", at + "/commit/1a2b3c4d5e6f"},
		{"after v0.1.0\n", "dev", "after v0.1.0", ""},
		{"after v0.1.0\n", "", "after v0.1.0", ""},
	} {
		if v, err := describe(c.line, c.commit); err != nil || v.Text != c.text || v.URL != c.url {
			t.Errorf("%q, %q = %+v, %v", c.line, c.commit, v, err)
		}
	}
	for _, line := range []string{"", "\n", "v0.1.0\n", "v0.1.0 2026-13-27\n", "v0.1 2026-12-27\n", "after v0.1.0", "since v0.1.0\n",
		"after v0.1.0\nv0.2.0 2027-01-03\n", "0.1.0 2026-12-27\n", " after v0.1.0\n"} {
		if v, err := describe(line, "1a2b3c4d5e6f"); err == nil {
			t.Errorf("%q = %+v, want an error", line, v)
		}
	}
}

func TestWrittenLine(t *testing.T) {
	if v, err := Of("1a2b3c4d5e6f"); err != nil || v.URL == "" {
		t.Errorf("the file VERSION: %+v, %v", v, err)
	}
}
