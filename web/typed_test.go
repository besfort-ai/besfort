package web

import (
	"os/exec"
	"strings"
	"testing"
)

// What somebody typed comes back after the sign-in and with "Go back", and nobody else gets it.
func TestWhatWasTypedComesBack(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), node(t), "typed_test.mjs")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	const untouched = `"laptop from the new page "`
	want := `{"comesBack":["typed from the new page ",true,true,false,true,0],"choices":"all:false some:true fw1:false fw2:true",` +
		`"goesBack":["typed from the new page ",true],"wasSaved":[` + untouched + `,0],"somebodyElse":[` + untouched + `,true,false,0],` +
		`"anotherForm":[` + untouched + `,true,0],"aPart":[false,["laptop from the page ",false,true,true,0],true,false,0],"aButton":[false,["",false,true,true,0],true,false,0],"aFilter":0,"keptAnyway":false,"theLink":[[true,true],[false,false]]}`
	if got := strings.TrimSpace(string(out)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
