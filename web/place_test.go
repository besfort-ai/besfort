package web

import (
	"os/exec"
	"strings"
	"testing"
)

// A button in a long list loads the page again, and somebody with a keyboard goes on in the same row.
func TestAPageComesBackToTheSameRow(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), node(t), "place_test.mjs")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := `{"same":["c",100,false],"moved":["c",-100,false],"gone":["d",100,false],"theLast":["c",0,false],"theOnly":["h1",0,false],` +
		`"otherPage":[null,0,false],"somebodyElse":[null,0,false],"signedOut":[null,0,false],"notDone":[null,0,false],"ring":[true,false],"ownPage":["b",null],` +
		`"menu":[true,false,true],"longForm":["b","b"],` +
		`"part":[["devices",true,"shown"],["devices",true,"shown"],["devices",true],[],[],[]],` +
		`"row":{"middle":["device-c",true,"shown"],"last":["device-c",true,"shown"],"several":["device-a",true,"shown"],"none":["devices",true,"shown"],` +
		`"button":["device-c",true,"shown"],"onlyTheButton":["device-b",true,"shown"],"scrolledOn":["device-c",true],"stillThere":[]},` +
		`"noPlace":[false,false],"wrong":[true,false]}`
	if got := strings.TrimSpace(string(out)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
