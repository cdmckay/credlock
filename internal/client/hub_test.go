package client

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cdmckay/credlock/internal/proto"
)

func TestParseMirrorTakesFlagsAndReferences(t *testing.T) {
	t.Setenv("CREDLOCK_ACCOUNT", "")
	t.Setenv("OP_ACCOUNT", "")
	got, err := ParseMirror([]string{"--account", "my", "op://Private/GitHub/token", "--reason=away for the week", "op://Private/npm/credential"})
	if err != nil {
		t.Fatal(err)
	}
	want := MirrorArgs{Account: "my", Reason: "away for the week", Secrets: []proto.Secret{
		{Name: "GitHub", Ref: "op://Private/GitHub/token"},
		{Name: "npm", Ref: "op://Private/npm/credential"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestParseMirrorWithNothingCopiesAgain(t *testing.T) {
	if got, err := ParseMirror(nil); err != nil || len(got.Secrets) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestParseMirrorRefusesHalfACommand(t *testing.T) {
	for _, args := range [][]string{{"--account", "my"}, {"--ttl", "1h", "op://v/i/f"}, {"--reason"}} {
		if _, err := ParseMirror(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}

// The copies are for every paired machine: a machine's name, as the first
// version of the command took, is refused rather than read as a reference.
func TestParseMirrorRefusesAMachineName(t *testing.T) {
	if _, err := ParseMirror([]string{"papaya", "op://v/i/f"}); err == nil || !strings.Contains(err.Error(), "takes no machine name") {
		t.Fatalf("got %v", err)
	}
}

func TestCopyingAgainAsksOncePerAccount(t *testing.T) {
	h := &proto.HubInfo{Mirrors: []proto.MirrorInfo{
		{Account: "A1", Ref: "op://v/GitHub/token", Lost: true},
		{Account: "A1", Ref: "op://v/npm/credential", Lost: true},
		{Account: "A2", Ref: "op://v/AWS/key", Lost: true},
		{Account: "A1", Ref: "op://v/kept/f"}, // readable: not asked again
	}}
	reqs := MirrorAgainRequests(h, map[string]string{"A1": "Personal"}, []string{"credlock", "hub", "mirror"}, "/work")
	var got []string
	for _, r := range reqs {
		got = append(got, r.Account+" "+r.AccountLabel)
		for _, s := range r.Secrets {
			got = append(got, "  "+s.Name+" "+s.Ref)
		}
		if r.Op != proto.OpHub || r.Hub != proto.HubMirror || r.Host != "" || r.Reason == "" || r.Cwd != "/work" {
			t.Errorf("request %+v", r)
		}
	}
	want := []string{
		"A1 Personal", "  GitHub op://v/GitHub/token", "  npm op://v/npm/credential",
		"A2 ", "  AWS op://v/AWS/key",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}
