package client

import (
	"reflect"
	"testing"

	"github.com/cdmckay/credlock/internal/proto"
)

func TestParseMirrorTakesAMachineFlagsAndReferences(t *testing.T) {
	t.Setenv("CREDLOCK_ACCOUNT", "")
	t.Setenv("OP_ACCOUNT", "")
	got, err := ParseMirror([]string{"papaya", "--account", "my", "op://Private/GitHub/token", "--reason=away for the week", "op://Private/npm/credential"})
	if err != nil {
		t.Fatal(err)
	}
	want := MirrorArgs{Host: "papaya", Account: "my", Reason: "away for the week", Secrets: []proto.Secret{
		{Name: "GitHub", Ref: "op://Private/GitHub/token"},
		{Name: "npm", Ref: "op://Private/npm/credential"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestParseMirrorWithNothingCopiesAgain(t *testing.T) {
	if got, err := ParseMirror(nil); err != nil || got.Host != "" || len(got.Secrets) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestParseMirrorRefusesHalfACommand(t *testing.T) {
	for _, args := range [][]string{{"papaya"}, {"--account", "my"}, {"papaya", "--ttl", "1h", "op://v/i/f"}, {"papaya", "--reason"}} {
		if _, err := ParseMirror(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}

func TestCopyingAgainAsksOncePerMachineUserAndAccount(t *testing.T) {
	h := &proto.HubInfo{Mirrors: []proto.MirrorInfo{
		{Host: "papaya", User: "me", Account: "A1", Ref: "op://v/GitHub/token", Lost: true},
		{Host: "papaya", User: "me", Account: "A1", Ref: "op://v/npm/credential", Lost: true},
		{Host: "papaya", User: "me", Account: "A2", Ref: "op://v/AWS/key", Lost: true},
		{Host: "banana", User: "me", Account: "A1", Ref: "op://v/GitHub/token", Lost: true},
		{Host: "banana", User: "me", Account: "A1", Ref: "op://v/kept/f"}, // readable: not asked again
	}}
	reqs := MirrorAgainRequests(h, map[string]string{"A1": "Personal"}, []string{"credlock", "hub", "mirror"}, "/work")
	var got []string
	for _, r := range reqs {
		got = append(got, r.Host+" "+r.Account+" "+r.AccountLabel)
		for _, s := range r.Secrets {
			got = append(got, "  "+s.Name+" "+s.Ref)
		}
		if r.Op != proto.OpHub || r.Hub != proto.HubMirror || r.Reason == "" || r.Cwd != "/work" {
			t.Errorf("request %+v", r)
		}
	}
	want := []string{
		"me@papaya A1 Personal", "  GitHub op://v/GitHub/token", "  npm op://v/npm/credential",
		"me@papaya A2 ", "  AWS op://v/AWS/key",
		"me@banana A1 Personal", "  GitHub op://v/GitHub/token",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}
