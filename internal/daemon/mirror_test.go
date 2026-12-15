package daemon

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cdmckay/credlock/internal/client"
	"github.com/cdmckay/credlock/internal/mirror"
	"github.com/cdmckay/credlock/internal/proto"
	"github.com/cdmckay/credlock/internal/state"
)

// withMirror gives the hub a mirror whose key is kept in memory, in a state
// folder of the test's own.
func withMirror(t *testing.T, keys *mirror.Memory) func(*Server) {
	t.Setenv("CREDLOCK_STATE", filepath.Join(t.TempDir(), "state"))
	return func(s *Server) { s.Mirror, s.RememberAccounts = &mirror.Store{Keys: keys}, true }
}

// mirrorReq asks the hub, from this Mac, to keep copies for paired machines.
func mirrorReq(secrets ...proto.Secret) proto.Request {
	return proto.Request{Op: proto.OpHub, Hub: proto.HubMirror, Account: "ACMEACCOUNTID",
		Reason: "while I'm away", Command: []string{"credlock", "hub", "mirror"}, Cwd: "/work", Secrets: secrets}
}

// pairedMirror is a hub with papaya's "me" paired, and a mirror.
func pairedMirror(t *testing.T) (*remote, *mirror.Memory, []byte) {
	t.Helper()
	keys := &mirror.Memory{}
	r := newRemote(t, "papaya", true, withMirror(t, keys))
	key := newKey(t)
	r.ask(key, "me", resolveReq("acme", sec("A", "op://v/a/f")))
	return r, keys, key
}

func (r *remote) local(req proto.Request) proto.Response {
	r.t.Helper()
	resp, err := client.CallAt(r.h.sock, req, false)
	if err != nil {
		r.t.Fatal(err)
	}
	return resp
}

// refused sends req from this Mac, expecting a refusal, and gives its text.
func (r *remote) refused(req proto.Request) string {
	r.t.Helper()
	resp, err := client.CallAt(r.h.sock, req, false)
	if err == nil {
		r.t.Fatalf("not refused: %+v", resp)
	}
	return err.Error()
}

func TestAMirroredSecretIsServedWithoutAsking1Password(t *testing.T) {
	r, _, key := pairedMirror(t)
	b := sec("B", "op://v/b/f")
	resp := r.local(mirrorReq(b))
	if resp.Error != "" || resp.Hub == nil || len(resp.Hub.Mirrors) != 1 || resp.Hub.Mirrors[0].Ref != b.Ref {
		t.Fatalf("mirroring: %+v", resp)
	}
	shown := r.h.approver.dialogs()
	if w := shown[len(shown)-1]; !w.Mirror || w.Origin != "" || len(w.Secrets) != 1 {
		t.Fatalf("the mirror's window showed %+v", w)
	}
	fetches := len(r.h.provider.fetches())

	got, _ := r.ask(key, "me", resolveReq("acme", b))
	if got.Values[b.Ref] != "secret:"+b.Ref {
		t.Fatalf("papaya got %+v", got)
	}
	if n := len(r.h.provider.fetches()); n != fetches {
		t.Fatalf("1Password was asked again: %d fetches, not %d", n, fetches)
	}
	shown = r.h.approver.dialogs()
	if w := shown[len(shown)-1]; w.Origin != "papaya" || w.Mirrored != 1 {
		t.Fatalf("papaya's window showed %+v", w)
	}
}

// A copy is for every paired machine, each after its own Allow, but not for
// this Mac, which asks 1Password itself.
func TestAMirrorServesEveryPairedMachineButNotThisMac(t *testing.T) {
	var mu sync.Mutex
	host := "papaya"
	keys := &mirror.Memory{}
	r := newRemote(t, "papaya", true, withMirror(t, keys), func(s *Server) {
		s.Identify = func(net.Addr) (string, error) { mu.Lock(); defer mu.Unlock(); return host, nil }
	})
	r.ask(newKey(t), "me", resolveReq("acme", sec("A", "op://v/a/f")))
	b := sec("B", "op://v/b/f")
	r.local(mirrorReq(b))

	// banana pairs after the copy was made, in its own window, and gets it.
	mu.Lock()
	host = "banana"
	mu.Unlock()
	fetches := len(r.h.provider.fetches())
	if got, _ := r.ask(newKey(t), "you", resolveReq("acme", b)); got.Values[b.Ref] != "secret:"+b.Ref {
		t.Fatalf("banana got %+v", got)
	}
	if n := len(r.h.provider.fetches()); n != fetches {
		t.Fatalf("banana's request went to 1Password: %d fetches", n)
	}
	shown := r.h.approver.dialogs()
	if w := shown[len(shown)-1]; w.Origin != "banana" || w.Mirrored != 1 {
		t.Fatalf("banana's window showed %+v", w)
	}
	if w := shown[len(shown)-2]; w.Pairing == "" {
		t.Fatalf("banana wasn't paired first, in a window of its own: %+v", w)
	}

	// This Mac's own request for the same secret goes to 1Password.
	if resp := r.local(resolveReq("ACMEACCOUNTID", b)); resp.Values[b.Ref] == "" {
		t.Fatalf("this Mac: %+v", resp)
	}
	if n := len(r.h.provider.fetches()); n != fetches+1 {
		t.Fatalf("this Mac was served the copy: %d fetches", n)
	}
	if w := r.h.approver.dialogs(); w[len(w)-1].Mirrored != 0 {
		t.Fatalf("this Mac's window counted the copy: %+v", w[len(w)-1])
	}
}

// rotating answers each reference with its current version.
type rotating struct {
	mu      sync.Mutex
	version string
}

func (p *rotating) ResolveAll(_ context.Context, _ string, refs []string) (map[string]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]string{}
	for _, r := range refs {
		out[r] = p.version + ":" + r
	}
	return out, nil
}

func (p *rotating) Search(context.Context, string, string) (proto.Found, error) {
	return proto.Found{}, errors.New("no search")
}

func (p *rotating) set(v string) { p.mu.Lock(); p.version = v; p.mu.Unlock() }

func TestACopyIsRefreshedWhenItsSecretIsReadAnyway(t *testing.T) {
	p := &rotating{version: "old"}
	keys := &mirror.Memory{}
	r := newRemote(t, "papaya", true, withMirror(t, keys), func(s *Server) { s.Provider = p })
	key := newKey(t)
	b := sec("B", "op://v/b/f")
	r.ask(key, "me", resolveReq("acme", sec("A", "op://v/a/f")))
	r.local(mirrorReq(b))
	// The secret rotates, and this Mac reads it.
	p.set("new")
	r.local(resolveReq("ACMEACCOUNTID", b))
	if got, _ := r.ask(key, "me", resolveReq("acme", b)); got.Values[b.Ref] != "new:"+b.Ref {
		t.Fatalf("papaya got the stale copy: %+v", got)
	}
}

// status is `credlock hub status`.
func (r *remote) status() *proto.HubInfo {
	r.t.Helper()
	return r.local(proto.Request{Op: proto.OpHub, Hub: proto.HubStatus}).Hub
}

// lost lists the references status shows as lost.
func lost(h *proto.HubInfo) []string {
	var refs []string
	for _, m := range h.Mirrors {
		if m.Lost {
			refs = append(refs, m.Ref)
		}
	}
	return refs
}

func TestAfterAnUpgradeRequestsGoTo1PasswordAndTheMenuBarSaysWhy(t *testing.T) {
	r, keys, key := pairedMirror(t)
	b := sec("B", "op://v/b/f")
	r.local(mirrorReq(b))
	keys.OtherBuild = true // the key is the build before's
	r.h.server.checkMirror()
	alerts := r.alerts()
	if len(alerts) != 1 || !strings.Contains(alerts[0], "another build of credlock") || !strings.Contains(alerts[0], "credlock hub mirror") {
		t.Fatalf("alerts at start: %q", alerts)
	}

	fetches := len(r.h.provider.fetches())
	if got, _ := r.ask(key, "me", resolveReq("acme", b)); got.Values[b.Ref] == "" {
		t.Fatalf("papaya got %+v", got)
	}
	if n := len(r.h.provider.fetches()); n != fetches+1 {
		t.Fatalf("not asked of 1Password: %d fetches", n)
	}
	if w := r.h.approver.dialogs(); w[len(w)-1].Mirrored != 0 {
		t.Fatalf("papaya's window counted a copy that can't be read: %+v", w[len(w)-1])
	}
	if n := len(r.alerts()); n != 1 {
		t.Fatalf("said again: %q", r.alerts())
	}
	// Reading the secret anyway doesn't bring the copy back: that takes the
	// mirror's own window.
	if !keys.OtherBuild {
		t.Fatal("a read from 1Password replaced the mirror's key")
	}
	if h := r.status(); !slices.Equal(lost(h), []string{b.Ref}) || !strings.Contains(h.MirrorTrouble, "credlock hub mirror") {
		t.Fatalf("status: %+v", h)
	}
}

func TestMirroringAfterAnUpgradeStartsANewMirrorKeepingTheList(t *testing.T) {
	r, keys, key := pairedMirror(t)
	b, c := sec("B", "op://v/b/f"), sec("C", "op://v/c/f")
	r.local(mirrorReq(b, c))
	old := keys.Key.Secret
	keys.OtherBuild = true

	resp := r.local(mirrorReq(c))
	if resp.Error != "" || !slices.Equal(lost(resp.Hub), []string{b.Ref}) || !strings.Contains(resp.Hub.MirrorNote, "1 copy in the mirror can't be read") {
		t.Fatalf("mirroring after an upgrade: %+v", resp)
	}
	if keys.OtherBuild || keys.Key.Secret == old {
		t.Fatal("the mirror wasn't given a new key")
	}
	// The new copy is served; the lost one goes to 1Password.
	fetches := len(r.h.provider.fetches())
	r.ask(key, "me", resolveReq("acme", c))
	if n := len(r.h.provider.fetches()); n != fetches {
		t.Fatalf("the new copy wasn't served: %d fetches", n)
	}
	r.ask(key, "me", resolveReq("acme", b))
	if n := len(r.h.provider.fetches()); n != fetches+1 {
		t.Fatalf("the lost copy was served: %d fetches", n)
	}
}

// `credlock hub mirror` on its own sends one request for each account with
// lost copies, each with its own window.
func TestTheBareMirrorCommandCopiesEverythingAgain(t *testing.T) {
	r, keys, key := pairedMirror(t)
	b, c, d := sec("B", "op://v/b/f"), sec("C", "op://v/c/f"), sec("D", "op://v/d/f")
	r.local(mirrorReq(b, c))
	other := mirrorReq(d)
	other.Account = "OTHERACCOUNTID"
	r.local(other)
	keys.OtherBuild = true

	reqs := client.MirrorAgainRequests(r.status(), nil, []string{"credlock", "hub", "mirror"}, "/work")
	if len(reqs) != 2 {
		t.Fatalf("requests: %+v", reqs)
	}
	windows := len(r.h.approver.dialogs())
	for _, req := range reqs {
		if resp := r.local(req); resp.Error != "" {
			t.Fatalf("%s: %+v", req.Account, resp)
		}
	}
	shown := r.h.approver.dialogs()[windows:]
	if len(shown) != 2 || !shown[0].Mirror || len(shown[0].Secrets) != 2 || !shown[1].Mirror || len(shown[1].Secrets) != 1 {
		t.Fatalf("windows: %+v", shown)
	}
	h := r.status()
	if len(lost(h)) != 0 || len(h.Mirrors) != 3 || h.MirrorTrouble != "" {
		t.Fatalf("after copying again: %+v", h)
	}
	fetches := len(r.h.provider.fetches())
	r.ask(key, "me", resolveReq("acme", b, c))
	if n := len(r.h.provider.fetches()); n != fetches {
		t.Fatalf("not served from the mirror: %d fetches", n)
	}
	if reqs := client.MirrorAgainRequests(h, nil, nil, ""); len(reqs) != 0 {
		t.Fatalf("still to copy: %+v", reqs)
	}
}

func TestAMirrorWhoseKeyIsGoneIsStartedAgainAndSaysWhatIsLost(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	r.local(mirrorReq(sec("B", "op://v/b/f")))
	_ = keys.Delete() // something deleted the key
	resp := r.local(mirrorReq(sec("C", "op://v/c/f")))
	if resp.Error != "" || len(resp.Hub.Mirrors) != 2 || !slices.Equal(lost(resp.Hub), []string{"op://v/b/f"}) || !strings.Contains(resp.Hub.MirrorNote, "credlock hub mirror") {
		t.Fatalf("got %+v", resp.Hub)
	}
}

func TestALostMirrorCanStillBeCutDown(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	b, c := sec("B", "op://v/b/f"), sec("C", "op://v/c/f")
	r.local(mirrorReq(b, c))
	keys.OtherBuild = true
	resp := r.local(unmirror(b.Ref))
	if resp.Error != "" || !slices.Equal(lost(resp.Hub), []string{c.Ref}) || len(resp.Hub.Mirrors) != 1 {
		t.Fatalf("unmirror one: %+v", resp)
	}
	resp = r.local(unmirror())
	if resp.Error != "" || len(resp.Hub.Mirrors) != 0 || keys.Key != nil {
		t.Fatalf("unmirror all: %+v, key %v", resp.Hub, keys.Key)
	}
}

// unmirror is `credlock hub unmirror [REF...]`.
func unmirror(refs ...string) proto.Request {
	req := proto.Request{Op: proto.OpHub, Hub: proto.HubUnmirror}
	for _, ref := range refs {
		req.Secrets = append(req.Secrets, proto.Secret{Ref: ref})
	}
	return req
}

func TestALockedKeychainLeavesTheMirrorAlone(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	b := sec("B", "op://v/b/f")
	r.local(mirrorReq(b))
	keys.Locked = true
	windows, fetches := len(r.h.approver.dialogs()), len(r.h.provider.fetches())
	if err := r.refused(mirrorReq(sec("C", "op://v/c/f"))); !strings.Contains(err, "locked") {
		t.Fatalf("mirroring: %s", err)
	}
	if len(r.h.approver.dialogs()) != windows || len(r.h.provider.fetches()) != fetches {
		t.Fatal("a mirror that can't be changed asked for an Allow, or read 1Password")
	}
	keys.Locked = false
	if h := r.status(); len(h.Mirrors) != 1 || len(lost(h)) != 0 {
		t.Fatalf("once unlocked: %+v", h)
	}
	// Locked again later, the menu bar says so again.
	r.h.server.checkMirror()
	keys.Locked = true
	r.h.server.checkMirror()
	r.h.server.checkMirror()
	if alerts := r.alerts(); len(alerts) != 1 || !strings.Contains(alerts[0], "locked") {
		t.Fatalf("alerts: %q", alerts)
	}
}

func TestADeniedMirrorKeepsNothing(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	r.h.approver.setAllow(false)
	fetches := len(r.h.provider.fetches())
	if resp := r.local(mirrorReq(sec("B", "op://v/b/f"))); !resp.Denied {
		t.Fatalf("got %+v", resp)
	}
	if len(r.h.provider.fetches()) != fetches || keys.Key != nil {
		t.Fatal("a denied mirror read from 1Password or made a key")
	}
}

func TestMirroringNeedsHubMode(t *testing.T) {
	r, _, _ := pairedMirror(t)
	r.h.server.mu.Lock()
	r.h.server.hub.Enabled = false
	r.h.server.mu.Unlock()
	if err := r.refused(mirrorReq(sec("C", "op://v/c/f"))); !strings.Contains(err, "hub mode is off") {
		t.Fatalf("hub off: %s", err)
	}
}

func TestUnmirroringAndHubOffDropTheCopiesButForgettingAMachineDoesnt(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	b, c := sec("B", "op://v/b/f"), sec("C", "op://v/c/f")
	r.local(mirrorReq(b, c))

	resp := r.local(unmirror(b.Ref))
	if resp.Error != "" || len(resp.Hub.Mirrors) != 1 || resp.Hub.Mirrors[0].Ref != c.Ref {
		t.Fatalf("unmirror one: %+v", resp)
	}
	if err := r.refused(unmirror(b.Ref)); !strings.Contains(err, "keeps none of") {
		t.Fatalf("unmirror again: %s", err)
	}

	// The copies are for whichever machines are paired, so forgetting one
	// leaves them.
	resp = r.local(proto.Request{Op: proto.OpHub, Hub: proto.HubForget, Host: "papaya"})
	if resp.Error != "" || len(resp.Hub.Mirrors) != 1 {
		t.Fatalf("forget: %+v", resp)
	}

	resp = r.local(unmirror())
	if resp.Error != "" || len(resp.Hub.Mirrors) != 0 || keys.Key != nil {
		t.Fatalf("unmirror all: %+v, key %v", resp.Hub, keys.Key)
	}
	if err := r.refused(unmirror()); !strings.Contains(err, "keeps nothing") {
		t.Fatalf("unmirror all again: %s", err)
	}

	// Mirrored again, then hub mode off deletes the file and its key.
	r.local(mirrorReq(b))
	r.h.server.Tailnet = func() (tailnetState, error) { return tailnetState{}, nil }
	if resp := r.local(proto.Request{Op: proto.OpHub, Hub: proto.HubOff}); resp.Error != "" || len(resp.Hub.Mirrors) != 0 {
		t.Fatalf("off: %+v", resp)
	}
	if keys.Key != nil {
		t.Fatal("hub off left the mirror's key")
	}
}

// With no mirror yet, only the keychain says whether a copy could be kept: a
// locked one refuses before the window, as it does for a mirror there is.
func TestALockedKeychainRefusesTheFirstMirrorBeforeTheWindow(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	keys.Locked = true
	windows, fetches := len(r.h.approver.dialogs()), len(r.h.provider.fetches())
	if err := r.refused(mirrorReq(sec("B", "op://v/b/f"))); !strings.Contains(err, "locked") {
		t.Fatalf("mirroring: %s", err)
	}
	if len(r.h.approver.dialogs()) != windows || len(r.h.provider.fetches()) != fetches {
		t.Fatal("a mirror that can't be kept asked for an Allow, or read 1Password")
	}
}

// Unmirroring with the keychain locked changes nothing and says so, and
// works once it is unlocked.
func TestUnmirroringWithTheKeychainLockedChangesNothing(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	r.local(mirrorReq(sec("B", "op://v/b/f")))
	keys.Locked = true
	if err := r.refused(unmirror()); !strings.Contains(err, "locked") {
		t.Fatalf("unmirror: %s", err)
	}
	keys.Locked = false
	if h := r.status(); len(h.Mirrors) != 1 {
		t.Fatalf("status after a refused unmirror: %+v", h)
	}
	if resp := r.local(unmirror()); resp.Error != "" || keys.Key != nil {
		t.Fatalf("unmirror once unlocked: %+v, key %v", resp, keys.Key)
	}
}

// A keychain that locks partway through a save keeps nothing new, and says
// so: a paired machine's request for it goes to 1Password.
func TestACopyTheKeychainLocksMidSaveIsNotKept(t *testing.T) {
	r, keys, key := pairedMirror(t)
	r.local(mirrorReq(sec("B", "op://v/b/f")))
	keys.LockOnSave = true
	c := sec("C", "op://v/c/f")
	err := r.refused(mirrorReq(c))
	keys.LockOnSave = false
	if !strings.Contains(err, "locked") {
		t.Fatalf("mirroring: %s", err)
	}
	if h := r.status(); len(h.Mirrors) != 1 {
		t.Fatalf("status: %+v", h)
	}
	fetches := len(r.h.provider.fetches())
	if got, _ := r.ask(key, "me", resolveReq("acme", c)); got.Values[c.Ref] != "secret:"+c.Ref {
		t.Fatalf("papaya got %+v", got)
	}
	if len(r.h.provider.fetches()) != fetches+1 {
		t.Fatal("a copy that wasn't kept was served from the mirror")
	}
}

// Other machines name an account by its sign-in address or email, and the
// copies are kept by account ID. op can't list the accounts while 1Password
// is locked, so a helper started since uses the list it remembered, learned
// when the copy was made.
func TestACopyIsFoundByItsAccountsAddressWhile1PasswordIsLocked(t *testing.T) {
	var mu sync.Mutex
	locked := false
	keys := &mirror.Memory{}
	r := newRemote(t, "papaya", true, withMirror(t, keys), func(s *Server) {
		list := s.Accounts
		s.Accounts = func() []client.Account {
			mu.Lock()
			defer mu.Unlock()
			if locked {
				return nil // op waits while 1Password is locked, and gives up
			}
			return list()
		}
	})
	key := newKey(t)
	r.ask(key, "me", resolveReq("acme", sec("A", "op://v/a/f")))
	// Learned when mirroring, not from that request.
	restart := func() {
		r.h.server.mu.Lock()
		r.h.server.known = nil
		r.h.server.mu.Unlock()
	}
	if err := state.Remove(accountsFile); err != nil {
		t.Fatal(err)
	}
	restart()
	b := sec("B", "op://v/b/f")
	r.local(mirrorReq(b))

	mu.Lock()
	locked = true
	mu.Unlock()
	restart()
	fetches := len(r.h.provider.fetches())
	if got, _ := r.ask(key, "me", resolveReq("acme", b)); got.Values[b.Ref] != "secret:"+b.Ref {
		t.Fatalf("papaya got %+v", got)
	}
	if len(r.h.provider.fetches()) != fetches {
		t.Fatal("1Password was asked for a copy the mirror keeps")
	}
	if w := r.h.approver.dialogs(); w[len(w)-1].Mirrored != 1 || w[len(w)-1].Account != "acme.1password.com (me@acme.example)" {
		t.Fatalf("papaya's window showed %+v", w[len(w)-1])
	}
}

// Two variables naming one copy are two rows in the window, both answered by
// the mirror, so the window counts both and says 1Password isn't asked.
func TestTwoVariablesForOneCopyCountTwiceInTheWindow(t *testing.T) {
	r, _, key := pairedMirror(t)
	b := sec("B", "op://v/b/f")
	r.local(mirrorReq(b))
	fetches := len(r.h.provider.fetches())
	got, _ := r.ask(key, "me", resolveReq("acme", sec("GH_TOKEN", b.Ref), sec("GITHUB_TOKEN", b.Ref)))
	if got.Values[b.Ref] != "secret:"+b.Ref {
		t.Fatalf("papaya got %+v", got)
	}
	shown := r.h.approver.dialogs()
	if w := shown[len(shown)-1]; len(w.Secrets) != 2 || w.Mirrored != 2 {
		t.Fatalf("papaya's window showed %d rows, %d mirrored", len(w.Secrets), w.Mirrored)
	}
	if len(r.h.provider.fetches()) != fetches {
		t.Fatal("1Password was asked for a copy the mirror keeps")
	}
}

// Copies that have all expired stay in the file until it is deleted. An
// unreadable mirror holding only those has nothing to copy again, so nothing
// is said at start, and unmirror on its own still deletes it and its key.
func TestUnmirroringDeletesAMirrorWhoseCopiesHaveAllExpired(t *testing.T) {
	r, keys, _ := pairedMirror(t)
	r.local(mirrorReq(sec("B", "op://v/b/f")))
	later := r.h.server.Now().Add(mirror.MaxAge + time.Hour)
	r.h.server.mirrorMu.Lock()
	r.h.server.Mirror.Now = func() time.Time { return later }
	r.h.server.mirrorMu.Unlock()
	keys.OtherBuild = true // and unreadable, as after an upgrade
	r.h.server.checkMirror()
	if alerts := r.alerts(); len(alerts) != 0 {
		t.Fatalf("alerts at start: %q", alerts)
	}
	if h := r.status(); len(h.Mirrors) != 0 || h.MirrorTrouble != "" {
		t.Fatalf("status: %+v", h)
	}
	if resp := r.local(unmirror()); resp.Error != "" || keys.Key != nil {
		t.Fatalf("unmirror: %+v, key %v", resp, keys.Key)
	}
	r.h.server.mirrorMu.Lock()
	exists, err := r.h.server.Mirror.Exists()
	r.h.server.mirrorMu.Unlock()
	if exists || err != nil {
		t.Fatalf("the file after unmirror: %v, %v", exists, err)
	}
	if err := r.refused(unmirror()); !strings.Contains(err, "keeps nothing") {
		t.Fatalf("unmirror again: %s", err)
	}
}
