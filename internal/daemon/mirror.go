package daemon

// The mirror (#37): copies of secrets you chose, for paired machines you
// chose, which the hub serves without asking 1Password. Its file is read for
// each use and dropped after: values from it stay in memory only as long as
// any other approval does.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/cdmckay/credlock/internal/approve"
	"github.com/cdmckay/credlock/internal/menubar"
	"github.com/cdmckay/credlock/internal/mirror"
	"github.com/cdmckay/credlock/internal/proto"
	"github.com/cdmckay/credlock/internal/provider"
	"github.com/cdmckay/credlock/internal/state"
)

const noMirror = "the mirror runs only on a Mac so far: its key needs the login keychain"

// mirrorServes gives the copies the mirror can serve; the caller holds
// s.mirrorMu. A mirror that can't be read counts as empty, so requests go to
// 1Password as they would without one, and the menu bar says why, once.
func (s *Server) mirrorServes() []mirror.Entry {
	if s.Mirror == nil {
		return nil
	}
	entries, err := s.Mirror.Load()
	if err != nil {
		s.mirrorTrouble("Other machines' requests go to 1Password, not the mirror: " + err.Error())
		return nil
	}
	live := slices.DeleteFunc(entries, func(e mirror.Entry) bool { return e.Lost })
	if lost := len(entries) - len(live); lost > 0 {
		s.mirrorTrouble(waiting(lost) + ".")
	} else {
		s.mu.Lock()
		s.mirrorTold = false // working again, as after a locked keychain
		s.mu.Unlock()
	}
	return live
}

// waiting says that n copies are lost, and how to get them back.
func waiting(n int) string {
	if n == 1 {
		return "1 copy in the mirror can't be read by this credlock, so requests for it go to 1Password: " +
			"run credlock hub mirror at this Mac to copy it again"
	}
	return fmt.Sprintf("%d copies in the mirror can't be read by this credlock, so requests for them go to 1Password: "+
		"run credlock hub mirror at this Mac to copy them again", n)
}

// mirrorTrouble tells the menu bar the mirror can't serve everything it
// holds, once until it can again.
func (s *Server) mirrorTrouble(text string) {
	s.mu.Lock()
	told := s.mirrorTold
	s.mirrorTold = true
	s.mu.Unlock()
	if !told {
		s.alert(text)
	}
}

// checkMirror says at start when the mirror's copies can't be read, as an
// upgrade leaves them, rather than at the first request that misses them.
func (s *Server) checkMirror() {
	if s.Mirror == nil {
		return
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	s.mirrorServes()
}

// mirrorHas counts how many of refs the mirror keeps for origin in account.
func (s *Server) mirrorHas(origin, account string, refs []string) int {
	if origin == "" || s.Mirror == nil {
		return 0
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	n := 0
	for _, e := range s.mirrorServes() {
		if e.Origin == origin && e.Account == account && slices.Contains(refs, e.Ref) {
			n++
		}
	}
	return n
}

// fromMirror gives the values the mirror keeps for origin among refs.
func (s *Server) fromMirror(origin, account string, refs []string) map[string]string {
	values := map[string]string{}
	if origin == "" || s.Mirror == nil {
		return values
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	for _, e := range s.mirrorServes() {
		if e.Origin == origin && e.Account == account && slices.Contains(refs, e.Ref) {
			values[e.Ref] = e.Value
		}
	}
	return values
}

// refreshMirror updates every copy of what was just read from 1Password, for
// any machine, so a rotated secret's copy catches up and doesn't expire.
func (s *Server) refreshMirror(account string, got map[string]string) {
	if s.Mirror == nil || len(got) == 0 {
		return
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	// A lost copy comes back only through the mirror's own window, so a
	// mirror that can't be read is left as it is.
	entries, err := s.Mirror.Load()
	if err != nil {
		return
	}
	changed, now := false, s.Now()
	for i, e := range entries {
		if v, ok := got[e.Ref]; ok && e.Account == account && !e.Lost {
			entries[i].Value, entries[i].Refreshed = v, now
			changed = true
		}
	}
	if changed {
		if err := s.Mirror.Save(entries); err != nil {
			fmt.Fprintln(os.Stderr, "credlock helper: refreshing the mirror:", err)
		}
	}
}

// mirrorAdd is `credlock hub mirror`: it keeps copies of req's secrets for a
// paired machine user, after an Allow at this Mac and a read from 1Password.
// A mirror this build can't read is started anew under a key of its own,
// keeping the list of what it held, so the rest can be copied again.
func (s *Server) mirrorAdd(ctx context.Context, req proto.Request, from asker) proto.Response {
	if s.Mirror == nil {
		return proto.Response{Error: noMirror}
	}
	s.mu.Lock()
	enabled := s.hub.Enabled
	s.mu.Unlock()
	if !enabled {
		return proto.Response{Error: "hub mode is off, so no machine can ask this Mac: turn it on with credlock hub on"}
	}
	if req.Host == "" {
		return proto.Response{Error: "name the machine to keep a copy for"}
	}
	refs := uniqueRefs(req.Secrets)
	if len(refs) == 0 {
		return proto.Response{Error: "name the op:// references to keep a copy of"}
	}
	for _, ref := range refs {
		if err := provider.Supported(ref); err != nil {
			return proto.Response{Error: err.Error()}
		}
	}
	origin, peer, err := s.findPeer(req.Host)
	if err != nil {
		return proto.Response{Error: err.Error()}
	}
	who := fmt.Sprintf("%s on %s", peer.User, peer.Host)
	// A mirror that can't be changed now, such as one behind a locked
	// keychain, isn't worth an Allow and a read from 1Password.
	s.mirrorMu.Lock()
	_, err = s.Mirror.Load()
	s.mirrorMu.Unlock()
	if err != nil && !errors.Is(err, mirror.ErrLost) {
		return proto.Response{Error: "the mirror can't be changed now: " + err.Error()}
	}

	s.asking.Lock()
	defer s.asking.Unlock()
	ok, err := s.Approver.Approve(ctx, approve.Request{
		Reason:    req.Reason,
		Command:   req.Command,
		Cwd:       req.Cwd,
		Requester: from.requester,
		Account:   firstNonEmpty(req.AccountLabel, req.Account),
		Secrets:   req.Secrets,
		Mirror:    who,
		Window:    mirror.MaxAge,
	})
	switch {
	case errors.Is(err, approve.ErrTimedOut):
		return proto.Response{Denied: true, TimedOut: true}
	case ctx.Err() != nil:
		return proto.Response{Error: "the asker hung up before you answered"}
	case err != nil:
		return proto.Response{Error: "showing the approval dialog: " + err.Error()}
	case !ok:
		return proto.Response{Denied: true}
	}
	fetched, err := s.Provider.ResolveAll(context.WithoutCancel(ctx), req.Account, refs)
	if err != nil {
		return proto.Response{Error: err.Error()}
	}

	s.mirrorMu.Lock()
	entries, err := s.Mirror.Load()
	wasLost := errors.Is(err, mirror.ErrLost)
	if wasLost {
		// What it held stays listed, as lost, and the save makes a new key
		// if this build can't read the old one.
		err = nil
	}
	if err == nil {
		now := s.Now()
		for _, ref := range refs {
			i := slices.IndexFunc(entries, func(e mirror.Entry) bool {
				return e.Origin == origin && e.Account == req.Account && e.Ref == ref
			})
			if i < 0 {
				entries = append(entries, mirror.Entry{Origin: origin, Account: req.Account, Ref: ref, Added: now})
				i = len(entries) - 1
			}
			entries[i].Value, entries[i].Refreshed, entries[i].Lost = fetched[ref], now, false
		}
		err = s.Mirror.Save(entries)
	}
	s.mirrorMu.Unlock()
	if err != nil {
		return proto.Response{Error: "keeping the copy: " + err.Error()}
	}
	note := ""
	if lost := countLost(entries); lost > 0 {
		note = waiting(lost) + "."
	} else if wasLost {
		note = "This credlock couldn't read the mirror, so it started it again: every copy it held is back."
	}

	s.mu.Lock()
	s.mirrorTold = false
	s.uses = append([]menubar.Use{{At: s.Now().Format("15:04"), Command: "kept a copy for " + who, Reason: approve.Clean(req.Reason, logReason), Names: secretNames(req.Secrets)}}, s.uses...)
	if len(s.uses) > maxUses {
		s.uses = s.uses[:maxUses]
	}
	s.mu.Unlock()
	s.notify(false)
	info := s.hubInfo()
	info.MirrorNote = note
	return proto.Response{Hub: info}
}

func countLost(entries []mirror.Entry) int {
	n := 0
	for _, e := range entries {
		if e.Lost {
			n++
		}
	}
	return n
}

// loadToChange reads the mirror for a change that needs no values: a lost
// mirror's list can still be cut down. The caller holds s.mirrorMu.
func (s *Server) loadToChange() ([]mirror.Entry, error) {
	entries, err := s.Mirror.Load()
	if errors.Is(err, mirror.ErrLost) {
		return entries, nil
	}
	return entries, err
}

// mirrorRemove is `credlock hub unmirror`: it drops the copies kept for a
// machine, or only those of refs. Taking a copy away needs no window.
func (s *Server) mirrorRemove(name string, refs []string) error {
	if s.Mirror == nil {
		return errors.New(noMirror)
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	entries, err := s.loadToChange()
	if err != nil {
		return err
	}
	kept := entries[:0]
	for _, e := range entries {
		if !mirrorFor(e.Origin, name) || (len(refs) > 0 && !slices.Contains(refs, e.Ref)) {
			kept = append(kept, e)
		}
	}
	switch {
	case len(kept) < len(entries):
		return s.Mirror.Save(kept)
	case len(refs) == 0:
		return fmt.Errorf("the mirror keeps nothing for %s", name)
	}
	return fmt.Errorf("the mirror keeps none of %s for %s", strings.Join(refs, ", "), name)
}

// dropMirrors drops the copies kept for origins, as their machines are
// forgotten. A mirror that can't be changed keeps them, and the note says so.
func (s *Server) dropMirrors(origins []string) string {
	if s.Mirror == nil {
		return ""
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	entries, err := s.loadToChange()
	if err != nil {
		return fmt.Sprintf("Their copies in the mirror couldn't be dropped: %v.", err)
	}
	kept := slices.DeleteFunc(entries, func(e mirror.Entry) bool { return slices.Contains(origins, e.Origin) })
	if len(kept) == len(entries) {
		return ""
	}
	if err := s.Mirror.Save(kept); err != nil {
		return fmt.Sprintf("Their copies in the mirror couldn't be dropped: %v.", err)
	}
	return ""
}

// mirrorList describes the copies for `credlock hub status`, never their
// values, and what stops any of them being served.
func (s *Server) mirrorList() ([]proto.MirrorInfo, string) {
	if s.Mirror == nil {
		return nil, ""
	}
	s.mirrorMu.Lock()
	entries, err := s.Mirror.Load()
	s.mirrorMu.Unlock()
	trouble := ""
	switch {
	case errors.Is(err, mirror.ErrLost):
		trouble = err.Error()
	case err != nil:
		return nil, err.Error()
	case countLost(entries) > 0:
		trouble = waiting(countLost(entries))
	}
	var out []proto.MirrorInfo
	for _, e := range entries {
		user, host, _ := strings.Cut(e.Origin, "@")
		out = append(out, proto.MirrorInfo{Host: host, User: user, Account: e.Account, Ref: e.Ref,
			Refreshed: e.Refreshed.Local().Format("2006-01-02 15:04"), Lost: e.Lost})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].User != out[j].User {
			return out[i].User < out[j].User
		}
		return out[i].Ref < out[j].Ref
	})
	return out, trouble
}

// findPeer finds the paired machine user name means: "user@host", or a host
// with one paired user.
func (s *Server) findPeer(name string) (string, state.Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id := range s.hub.Peers {
		if mirrorFor(id, name) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	switch len(ids) {
	case 0:
		return "", state.Peer{}, fmt.Errorf("%s isn't paired with this Mac: a machine pairs the first time it asks, or with credlock pair there", name)
	case 1:
		return ids[0], s.hub.Peers[ids[0]], nil
	}
	return "", state.Peer{}, fmt.Errorf("more than one user on %s is paired with this Mac: name one, as %s", name, strings.Join(ids, " or "))
}

// mirrorFor says whether name, "user@host" or a host, means origin.
func mirrorFor(origin, name string) bool {
	_, host, _ := strings.Cut(origin, "@")
	return strings.EqualFold(origin, name) || strings.EqualFold(host, name)
}
