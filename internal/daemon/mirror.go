package daemon

// The mirror (#37): copies of secrets you chose, which the hub serves to any
// paired machine, after your Allow, without asking 1Password. Its file is
// read for each use and dropped after: values from it stay in memory only as
// long as any other approval does.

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

// mirrorHas counts the secrets the mirror can answer for origin: any other
// machine, never this Mac, which asks 1Password itself. It counts rows, as the
// window does, so two variables naming one copy count twice.
func (s *Server) mirrorHas(origin, account string, secrets []proto.Secret) int {
	if origin == "" || s.Mirror == nil {
		return 0
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	served := s.mirrorServes()
	n := 0
	for _, sec := range secrets {
		if slices.ContainsFunc(served, func(e mirror.Entry) bool { return e.Account == account && e.Ref == sec.Ref }) {
			n++
		}
	}
	return n
}

// fromMirror gives the values the mirror keeps among refs, for another
// machine.
func (s *Server) fromMirror(origin, account string, refs []string) map[string]string {
	values := map[string]string{}
	if origin == "" || s.Mirror == nil {
		return values
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	for _, e := range s.mirrorServes() {
		if e.Account == account && slices.Contains(refs, e.Ref) {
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

// mirrorAdd is `credlock hub mirror`: it keeps copies of req's secrets for
// every paired machine, after an Allow at this Mac and a read from 1Password.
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
	refs := uniqueRefs(req.Secrets)
	if len(refs) == 0 {
		return proto.Response{Error: "name the op:// references to keep a copy of"}
	}
	for _, ref := range refs {
		if err := provider.Supported(ref); err != nil {
			return proto.Response{Error: err.Error()}
		}
	}
	// A mirror that can't be changed now, such as one behind a locked
	// keychain, isn't worth an Allow and a read from 1Password. With no file
	// yet, only the keychain says.
	s.mirrorMu.Lock()
	_, err := s.Mirror.Load()
	if err == nil || errors.Is(err, mirror.ErrLost) {
		err = s.Mirror.Ready()
	}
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
		Mirror:    true,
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
				return e.Account == req.Account && e.Ref == ref
			})
			if i < 0 {
				entries = append(entries, mirror.Entry{Account: req.Account, Ref: ref, Added: now})
				i = len(entries) - 1
			}
			entries[i].Value, entries[i].Refreshed, entries[i].Lost = fetched[ref], now, false
		}
		err = s.Mirror.Save(entries)
	}
	s.mirrorMu.Unlock()
	notKept := errors.Is(err, mirror.ErrNumberNotKept)
	if err != nil && !notKept {
		return proto.Response{Error: "keeping the copy: " + err.Error()}
	}
	note := ""
	if lost := countLost(entries); lost > 0 {
		note = waiting(lost) + "."
	} else if wasLost {
		note = "This credlock couldn't read the mirror, so it started it again: every copy it held is back."
	}
	if notKept {
		note = strings.TrimSpace(note + " " + numberNotKept)
	}

	s.mu.Lock()
	s.mirrorTold = false
	s.uses = append([]menubar.Use{{At: s.Now().Format("15:04"), Command: "kept a copy for paired machines", Reason: approve.Clean(req.Reason, logReason), Names: secretNames(req.Secrets)}}, s.uses...)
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

// numberNotKept is the note for a save the keychain locked partway through.
const numberNotKept = "The login keychain locked before it recorded this change's number, so until the next change an older mirror file put back in its place would still be read."

// mirrorRemove is `credlock hub unmirror`: it drops the copies of refs, or
// with none, the whole mirror and its key, whatever it holds, even when it
// can't be read. Taking a copy away needs no window. The note says anything
// worth knowing about a change that went through.
func (s *Server) mirrorRemove(refs []string) (string, error) {
	if s.Mirror == nil {
		return "", errors.New(noMirror)
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	if len(refs) == 0 {
		// Expired copies are still in the file, and a key may be left
		// without one: delete whatever there is.
		exists, err := s.Mirror.Exists()
		if err != nil {
			return "", err
		}
		if err := s.Mirror.Delete(); err != nil {
			return "", err
		}
		if !exists {
			return "", errors.New("the mirror keeps nothing")
		}
		return "", nil
	}
	entries, err := s.loadToChange()
	if err != nil {
		return "", err
	}
	kept := slices.DeleteFunc(entries, func(e mirror.Entry) bool { return slices.Contains(refs, e.Ref) })
	if len(kept) == len(entries) {
		return "", fmt.Errorf("the mirror keeps none of %s", strings.Join(refs, ", "))
	}
	if err := s.Mirror.Save(kept); errors.Is(err, mirror.ErrNumberNotKept) {
		return numberNotKept, nil
	} else if err != nil {
		return "", err
	}
	return "", nil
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
		out = append(out, proto.MirrorInfo{Account: e.Account, Ref: e.Ref,
			Refreshed: e.Refreshed.Local().Format("2006-01-02 15:04"), Lost: e.Lost})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Account != out[j].Account {
			return out[i].Account < out[j].Account
		}
		return out[i].Ref < out[j].Ref
	})
	return out, trouble
}
