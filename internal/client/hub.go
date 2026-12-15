package client

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cdmckay/credlock/internal/platform"
	"github.com/cdmckay/credlock/internal/proto"
)

// Hub is `credlock hub [on|off|status|forget HOST|mirror ...|unmirror ...]`,
// on a Mac: whether it answers other machines on its tailnet, and what it
// keeps a copy of for them. Turning it on is all there is to set up. The
// tailnet it's on is remembered, machines pair the first time they ask, and a
// login item keeps it answering after a restart.
func Hub(args []string) int {
	if !platform.HasHelper() {
		return fail(fmt.Errorf("hub mode runs on a Mac with the 1Password app; this machine asks one instead (credlock run does that on its own)"))
	}
	if !platform.Hub {
		return fail(errors.New("hub mode runs only on a Mac so far; this machine can ask one instead"))
	}
	req := proto.Request{Op: proto.OpHub, Hub: proto.HubStatus}
	switch {
	case len(args) == 0:
	case len(args) == 1 && (args[0] == proto.HubOn || args[0] == proto.HubOff || args[0] == proto.HubStatus):
		req.Hub = args[0]
	case len(args) == 2 && args[0] == proto.HubForget:
		req.Hub, req.Host = proto.HubForget, args[1]
	case len(args) > 0 && args[0] == proto.HubMirror:
		m, err := ParseMirror(args[1:])
		if err != nil {
			return fail(err)
		}
		if len(m.Secrets) == 0 {
			return mirrorAgain()
		}
		account, label, err := ResolveAccount(m.Account, Accounts())
		if err != nil {
			return fail(err)
		}
		cwd, _ := os.Getwd()
		req = proto.Request{Op: proto.OpHub, Hub: proto.HubMirror, Account: account, AccountLabel: label,
			Reason: m.Reason, Command: append([]string{"credlock"}, os.Args[1:]...), Cwd: cwd, Secrets: m.Secrets}
	case len(args) > 0 && args[0] == proto.HubUnmirror:
		req.Hub = proto.HubUnmirror
		for _, ref := range args[1:] {
			req.Secrets = append(req.Secrets, proto.Secret{Ref: ref})
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: credlock hub [on | off | status | forget HOST | mirror [--account ACCOUNT] [--reason TEXT] [REF...] | unmirror [REF...]]")
		return 2
	}
	resp, err := Call(req, true)
	if err != nil {
		return fail(err)
	}
	if code, refused := mirrorRefused(resp, "keeping a copy was denied in the approval dialog"); refused {
		return code
	}
	if resp.Hub != nil && resp.Hub.MirrorNote != "" {
		fmt.Fprintln(os.Stderr, "credlock:", resp.Hub.MirrorNote)
	}
	switch req.Hub {
	case proto.HubOn:
		if err := installLoginItem(); err != nil {
			fmt.Fprintf(os.Stderr, "credlock: hub mode is on, but it won't come back after a restart until you run credlock hub on again: %v\n", err)
		}
	case proto.HubOff:
		// Rare, so it ends cleanly rather than leaving a helper behind: the
		// helper stops first, so it exits rather than being killed, and
		// forgets every approval, this Mac's own too. Then the login item goes.
		_, stopErr := Call(proto.Request{Op: proto.OpStop}, false)
		if err := removeLoginItem(); err != nil {
			fmt.Fprintf(os.Stderr, "credlock: couldn't remove the login item: %v. Hub mode is off either way, so a helper it starts doesn't listen\n", err)
		}
		printHub(resp.Hub)
		if stopErr != nil && !errors.Is(stopErr, errNotRunning) {
			fmt.Fprintf(os.Stderr, "credlock: couldn't stop the helper (%v); run credlock stop\n", stopErr)
			return 1
		}
		fmt.Println("credlock: the helper stopped, so every approval is gone, this Mac's too.")
		return 0
	case proto.HubForget:
		fmt.Printf("credlock: forgot %s; it pairs again, in a pairing window, the next time it asks (or with credlock pair there)\n", req.Host)
	case proto.HubMirror:
		fmt.Println("credlock: kept a copy. Paired machines' requests for it are answered without asking 1Password, still after your Allow.")
	case proto.HubUnmirror:
		if len(req.Secrets) == 0 {
			fmt.Println("credlock: deleted the mirror, and its key")
		} else {
			fmt.Println("credlock: dropped those copies from the mirror")
		}
	}
	printHub(resp.Hub)
	return 0
}

// mirrorRefused reports a mirror window that was denied or went unanswered,
// with the exit code to return.
func mirrorRefused(resp proto.Response, denied string) (int, bool) {
	switch {
	case resp.TimedOut:
		fmt.Fprintf(os.Stderr, "credlock: nobody answered the approval dialog within %s, which counts as a denial; nothing was copied.\n", approvalWindow)
	case resp.Denied:
		fmt.Fprintf(os.Stderr, "credlock: %s. Don't retry it: ask the person why.\n", denied)
	default:
		return 0, false
	}
	return ExitDenied, true
}

// mirrorAgain is `credlock hub mirror` on its own: it copies again from
// 1Password what the mirror kept but this credlock can't read, as an upgrade
// leaves it. Each account gets its own window, as when the copy was first
// made, and a denial stops the rest.
func mirrorAgain() int {
	resp, err := Call(proto.Request{Op: proto.OpHub, Hub: proto.HubStatus}, true)
	if err != nil {
		return fail(err)
	}
	cwd, _ := os.Getwd()
	reqs := MirrorAgainRequests(resp.Hub, labels(AccountsWithin(5*time.Second)), append([]string{"credlock"}, os.Args[1:]...), cwd)
	if len(reqs) == 0 {
		fmt.Println("credlock: the mirror has nothing waiting to be copied again.")
		printHub(resp.Hub)
		return 0
	}
	for _, req := range reqs {
		in := firstNonEmpty(req.AccountLabel, req.Account)
		resp, err = Call(req, true)
		if err != nil {
			return fail(fmt.Errorf("copying again from %s: %w", in, err))
		}
		if code, refused := mirrorRefused(resp, "copying again from "+in+" was denied in the approval dialog, so those copies stay lost"); refused {
			return code
		}
		fmt.Printf("credlock: copied %d again from %s.\n", len(req.Secrets), in)
	}
	// The last answer's note is what still holds once every account is done.
	if resp.Hub != nil && resp.Hub.MirrorNote != "" {
		fmt.Fprintln(os.Stderr, "credlock:", resp.Hub.MirrorNote)
	}
	printHub(resp.Hub)
	return 0
}

// MirrorAgainRequests are what `credlock hub mirror` on its own asks: one
// mirror request for each account whose copies this credlock can't read.
func MirrorAgainRequests(h *proto.HubInfo, accountLabels map[string]string, command []string, cwd string) []proto.Request {
	var reqs []proto.Request
	if h == nil {
		return nil
	}
	for _, m := range h.Mirrors {
		if !m.Lost {
			continue
		}
		i := slices.IndexFunc(reqs, func(r proto.Request) bool { return r.Account == m.Account })
		if i < 0 {
			reqs = append(reqs, proto.Request{Op: proto.OpHub, Hub: proto.HubMirror, Account: m.Account,
				AccountLabel: accountLabels[m.Account], Command: command, Cwd: cwd,
				Reason: "Copy again what the mirror kept, which this credlock can't read: it was upgraded, or its key was replaced"})
			i = len(reqs) - 1
		}
		reqs[i].Secrets = append(reqs[i].Secrets, proto.Secret{Name: itemOf(m.Ref), Ref: m.Ref})
	}
	return reqs
}

func printHub(h *proto.HubInfo) {
	if h == nil || !h.Enabled {
		fmt.Println("credlock: hub mode is off. Only this Mac can ask it for secrets. Turn it on with: credlock hub on")
		return
	}
	where := "not listening yet: is Tailscale connected to that tailnet?"
	if len(h.Listening) > 0 {
		where = "listening on " + strings.Join(h.Listening, ", ")
	}
	fmt.Printf("credlock: hub mode is on, for tailnet %q, %s.\n", h.Tailnet, where)
	fmt.Println("Machines on that tailnet can ask this Mac; each pairs first, with credlock pair or when it first asks, in a pairing window.")
	if len(h.Peers) == 0 {
		fmt.Println("No machines paired yet.")
	} else {
		fmt.Println("Paired:")
		for _, p := range h.Peers {
			fmt.Printf("  %s on %s, since %s\n", p.User, p.Host, p.PairedAt)
		}
	}
	if len(h.Mirrors) > 0 {
		names := labels(AccountsWithin(5 * time.Second))
		fmt.Println("Mirrored, so any paired machine gets them without asking 1Password, still after your Allow:")
		for _, m := range h.Mirrors {
			when := "refreshed " + m.Refreshed
			if m.Lost {
				when = "lost: waiting to be copied again"
			}
			fmt.Printf("  %s, in %s, %s\n", m.Ref, firstNonEmpty(names[m.Account], m.Account), when)
		}
	}
	if h.MirrorTrouble != "" {
		fmt.Println(sentence(h.MirrorTrouble))
	}
}

// sentence starts text with a capital and ends it with a full stop.
func sentence(text string) string {
	if text == "" {
		return text
	}
	r, n := utf8.DecodeRuneInString(text)
	text = string(unicode.ToUpper(r)) + text[n:]
	if !strings.HasSuffix(text, ".") {
		text += "."
	}
	return text
}

// itemOf gives the item a reference names: "GitHub" in
// op://Private/GitHub/token.
func itemOf(ref string) string {
	if parts := strings.Split(strings.TrimPrefix(ref, "op://"), "/"); len(parts) > 2 && parts[1] != "" {
		return parts[1]
	}
	return ref
}

// MirrorArgs is a parsed `credlock hub mirror` command line.
type MirrorArgs struct {
	Account, Reason string
	Secrets         []proto.Secret
}

// ParseMirror reads `[--account ACCOUNT] [--reason TEXT] REF...`. With
// no variable to name them, the window names secrets after their items.
// Nothing at all copies again what this credlock can't read, after an
// upgrade.
func ParseMirror(args []string) (MirrorArgs, error) {
	var m MirrorArgs
	for len(args) > 0 {
		a := args[0]
		args = args[1:]
		name, value, inline := strings.Cut(a, "=")
		switch {
		case name == "--account" || name == "--reason":
			if !inline {
				if len(args) == 0 {
					return m, fmt.Errorf("%s needs a value", a)
				}
				value, args = args[0], args[1:]
			}
			if name == "--account" {
				m.Account = value
			} else {
				m.Reason = value
			}
		case strings.HasPrefix(a, "-"):
			return m, fmt.Errorf("unknown flag %s: credlock hub mirror takes --account and --reason", a)
		case !strings.HasPrefix(a, "op://"):
			return m, fmt.Errorf("%s isn't an op:// reference: the mirror's copies are for every paired machine, so it takes no machine name", a)
		default:
			m.Secrets = append(m.Secrets, proto.Secret{Name: itemOf(a), Ref: a})
		}
	}
	if len(m.Secrets) == 0 && m.Account == "" && m.Reason == "" {
		return m, nil // copy again what this credlock can't read
	}
	if len(m.Secrets) == 0 {
		return m, errors.New("usage: credlock hub mirror [--account ACCOUNT] [--reason TEXT] op://VAULT/ITEM/FIELD...: name what to keep a copy of")
	}
	if m.Account == "" {
		m.Account = defaultAccount()
	}
	return m, nil
}
