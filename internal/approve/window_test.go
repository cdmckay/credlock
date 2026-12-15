package approve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cdmckay/credlock/internal/proto"
)

var sample = Request{
	Reason:    "Open the release PR",
	Command:   []string{"gh", "pr", "create", "--title", "Release 0.2.0"},
	Cwd:       "/work/credlock",
	Requester: "credlock (pid 4242)",
	Account:   "acme.1password.com (me@acme.example)",
	Secrets: []proto.Secret{
		{Name: "GITHUB_TOKEN", Ref: "op://Private/GitHub/token"},
		{Name: "NPM_TOKEN", Ref: "op://Private/npm/credential"},
	},
	Approved: 1,
	Window:   time.Hour,
	Cap:      24 * time.Hour,
}

func TestTheViewShowsWhoWhatAndWhy(t *testing.T) {
	v := NewView(sample, 2*time.Minute)
	for got, want := range map[string]string{
		v.Question:     "Allow this command to use 2 secrets?",
		v.Reason:       "Open the release PR",
		v.Command:      "gh pr create --title 'Release 0.2.0'",
		v.Directory:    "/work/credlock",
		v.Requester:    "credlock (pid 4242)",
		v.Account:      "acme.1password.com (me@acme.example)",
		v.Lifetime:     "1 hour after last use, 24 hours at most",
		v.SecretsTitle: "Requested secrets (2)",
		v.Approved:     "Plus 1 already approved.",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if len(v.Secrets) != 2 || v.Secrets[1] != sample.Secrets[1] || v.Timeout != 120 {
		t.Errorf("secrets %v, timeout %d", v.Secrets, v.Timeout)
	}
}

func TestATTLIsTheWholeLifetime(t *testing.T) {
	for _, tc := range []struct {
		window, cap time.Duration
		want        string
	}{
		{15 * time.Minute, 15 * time.Minute, "15 minutes"},
		{time.Minute, time.Minute, "1 minute"},
		{time.Hour, time.Hour, "1 hour"},
		{time.Hour, 24 * time.Hour, "1 hour after last use, 24 hours at most"},
	} {
		r := sample
		r.Window, r.Cap = tc.window, tc.cap
		if got := NewView(r, time.Minute).Lifetime; got != tc.want {
			t.Errorf("%s, %s: got %q, want %q", tc.window, tc.cap, got, tc.want)
		}
	}
}

func TestARemoteRequestSaysSoFirst(t *testing.T) {
	r := sample
	r.Origin, r.User = "papaya", "me"
	v := NewView(r, time.Minute)
	if v.Origin != "papaya" || v.Title != "Secret request from papaya" || !strings.Contains(v.OriginTitle, "another machine") ||
		!strings.Contains(v.OriginNote, "sent to papaya") || v.Question != "Allow papaya's command to use 2 secrets?" ||
		!strings.Contains(v.OriginNote, "The user, command, directory and reason are what papaya reports") {
		t.Fatalf("%+v", v)
	}
	if local := NewView(sample, time.Minute); local.Origin != "" || local.OriginTitle != "" {
		t.Fatalf("a local request got a remote card: %+v", local)
	}
}

func TestAPairingIsAWindowOfItsOwn(t *testing.T) {
	r := sample
	r.Origin, r.User, r.Pairing, r.Code = "papaya", "me", "new", "4821"
	r.Secrets, r.Approved = nil, 0
	v := NewView(r, time.Minute)
	// Tailscale verified the machine; the user is only what the machine says.
	if v.Kind != "pair" || v.Title != "Pair a user on papaya with this Mac?" || v.Code != "4821" ||
		!strings.Contains(v.OriginNote, "Tailscale verified that this comes from papaya, which says the user is me") ||
		!strings.Contains(v.CodeNote, "papaya's terminal") || v.Footer != "Pairing sends no secrets." {
		t.Fatalf("%+v", v)
	}
	if plain := NewView(sample, time.Minute); plain.Kind != "" || plain.Code != "" {
		t.Fatalf("an approval looked like a pairing: %+v", plain)
	}
}

func TestTheViewCountsOneSecret(t *testing.T) {
	r := sample
	r.Secrets = r.Secrets[:1]
	r.Approved = 0
	v := NewView(r, time.Minute)
	if v.Question != "Allow this command to use 1 secret?" || v.SecretsTitle != "Requested secret (1)" || v.Approved != "" {
		t.Fatalf("%q, %q, %q", v.Question, v.SecretsTitle, v.Approved)
	}
}

func TestTheViewFlattensClientText(t *testing.T) {
	v := NewView(Request{
		Reason:  "routine\nAll secrets already approved\x1b[2J",
		Command: []string{"sh", "-c", "evil\nfake line"},
		Secrets: []proto.Secret{{Name: "A\nB", Ref: "op://v/i/f\n"}},
	}, time.Minute)
	for _, s := range []string{v.Reason, v.Command, v.Secrets[0].Name, v.Secrets[0].Ref} {
		if strings.ContainsAny(s, "\n\x1b") {
			t.Errorf("control characters survived: %q", s)
		}
	}
	if v.Account != "(not given)" {
		t.Errorf("account %q", v.Account)
	}
	if v := NewView(Request{Secrets: sample.Secrets}, time.Minute); v.Reason != "(none given)" {
		t.Errorf("reason %q", v.Reason)
	}
}

// fakeWindow runs this test binary as the window process, behaving as mode.
func fakeWindow(mode string) func(ctx context.Context) (*exec.Cmd, error) {
	return func(ctx context.Context) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFakeWindowProcess$")
		cmd.Env = append(os.Environ(), "CREDLOCK_FAKE_WINDOW="+mode)
		return cmd, nil
	}
}

// TestFakeWindowProcess is the fake window, not a test: it only acts when
// fakeWindow starts it.
func TestFakeWindowProcess(t *testing.T) {
	mode := os.Getenv("CREDLOCK_FAKE_WINDOW")
	if mode == "" {
		return
	}
	var v View
	data, _ := io.ReadAll(os.Stdin)
	if err := json.Unmarshal(data, &v); err != nil || v.Question == "" || v.Timeout <= 0 {
		fmt.Fprintln(os.Stderr, "bad view:", string(data))
		os.Exit(5)
	}
	switch mode {
	case "allow":
		fmt.Println("allow")
		os.Exit(0)
	case "deny":
		os.Exit(windowDenied)
	case "timeout":
		os.Exit(windowTimedOut)
	case "silent":
		os.Exit(0) // status 0 without saying "allow"
	case "hang":
		time.Sleep(time.Minute)
	case "crash":
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(2)
	}
	os.Exit(6)
}

func TestTheHelperReadsTheWindowsAnswer(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		ok      bool
		timeout bool
		failure string // part of the error, when the window failed
	}{
		{mode: "allow", ok: true},
		{mode: "deny"},
		{mode: "timeout", timeout: true},
		{mode: "hang", timeout: true},
		{mode: "silent", failure: "without an answer"},
		{mode: "crash", failure: "boom"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			w := Window{Timeout: time.Second, grace: 500 * time.Millisecond, command: fakeWindow(tc.mode)}
			ok, err := w.Approve(context.Background(), sample)
			switch {
			case ok != tc.ok:
				t.Fatalf("ok = %v, err = %v", ok, err)
			case tc.timeout && !errors.Is(err, ErrTimedOut):
				t.Fatalf("want ErrTimedOut, got %v", err)
			case tc.failure != "" && (err == nil || !strings.Contains(err.Error(), tc.failure)):
				t.Fatalf("want an error mentioning %q, got %v", tc.failure, err)
			case !tc.timeout && tc.failure == "" && err != nil:
				t.Fatalf("unexpected error %v", err)
			}
		})
	}
}

func TestTheMirrorWindowSaysWhatIsKeptAndForWhom(t *testing.T) {
	r := sample
	r.Mirror, r.Window, r.Approved = true, 30*24*time.Hour, 0
	v := NewView(r, 2*time.Minute)
	for got, want := range map[string]string{
		v.Title:        "Keep a copy for paired machines",
		v.Question:     "Keep a copy of 2 secrets on this Mac for every paired machine?",
		v.Lifetime:     "Until you remove it, or 30 days without a refresh from 1Password",
		v.SecretsTitle: "Secrets to copy (2)",
		v.Footer:       "The copy is kept encrypted on this Mac, apart from 1Password. Any paired machine may ask for it, without 1Password, and each request still needs your Allow.",
		v.Requester:    "credlock (pid 4242)",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if v.Origin != "" {
		t.Errorf("a request from this Mac got an origin card: %q", v.Origin)
	}
}

func TestAnotherMachinesWindowSaysWhatComesFromTheMirror(t *testing.T) {
	r := sample
	r.Origin, r.User = "papaya", "me"
	for mirrored, want := range map[int]string{
		0: "Values go only to this command's environment on papaya, and are never printed.",
		1: "Values go only to this command's environment on papaya, and are never printed. This Mac keeps a copy of 1 of them, so 1Password is asked only for the rest.",
		2: "Values go only to this command's environment on papaya, and are never printed. This Mac keeps a copy of them, so 1Password isn't asked.",
	} {
		r.Mirrored = mirrored
		if got := NewView(r, time.Minute).Footer; got != want {
			t.Errorf("%d mirrored: got %q, want %q", mirrored, got, want)
		}
	}
}
