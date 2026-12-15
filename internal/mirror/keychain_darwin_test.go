package mirror

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheKeychainKeepsTheKey uses the real login keychain, under a name of
// its own, with a key that guards nothing. It runs only when asked:
// CREDLOCK_KEYCHAIN_TEST=1 go test ./internal/mirror. A CI runner's keychain
// may be locked, and none of these may ever show a dialog.
func TestTheKeychainKeepsTheKey(t *testing.T) {
	k, want := keychainTest(t, nil)
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("before storing: got %v, want ErrNoKey", err)
	}
	if err := k.Replace(want); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Load(); err != nil || got != want {
		t.Fatalf("after replacing: got %v, %v", got.Counter, err)
	}
	// Saving updates the item in place, without a prompt.
	want.Counter = 2
	if err := k.Save(want); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Load(); err != nil || got != want {
		t.Fatalf("after saving: got %v, %v", got.Counter, err)
	}
	if err := k.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("after deleting: got %v, want ErrNoKey", err)
	}
	if err := k.Delete(); err != nil {
		t.Fatalf("deleting what isn't there: %v", err)
	}
	// A save whose item has gone since never adds one: the key it would add
	// has already sealed the file.
	if err := k.Save(want); !errors.Is(err, ErrNoKey) {
		t.Fatalf("saving with no item: got %v, want ErrNoKey", err)
	}
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("after saving with no item: got %v, want ErrNoKey", err)
	}
}

// What an upgrade, or another program, meets: a copy of this test binary,
// signed again so macOS counts it as another build, uses this build's item,
// with dialogs off. These record what macOS does, which the mirror's design
// rests on (#37).

// An upgrade can't read the key, so it replaces it; the build before it then
// can't read the new one either.
func TestAnotherBuildCantReadTheKeyAndReplacesIt(t *testing.T) {
	k, want := keychainTest(t, func(other Keychain) []string {
		_, err := other.Load()
		steps := []string{"load=" + outcome(err)}
		err = other.Replace(Key{Counter: 1})
		steps = append(steps, "replace="+outcome(err))
		_, err = other.Load()
		return append(steps, "load after replacing="+outcome(err))
	})
	if err := k.Replace(want); err != nil {
		t.Fatal(err)
	}
	expect(t, runOtherBuild(t, k.Account), map[string]string{
		"load":                 "another build's",
		"replace":              "ok",
		"load after replacing": "ok",
	})
	if _, err := k.Load(); !errors.Is(err, ErrOtherBuild) {
		t.Fatalf("this build after the other replaced the key: got %v, want ErrOtherBuild", err)
	}
	if err := k.Replace(want); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Load(); err != nil || got != want {
		t.Fatalf("this build after replacing it back: %v, %v", got.Counter, err)
	}
}

// Another program can write over the key in place, with no prompt, as a way
// to plant one it knows. Writing moves the item to it, so credlock can no
// longer read the key, and never uses what it planted.
func TestAKeyAnotherProgramWroteIsNeverRead(t *testing.T) {
	k, want := keychainTest(t, func(other Keychain) []string {
		err := other.Save(Key{Counter: 99})
		steps := []string{"write=" + outcome(err)}
		_, err = other.Load()
		return append(steps, "load its own write="+outcome(err))
	})
	if err := k.Replace(want); err != nil {
		t.Fatal(err)
	}
	expect(t, runOtherBuild(t, k.Account), map[string]string{
		"write":              "ok",
		"load its own write": "ok",
	})
	if _, err := k.Load(); !errors.Is(err, ErrOtherBuild) {
		t.Fatalf("this build after the other wrote over the key: got %v, want ErrOtherBuild", err)
	}
	if err := k.Replace(want); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Load(); err != nil || got != want {
		t.Fatalf("this build after replacing it: %v, %v", got.Counter, err)
	}
}

// credlock finds the key in the login keychain of the user it runs as, never
// where its environment points. A program running as you can change the
// default keychain and the search list with no prompt, and HOME is where
// macOS looks for both; a key found that way could be one that program
// planted or can read. So a copy of this build run with HOME somewhere else
// still reads and writes the real item.
func TestTheKeyIsFoundWhereverHomePoints(t *testing.T) {
	k, want := keychainTest(t, func(here Keychain) []string {
		got, err := here.Load()
		steps := []string{"load=" + outcome(err)}
		got.Counter++
		err = here.Save(got)
		return append(steps, "save="+outcome(err))
	})
	if err := k.Replace(want); err != nil {
		t.Fatal(err)
	}
	expect(t, runBuild(t, false, k.Account, "HOME="+t.TempDir()), map[string]string{
		"load": "ok",
		"save": "ok",
	})
	if got, err := k.Load(); err != nil || got.Counter != want.Counter+1 {
		t.Fatalf("after the run with HOME elsewhere: got %v, %v", got.Counter, err)
	}
}

// keychainTest skips unless asked, and gives an item name of the test's own,
// deleted after, and a key that guards nothing. In the other build it runs
// other against the item it's given instead, prints what that reports, and
// skips the rest of the test.
func keychainTest(t *testing.T, other func(Keychain) []string) (Keychain, Key) {
	t.Helper()
	if os.Getenv("CREDLOCK_KEYCHAIN_TEST") != "1" {
		t.Skip("uses the login keychain: set CREDLOCK_KEYCHAIN_TEST=1 to run it")
	}
	if account := os.Getenv("CREDLOCK_KEYCHAIN_OTHER"); account != "" && other != nil {
		for _, step := range other(Keychain{Service: "credlock mirror test", Account: account}) {
			fmt.Println(step)
		}
		t.SkipNow()
	}
	k := Keychain{Service: "credlock mirror test", Account: fmt.Sprint(time.Now().UnixNano())}
	t.Cleanup(func() { _ = k.Delete() })
	want := Key{Counter: 7}
	copy(want.Secret[:], "not a secret, only for this test")
	return k, want
}

// outcome names what a keychain call gave.
func outcome(err error) string {
	var kc *keychainErr
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrNoKey):
		return "no key"
	case errors.Is(err, ErrOtherBuild):
		return "another build's"
	case errors.Is(err, ErrKeystoreLocked):
		return "locked"
	case errors.As(err, &kc):
		return fmt.Sprint("status ", kc.status)
	}
	return err.Error()
}

func expect(t *testing.T, got, want map[string]string) {
	t.Helper()
	for step, outcome := range want {
		if got[step] != outcome {
			t.Errorf("the other build's %s: %q, want %q", step, got[step], outcome)
		}
	}
}

// runOtherBuild runs a copy of this test binary, signed again, against the
// item named account, and gives what it reported.
func runOtherBuild(t *testing.T, account string) map[string]string {
	t.Helper()
	return runBuild(t, true, account)
}

// runBuild runs this test's other half against the item named account, in a
// copy of this test binary signed again when resign is set, or in this one,
// with env added to its environment, and gives what it reported.
func runBuild(t *testing.T, resign bool, account string, env ...string) map[string]string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := self
	if resign {
		data, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		bin = filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(bin, data, 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("codesign", "-f", "-s", "-", "-i", "credlock.mirror.other", bin).CombinedOutput(); err != nil {
			t.Fatalf("signing the other build: %v: %s", err, out)
		}
	}
	cmd := exec.Command(bin, "-test.run", "^"+t.Name()+"$")
	cmd.Env = append(append(os.Environ(), "CREDLOCK_KEYCHAIN_OTHER="+account), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the other run: %v: %s", err, out)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if step, outcome, ok := strings.Cut(line, "="); ok {
			got[step] = outcome
		}
	}
	return got
}
