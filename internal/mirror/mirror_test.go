package mirror

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/cdmckay/credlock/internal/state"
)

var now = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func newStore(t *testing.T) (*Store, *Memory) {
	t.Helper()
	t.Setenv("CREDLOCK_STATE", filepath.Join(t.TempDir(), "state"))
	keys := &Memory{}
	return &Store{Keys: keys, Now: func() time.Time { return now }}, keys
}

func entry(ref, value string) Entry {
	return Entry{Account: "ACCT", Ref: ref, Value: value, Added: now, Refreshed: now}
}

// lostAs is e as a mirror that can't be read lists it.
func lostAs(e Entry) Entry {
	e.Value, e.Lost = "", true
	return e
}

func readFile(t *testing.T) []byte {
	t.Helper()
	data, err := state.ReadFile(File)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func putBack(t *testing.T, data []byte) {
	t.Helper()
	if err := state.WriteFile(File, data); err != nil {
		t.Fatal(err)
	}
}

func save(t *testing.T, s *Store, entries ...Entry) {
	t.Helper()
	if err := s.Save(entries); err != nil {
		t.Fatal(err)
	}
}

func wantLost(t *testing.T, s *Store, want ...Entry) {
	t.Helper()
	got, err := s.Load()
	if !errors.Is(err, ErrLost) {
		t.Fatalf("got %v, want ErrLost", err)
	}
	for i := range want {
		want[i] = lostAs(want[i])
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("a lost mirror lists %+v, want %+v", got, want)
	}
}

func TestAMirrorWithNoFileIsEmpty(t *testing.T) {
	s, _ := newStore(t)
	got, err := s.Load()
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestACopyComesBackAsItWasSaved(t *testing.T) {
	s, keys := newStore(t)
	want := []Entry{entry("op://v/i/f", "dummy-1"), entry("op://v/i/g", "dummy-2")}
	save(t, s, want...)
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if keys.Key == nil || keys.Key.Counter != 1 {
		t.Fatalf("the first save should make a key numbered 1, got %+v", keys.Key)
	}
}

// The file lists what it holds in the clear, so a build that can't read it
// knows what to copy again, but never a value.
func TestTheFileShowsWhatItHoldsButNoValue(t *testing.T) {
	s, _ := newStore(t)
	save(t, s, entry("op://vault/item/field", "dummy-value"))
	data := readFile(t)
	if bytes.Contains(data, []byte("dummy-value")) {
		t.Error("the file shows the value")
	}
	if !bytes.Contains(data, []byte("op://vault/item/field")) || !bytes.Contains(data, []byte("ACCT")) {
		t.Error("the file doesn't list what it holds")
	}
	dir, _ := state.Dir()
	fi, err := os.Stat(filepath.Join(dir, File))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("the file is mode %o, not 600", fi.Mode().Perm())
	}
}

func TestAnOlderFilePutBackIsRefused(t *testing.T) {
	s, keys := newStore(t)
	kept := entry("op://v/i/f", "dummy")
	save(t, s, kept)
	old := readFile(t)
	// Removing the copy, then putting the old file back, must not bring the
	// copy back.
	save(t, s)
	putBack(t, old)
	wantLost(t, s, kept)
	// The next save numbers past the key.
	save(t, s)
	if keys.Key.Counter != 3 {
		t.Fatalf("counter %d, want 3", keys.Key.Counter)
	}
}

func TestAChangedFileIsRefused(t *testing.T) {
	for name, change := range map[string]func([]byte){
		"its sealed copies": func(b []byte) { b[len(b)-1] ^= 1 },
		// A higher number would get past the rollback check, if the header
		// weren't sealed with the copies.
		"its number": func(b []byte) { binary.BigEndian.PutUint64(b[len(magic)+1:], 99) },
	} {
		t.Run(name, func(t *testing.T) {
			s, keys := newStore(t)
			kept := entry("op://v/i/f", "dummy")
			save(t, s, kept)
			data := readFile(t)
			change(data)
			putBack(t, data)
			wantLost(t, s, kept)
			// A number that isn't sealed counts for nothing: the next save
			// numbers past the key alone.
			save(t, s)
			if keys.Key.Counter != 2 {
				t.Fatalf("counter %d, want 2", keys.Key.Counter)
			}
		})
	}
}

// The list in the clear is used only when the copies can't be read.
func TestAChangedListIsIgnoredWhileTheCopiesRead(t *testing.T) {
	s, _ := newStore(t)
	kept := entry("op://v/i/f", "dummy")
	save(t, s, kept)
	f, err := parse(readFile(t))
	if err != nil {
		t.Fatal(err)
	}
	list, _ := json.Marshal([]Entry{lostAs(entry("op://v/i/other", ""))})
	changed := binary.BigEndian.AppendUint32(append([]byte{}, f.header...), uint32(len(list)))
	changed = append(append(changed, list...), f.sealed...)
	putBack(t, changed)
	got, err := s.Load()
	if err != nil || !reflect.DeepEqual(got, []Entry{kept}) {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestAMirrorWhoseKeyIsGoneIsLostButSaysWhatItHeld(t *testing.T) {
	s, keys := newStore(t)
	kept := entry("op://v/i/f", "dummy")
	stale := entry("op://v/i/stale", "dummy")
	stale.Refreshed = now.Add(-MaxAge)
	save(t, s, kept, stale)
	_ = keys.Delete()
	wantLost(t, s, kept) // an expired copy isn't worth copying again
	// The next save starts again, under a new key.
	save(t, s, entry("op://v/i/g", "dummy-2"))
	if got, err := s.Load(); err != nil || len(got) != 1 || got[0].Ref != "op://v/i/g" {
		t.Fatalf("got %v, %v", got, err)
	}
}

// After an upgrade the key is another build's: never read through a
// dialog, never written to, only replaced.
func TestAKeyAnotherBuildMadeIsReplacedNeverUsed(t *testing.T) {
	s, keys := newStore(t)
	first, second := entry("op://v/i/f", "dummy-1"), entry("op://v/i/g", "dummy-2")
	save(t, s, first, second)
	old := *keys.Key
	keys.OtherBuild = true
	wantLost(t, s, first, second)

	// Copying one again from 1Password saves under a new key; the other
	// stays listed, lost.
	got, _ := s.Load()
	got[0].Value, got[0].Lost = "dummy-1", false
	save(t, s, got...)
	if keys.OtherBuild || keys.Key.Secret == old.Secret || keys.Key.Counter != 1 {
		t.Fatalf("the save should replace the key with a new one numbered 1, got %+v", keys.Key)
	}
	got, err := s.Load()
	if err != nil || !reflect.DeepEqual(got, []Entry{first, lostAs(second)}) {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestALockedKeychainChangesNothing(t *testing.T) {
	s, keys := newStore(t)
	kept := entry("op://v/i/f", "dummy")
	save(t, s, kept)
	before, key := readFile(t), *keys.Key
	keys.Locked = true
	if got, err := s.Load(); !errors.Is(err, ErrKeystoreLocked) || errors.Is(err, ErrLost) || got != nil {
		t.Fatalf("load: got %v, %v, want ErrKeystoreLocked alone", got, err)
	}
	if err := s.Save(nil); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("save: got %v, want ErrKeystoreLocked", err)
	}
	if !bytes.Equal(readFile(t), before) || *keys.Key != key {
		t.Fatal("a save with the keychain locked changed the mirror")
	}
	keys.Locked = false
	if got, err := s.Load(); err != nil || !reflect.DeepEqual(got, []Entry{kept}) {
		t.Fatalf("once unlocked: got %v, %v", got, err)
	}
}

// A save records its number before it writes its file. One cut short in
// between leaves the file behind the key, which reads as put back: the copies
// are lost and copied again, rather than an older file ever opening.
func TestASaveCutShortBeforeItsFileLosesTheCopies(t *testing.T) {
	s, keys := newStore(t)
	kept := entry("op://v/i/f", "dummy")
	save(t, s, kept)
	keys.Key.Counter++ // the next save recorded its number, then stopped
	wantLost(t, s, kept)
}

func TestACopyExpiresWithoutARefresh(t *testing.T) {
	s, _ := newStore(t)
	fresh := entry("op://v/i/fresh", "dummy")
	stale := entry("op://v/i/stale", "dummy")
	stale.Refreshed = now.Add(-MaxAge)
	save(t, s, fresh, stale)
	got, err := s.Load()
	if err != nil || len(got) != 1 || got[0].Ref != fresh.Ref {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestDeleteRemovesTheFileAndItsKey(t *testing.T) {
	s, keys := newStore(t)
	save(t, s, entry("op://v/i/f", "dummy"))
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if keys.Key != nil {
		t.Error("the key is still there")
	}
	if got, err := s.Load(); err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

// A delete the keychain refuses changes nothing: the key is never left
// without its file, where it would open an old file put back.
func TestADeleteTheKeychainRefusesLeavesTheMirrorAsItWas(t *testing.T) {
	s, keys := newStore(t)
	kept := entry("op://v/i/f", "dummy")
	save(t, s, kept)
	before := readFile(t)
	keys.Locked = true
	if err := s.Delete(); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("got %v, want ErrKeystoreLocked", err)
	}
	keys.Locked = false
	if !bytes.Equal(readFile(t), before) || keys.Key == nil {
		t.Fatal("a delete the keychain refused changed the mirror")
	}
	if got, err := s.Load(); err != nil || !reflect.DeepEqual(got, []Entry{kept}) {
		t.Fatalf("after: got %v, %v", got, err)
	}
}

// A keychain that locks between reading the key and recording the next
// number stops the save before the file is touched.
func TestAKeychainThatLocksMidSaveLeavesTheMirrorAsItWas(t *testing.T) {
	s, keys := newStore(t)
	kept := entry("op://v/i/f", "dummy")
	save(t, s, kept)
	before, key := readFile(t), *keys.Key
	keys.LockOnSave = true
	if err := s.Save([]Entry{entry("op://v/i/f", "dummy-2")}); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("got %v, want ErrKeystoreLocked", err)
	}
	keys.LockOnSave = false
	if !bytes.Equal(readFile(t), before) || *keys.Key != key {
		t.Fatal("a save the keychain refused changed the mirror")
	}
	if got, err := s.Load(); err != nil || !reflect.DeepEqual(got, []Entry{kept}) {
		t.Fatalf("after: got %v, %v", got, err)
	}
}

// Lost copies that have all expired are nothing to copy again or warn about:
// such a mirror reads as empty, though its file stays until it is deleted.
func TestALostMirrorWhoseCopiesHaveExpiredIsEmpty(t *testing.T) {
	s, keys := newStore(t)
	save(t, s, entry("op://v/i/f", "dummy"))
	keys.OtherBuild = true
	s.Now = func() time.Time { return now.Add(MaxAge) }
	if got, err := s.Load(); err != nil || got != nil {
		t.Fatalf("got %v, %v, want nothing", got, err)
	}
	if exists, err := s.Exists(); !exists || err != nil {
		t.Fatalf("exists: %v, %v", exists, err)
	}
}

// Whether a save could go ahead is the keychain's to say, with no file yet
// too.
func TestReadyAsksTheKeychainEvenWithNoFile(t *testing.T) {
	s, keys := newStore(t)
	if err := s.Ready(); err != nil {
		t.Fatalf("no key yet: %v, want ready, as a save makes one", err)
	}
	keys.Locked = true
	if err := s.Ready(); !errors.Is(err, ErrKeystoreLocked) {
		t.Fatalf("locked: got %v, want ErrKeystoreLocked", err)
	}
	if exists, err := s.Exists(); exists || err != nil {
		t.Fatalf("exists: %v, %v", exists, err)
	}
}
