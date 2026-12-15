// Package mirror is the hub's copy of secrets you chose, so it can answer
// any paired machine's requests for them, after your Allow, without asking
// 1Password (#37). The copy is
// one file in the state folder, sealed with AES-256-GCM, and its key lives in
// the system's keystore: the login keychain on a Mac.
//
// Values are read when a request uses them, never kept: the helper opens the
// file for each request and drops what it doesn't need.
//
// The key belongs to the build of credlock that made it. Another build,
// including the next version of credlock, can't read it without the
// keychain's password, and credlock never asks for that: a dialog that any
// program can provoke would teach people to type their password for whoever
// asks. A build that can't read the key treats the copies as lost, makes a
// key of its own the next time it saves, and the copies are read from
// 1Password again after an Allow. So credlock only ever seals with a key it
// made: another program can replace the key, which loses the copies, but it
// can't get credlock to seal with one it knows. The key is found in the
// login keychain alone, by its path, never through the default keychain or
// the search list, which any program running as you can point at a keychain
// whose password it knows.
//
// That is why the file lists what it holds in the clear, beside the sealed
// copies: accounts and references, never values. The list is what a new
// build copies again.
package mirror

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/cdmckay/credlock/internal/state"
)

// File is the mirror's name in the state folder.
const File = "mirror"

// MaxAge is how long a copy lasts without a refresh from 1Password. A
// rotated secret's copy goes stale, so it can't be served forever.
const MaxAge = 30 * 24 * time.Hour

// Entry is one secret kept for paired machines.
type Entry struct {
	Account   string    `json:"account"`
	Ref       string    `json:"ref"`
	Value     string    `json:"value,omitempty"`
	Added     time.Time `json:"added"`
	Refreshed time.Time `json:"refreshed"` // the last read from 1Password
	// Lost is a copy this build of credlock can't read, such as one an
	// older build kept: what the mirror held, with no value, waiting to be
	// read from 1Password again.
	Lost bool `json:"lost,omitempty"`
}

// Key is the file's key and the write counter kept with it.
type Key struct {
	Secret [32]byte
	// Counter is the number of the last file written. A file numbered lower
	// is an older one put back, and is refused.
	Counter uint64
}

// Keys is where the key lives. None of its methods ever asks anyone.
type Keys interface {
	// Load gives the key: ErrNoKey when there is none, ErrOtherBuild when
	// there is one this build can't read, ErrKeystoreLocked when nothing can
	// be read for now.
	Load() (Key, error)
	// Save updates the key this build loaded: ErrNoKey when it has gone
	// since, never adding one, as the key has already sealed the file, and
	// ErrKeystoreLocked when it can't be written for now.
	Save(Key) error
	// Replace puts a new key in place of whatever is there, readable by this
	// build alone.
	Replace(Key) error
	// Delete removes the key; none is no error.
	Delete() error
}

var (
	// ErrNoKey is a keystore without the mirror's key.
	ErrNoKey = errors.New("no mirror key")
	// ErrOtherBuild is a key this build of credlock can't read: another
	// build made it, as an upgrade leaves it, or another program replaced it.
	ErrOtherBuild = errors.New("its key was made by another build of credlock, as an upgrade leaves it, or replaced by another program")
	// ErrKeystoreLocked is a keystore that can't be read for now, such as a
	// locked login keychain. It passes: nothing is lost or replaced.
	ErrKeystoreLocked = errors.New("the login keychain is locked, so the mirror can't be read for now")
	// ErrLost is a mirror whose copies this build can't read. Load gives
	// what they were, marked Lost, and the next save makes a new key.
	ErrLost = errors.New("this credlock can't read the mirror's copies")
	// ErrNumberNotKept is a save whose file is in place and opens, but whose
	// number the keystore didn't take, as when the login keychain locks
	// between the two. It is kept as a crash there would leave it, and the
	// next save numbers past it.
	ErrNumberNotKept = errors.New("the copies are saved, but the login keychain locked before it recorded their number")
)

// lost says why the copies can't be read, and what to do.
func lost(why string) error {
	return fmt.Errorf("%w: %s. Run credlock hub mirror at this Mac to read them from 1Password again", ErrLost, why)
}

// The file: a header, the list of what it holds in the clear, then the
// entries sealed with the key. The header is authenticated with them, so its
// counter can't be changed either. The list isn't: it's only used when the
// sealed entries can't be read, and is shown in the approval window then.
const (
	magic     = "credlock mirror\n"
	version   = 2
	headerLen = len(magic) + 1 + 8
)

type contents struct {
	Entries []Entry `json:"entries"`
}

// file is a mirror file taken apart.
type file struct {
	header  []byte
	counter uint64
	listed  []Entry // the list in the clear, without values
	sealed  []byte  // nonce and ciphertext
}

// Store is the mirror file and its key.
type Store struct {
	Keys Keys
	Now  func() time.Time
}

// Load reads every copy that hasn't expired. A store with no file is empty.
// When this build can't read the copies, it gives what they were, marked
// Lost, with an error wrapping ErrLost; ErrKeystoreLocked is no loss, and
// gives nothing.
func (s *Store) Load() ([]Entry, error) {
	data, err := state.ReadFile(File)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f, err := parse(data)
	if err != nil {
		return nil, err
	}
	// Copies that have all expired are nothing to copy again, nor to warn
	// about: they couldn't be served anyway.
	gone := func(why string) ([]Entry, error) {
		listed := s.live(f.listed, true)
		if len(listed) == 0 {
			return nil, nil
		}
		return listed, lost(why)
	}
	key, err := s.Keys.Load()
	switch {
	case errors.Is(err, ErrNoKey):
		return gone("its key is gone from the login keychain")
	case errors.Is(err, ErrOtherBuild):
		return gone(err.Error())
	case err != nil:
		return nil, err
	}
	plain, err := f.open(key.Secret)
	if err != nil {
		return gone("its file doesn't match its key: damaged, or changed by something else")
	}
	if f.counter < key.Counter {
		return gone(fmt.Sprintf("its file is older than the last one written (number %d, not %d): an old copy was put back", f.counter, key.Counter))
	}
	var c contents
	if err := json.Unmarshal(plain, &c); err != nil {
		return gone("its file is damaged")
	}
	return s.live(c.Entries, false), nil
}

// live drops the copies that have expired; lose marks the rest Lost.
func (s *Store) live(entries []Entry, lose bool) []Entry {
	now := s.now()
	var out []Entry
	for _, e := range entries {
		if now.Sub(e.Refreshed) >= MaxAge {
			continue
		}
		if lose {
			e.Value, e.Lost = "", true
		}
		out = append(out, e)
	}
	return out
}

// Save replaces every copy with entries, under a new number. When this build
// can't read the key, or there is none, it makes a new one: it never seals
// with a key it found.
func (s *Store) Save(entries []Entry) error {
	key, err := s.Keys.Load()
	switch {
	case err == nil:
		// Past the last file this key sealed, too: a save that stopped
		// after writing the file and before the key left the file ahead.
		key.Counter = max(key.Counter, s.sealedCounter(key)) + 1
		if err := s.write(entries, key); err != nil {
			return err
		}
		if err := s.Keys.Save(key); errors.Is(err, ErrKeystoreLocked) {
			// The file opens with the key as it stands: the save is done.
			return ErrNumberNotKept
		} else if err != nil {
			return err
		}
		return nil
	case errors.Is(err, ErrNoKey), errors.Is(err, ErrOtherBuild):
		fresh := Key{Counter: 1}
		if _, err := rand.Read(fresh.Secret[:]); err != nil {
			return err
		}
		if err := s.Keys.Replace(fresh); err != nil {
			return err
		}
		return s.write(entries, fresh)
	}
	return err
}

// sealedCounter is the number of the file key sealed, or 0 for any other.
func (s *Store) sealedCounter(key Key) uint64 {
	data, err := state.ReadFile(File)
	if err != nil {
		return 0
	}
	f, err := parse(data)
	if err != nil {
		return 0
	}
	if _, err := f.open(key.Secret); err != nil {
		return 0
	}
	return f.counter
}

func (s *Store) write(entries []Entry, key Key) error {
	plain, err := json.Marshal(contents{Entries: entries})
	if err != nil {
		return err
	}
	listed := make([]Entry, len(entries))
	for i, e := range entries {
		e.Value = ""
		listed[i] = e
	}
	list, err := json.Marshal(listed)
	if err != nil {
		return err
	}
	data, err := seal(list, plain, key)
	if err != nil {
		return err
	}
	return state.WriteFile(File, data)
}

// Ready says whether a save could go ahead now: ErrKeystoreLocked, or
// another keystore error, when it couldn't, whether or not there is a file.
func (s *Store) Ready() error {
	_, err := s.Keys.Load()
	if errors.Is(err, ErrNoKey) || errors.Is(err, ErrOtherBuild) {
		return nil // a save makes a new key
	}
	return err
}

// Exists says whether there is a mirror file, whatever it holds.
func (s *Store) Exists() (bool, error) {
	_, err := state.ReadFile(File)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Delete removes the file and its key.
func (s *Store) Delete() error {
	if err := state.Remove(File); err != nil {
		return err
	}
	return s.Keys.Delete()
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func seal(list, plain []byte, key Key) ([]byte, error) {
	aead, err := newAEAD(key.Secret)
	if err != nil {
		return nil, err
	}
	header := make([]byte, headerLen)
	copy(header, magic)
	header[len(magic)] = version
	binary.BigEndian.PutUint64(header[len(magic)+1:], key.Counter)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{}, header...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(list)))
	out = append(out, list...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plain, header), nil
}

func parse(data []byte) (file, error) {
	if len(data) < headerLen+4 || string(data[:len(magic)]) != magic {
		return file{}, errors.New("the mirror file isn't one credlock wrote: delete it, or turn hub mode off and on")
	}
	if v := data[len(magic)]; v != version {
		return file{}, fmt.Errorf("the mirror file is format %d, which this credlock can't read: run the credlock that wrote it, or turn hub mode off and on to start over", v)
	}
	f := file{header: data[:headerLen], counter: binary.BigEndian.Uint64(data[len(magic)+1 : headerLen])}
	n := uint64(binary.BigEndian.Uint32(data[headerLen:]))
	rest := data[headerLen+4:]
	if n > uint64(len(rest)) {
		return file{}, errors.New("the mirror file is cut short: delete it, or turn hub mode off and on")
	}
	if err := json.Unmarshal(rest[:n], &f.listed); err != nil {
		return file{}, errors.New("the mirror file's list is damaged: delete it, or turn hub mode off and on")
	}
	f.sealed = rest[n:]
	return f, nil
}

func (f file) open(secret [32]byte) ([]byte, error) {
	aead, err := newAEAD(secret)
	if err != nil {
		return nil, err
	}
	if len(f.sealed) < aead.NonceSize() {
		return nil, errors.New("cut short")
	}
	nonce := f.sealed[:aead.NonceSize()]
	return aead.Open(nil, nonce, f.sealed[aead.NonceSize():], f.header)
}

func newAEAD(secret [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(secret[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Memory keeps the key in memory: for tests, and nothing else.
type Memory struct {
	Key *Key
	// OtherBuild makes Load report ErrOtherBuild, as after an upgrade, until
	// a Replace.
	OtherBuild bool
	// Locked makes everything report ErrKeystoreLocked.
	Locked bool
	// LockOnSave makes Save alone report ErrKeystoreLocked, as when the
	// keychain locks between a load and a save.
	LockOnSave bool
}

// Load gives the key.
func (m *Memory) Load() (Key, error) {
	switch {
	case m.Locked:
		return Key{}, ErrKeystoreLocked
	case m.Key == nil:
		return Key{}, ErrNoKey
	case m.OtherBuild:
		return Key{}, ErrOtherBuild
	}
	return *m.Key, nil
}

// Save stores the key, as the build that made it.
func (m *Memory) Save(k Key) error {
	switch {
	case m.Locked, m.LockOnSave:
		return ErrKeystoreLocked
	case m.Key == nil:
		return ErrNoKey
	case m.OtherBuild:
		return ErrOtherBuild
	}
	m.Key = &k
	return nil
}

// Replace stores a new key, which this build can read.
func (m *Memory) Replace(k Key) error {
	if m.Locked {
		return ErrKeystoreLocked
	}
	m.Key, m.OtherBuild = &k, false
	return nil
}

// Delete forgets the key.
func (m *Memory) Delete() error { m.Key, m.OtherBuild = nil, false; return nil }
