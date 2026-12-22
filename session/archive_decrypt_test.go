package session

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"errors"
	"testing"

	"github.com/GoCodeAlone/libsignal-go/address"
	"github.com/GoCodeAlone/libsignal-go/protocol"
)

// Build two independent sessions between the same identities, as when a
// delayed message arrives after session replacement.
func archivedConvo(t *testing.T) (*convo, *SessionRecord, *protocol.SignalMessage, []byte, []byte) {
	t.Helper()
	a, astores, _ := preKeyFixture(t, true)
	if _, err := DecryptPreKey(t.Context(), outgoingPreKey(t, a, "session A"), a.aliceAddr, astores, cryptorand.Reader); err != nil {
		t.Fatal(err)
	}
	want := []byte("delayed ordinary message from session A")
	delayed := a.aliceEncrypt(t, want)
	arec, err := a.bobSess.LoadSession(t.Context(), a.aliceAddr)
	if err != nil {
		t.Fatal(err)
	}
	abase := bytes.Clone(arec.CurrentState().AliceBaseKey())
	b, bstores, _ := preKeyFixture(t, true)
	if _, err := DecryptPreKey(t.Context(), outgoingPreKey(t, b, "session B"), b.aliceAddr, bstores, cryptorand.Reader); err != nil {
		t.Fatal(err)
	}
	brec, err := b.bobSess.LoadSession(t.Context(), b.aliceAddr)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(abase, brec.CurrentState().AliceBaseKey()) {
		t.Fatal("fixture did not produce independent session")
	}
	if err := arec.PromoteState(brec.CurrentState()); err != nil {
		t.Fatal(err)
	}
	return a, arec, delayed, want, abase
}

func TestDecryptPromotesAuthenticatedArchivedSession(t *testing.T) {
	for _, mode := range []string{"normal", "archive-only", "corrupt-first"} {
		t.Run(mode, func(t *testing.T) {
			c, rec, delayed, want, abase := archivedConvo(t)
			switch mode {
			case "archive-only":
				if err := rec.ArchiveCurrentState(); err != nil {
					t.Fatal(err)
				}
			case "corrupt-first":
				rec.previousSessions = append([][]byte{{0xff}}, rec.previousSessions...)
			}
			previousCount := rec.PreviousSessionCount()
			store := &aliasSessionStore{record: rec}
			got, err := Decrypt(t.Context(), delayed, c.aliceAddr, store, cryptorand.Reader)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("archived ordinary message did not decrypt: %v", err)
			}
			if !bytes.Equal(store.record.CurrentState().AliceBaseKey(), abase) {
				t.Fatal("authenticated matching archive not promoted")
			}
			expectedCount := previousCount
			if mode == "archive-only" {
				expectedCount--
			}
			if store.record.PreviousSessionCount() != expectedCount {
				t.Fatal("archive management changed unrelated previous sessions")
			}

			saved, err := store.record.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decrypt(t.Context(), delayed, c.aliceAddr, store, cryptorand.Reader); !errors.Is(err, ErrDuplicateMessage) {
				t.Fatalf("duplicate should be terminal: %v", err)
			}
			after, err := store.record.Serialize()
			if err != nil || !bytes.Equal(saved, after) {
				t.Fatal("duplicate mutated session record")
			}
			// Move the successfully used state back into the archives. Replaying it
			// must remain terminal and must not promote a duplicate.
			if err := store.record.PromoteOldSession(0); err != nil {
				t.Fatal(err)
			}
			saved, err = store.record.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decrypt(t.Context(), delayed, c.aliceAddr, store, cryptorand.Reader); !errors.Is(err, ErrDuplicateMessage) {
				t.Fatalf("archived duplicate should be terminal: %v", err)
			}
			after, err = store.record.Serialize()
			if err != nil || !bytes.Equal(saved, after) {
				t.Fatal("archived duplicate mutated session record")
			}

		})
	}
}

var errArchiveStoreFailure = errors.New("synthetic store failure")

type failingArchiveStore struct{ *aliasSessionStore }

func (s failingArchiveStore) StoreSession(context.Context, address.ProtocolAddress, *SessionRecord) error {
	return errArchiveStoreFailure
}

func TestDecryptArchiveFailureLeavesAliasedRecordUnchanged(t *testing.T) {
	for _, mode := range []string{"bad MAC", "store failure"} {
		t.Run(mode, func(t *testing.T) {
			c, rec, delayed, _, _ := archivedConvo(t)
			original, err := rec.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			alias := &aliasSessionStore{record: rec}
			var store Store = alias
			if mode == "bad MAC" {
				delayed = tamperBody(t, delayed)
			} else {
				store = failingArchiveStore{alias}
			}
			got, err := Decrypt(t.Context(), delayed, c.aliceAddr, store, cryptorand.Reader)
			if err == nil || len(got) != 0 {
				t.Fatal("failed archived decryption returned plaintext")
			}
			if mode == "store failure" && !errors.Is(err, errArchiveStoreFailure) {
				t.Fatalf("fixture did not reach actual persistence failure: %v", err)
			}

			after, err := alias.record.Serialize()
			if err != nil || !bytes.Equal(original, after) {
				t.Fatal("failed archive attempt mutated aliased record")
			}
		})
	}
}
