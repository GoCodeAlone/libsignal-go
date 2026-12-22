package session

import (
	"bytes"
	cryptorand "crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestEncryptFailureLeavesAliasedSessionUnchanged(t *testing.T) {
	for _, failure := range []string{"stale", "untrusted", "store"} {
		t.Run(failure, func(t *testing.T) {
			c := setupConvo(t)
			rec, err := c.aliceSess.LoadSession(t.Context(), c.bobAddr)
			if err != nil {
				t.Fatal(err)
			}
			original, err := rec.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			alias := &aliasSessionStore{record: rec}
			var store Store = alias
			var clock Clock
			var expected error
			switch failure {
			case "stale":
				clock = func() time.Time { return time.Now().Add(MaxUnacknowledgedSessionAge + time.Hour) }
				expected = ErrSessionNotFound
			case "untrusted":
				c.aliceID.trustAll = false
				delete(c.aliceID.trusted, c.bobAddr.String())
				expected = ErrUntrustedIdentity
			case "store":
				store = failingArchiveStore{alias}
				expected = errArchiveStoreFailure
			}
			signal, prekey, err := Encrypt(t.Context(), []byte("synthetic failed send"), c.bobAddr, store, c.aliceID, clock, cryptorand.Reader)
			if !errors.Is(err, expected) || signal != nil || prekey != nil {
				t.Fatalf("fixture failed to reach %s: %v", failure, err)
			}
			after, err := rec.Serialize()
			if err != nil || !bytes.Equal(original, after) || alias.record != rec {
				t.Fatal("failed encryption mutated host-owned live record")
			}
			// Reset the synthetic rejection and retry against the original live record.
			c.aliceID.trustAll = true
			plaintext := []byte("successful retry")
			signal, prekey, err = Encrypt(t.Context(), plaintext, c.bobAddr, alias, c.aliceID, nil, cryptorand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if prekey != nil {
				signal = prekey.Message()
			}
			if signal == nil {
				t.Fatal("missing successful ciphertext")
			}
			got := c.bobDecrypt(t, signal)
			if !bytes.Equal(got, plaintext) {
				t.Fatal("retry plaintext mismatch")
			}
			if alias.record == rec {
				t.Fatal("successful send committed caller-owned record instead of independent replacement")
			}
			after, err = rec.Serialize()
			if err != nil || !bytes.Equal(original, after) {
				t.Fatal("successful replacement mutated old caller-owned record")
			}
		})
	}
}
