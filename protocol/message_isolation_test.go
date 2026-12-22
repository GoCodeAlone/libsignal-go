package protocol

import (
	"bytes"
	"testing"
)

func mutateCopy(t *testing.T, getter func() []byte) {
	t.Helper()
	original := bytes.Clone(getter())
	copyBytes := getter()
	if len(copyBytes) == 0 {
		t.Fatal("empty fixture")
	}
	copyBytes[0] ^= 1
	if !bytes.Equal(getter(), original) {
		t.Error("getter exposes mutable message bytes")
	}
}

func TestSignalMessageStorageIsolation(t *testing.T) {
	sender := fixedKeyPair(t, 2).PublicKey
	receiver := fixedKeyPair(t, 3).PublicKey
	mac := newMACKey(5)
	body, pqr, addresses := []byte("encrypted"), []byte("pqr"), []byte("addresses")
	msg, err := NewSignalMessage(CurrentVersion, mac, fixedKeyPair(t, 1).PublicKey, 1, 0, body, sender, receiver, pqr, addresses)
	if err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(msg.Serialize())
	body[0] ^= 1
	pqr[0] ^= 1
	addresses[0] ^= 1
	if !bytes.Equal(msg.Body(), []byte("encrypted")) || !bytes.Equal(msg.PQRatchet(), []byte("pqr")) || !bytes.Equal(msg.Serialize(), wire) {
		t.Error("constructor aliases input")
	}
	parsed, err := DeserializeSignalMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire[0] ^= 1
	for _, m := range []*SignalMessage{msg, parsed} {
		mutateCopy(t, m.Body)
		mutateCopy(t, m.PQRatchet)
		mutateCopy(t, m.Serialize)
		ok, err := m.VerifyMAC(sender, receiver, mac)
		if !ok || err != nil {
			t.Error("mutating getter result changed authenticated wire")
		}
	}
}

func TestPreKeyMessageStorageIsolation(t *testing.T) {
	sender := fixedKeyPair(t, 2).PublicKey
	receiver := fixedKeyPair(t, 3).PublicKey
	inner, err := NewSignalMessage(CurrentVersion, newMACKey(5), fixedKeyPair(t, 1).PublicKey, 1, 0, []byte("body"), sender, receiver, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct := []byte("kyber")
	msg, err := NewPreKeySignalMessage(CurrentVersion, 1, u32(2), 3, u32(4), ct, sender, receiver, inner)
	if err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(msg.Serialize())
	*inner = SignalMessage{}
	ct[0] ^= 1
	if !bytes.Equal(msg.KyberCiphertext(), []byte("kyber")) || !bytes.Equal(msg.Serialize(), wire) || msg.Message().Counter() != 1 {
		t.Error("constructor aliases caller object")
	}
	parsed, err := DeserializePreKeySignalMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire[0] ^= 1
	for _, m := range []*PreKeySignalMessage{msg, parsed} {
		mutateCopy(t, m.KyberCiphertext)
		mutateCopy(t, m.Serialize)
		*m.Message() = SignalMessage{}
		if m.Message().Counter() != 1 {
			t.Error("wrapper exposes mutable inner object")
		}
	}
}

func TestSenderKeyMessageStorageIsolation(t *testing.T) {
	key := fixedKeyPair(t, 2)
	body := []byte("encrypted")
	msg, err := NewSenderKeyMessage(testDistributionID(), 1, 2, body, &fixedReader{b: 4}, key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(msg.Serialized())
	body[0] ^= 1
	if !bytes.Equal(msg.Ciphertext(), []byte("encrypted")) {
		t.Error("constructor aliases ciphertext")
	}
	parsed, err := DeserializeSenderKeyMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire[0] ^= 1
	for _, m := range []*SenderKeyMessage{msg, parsed} {
		mutateCopy(t, m.Ciphertext)
		mutateCopy(t, m.Serialized)
		if !m.VerifySignature(key.PublicKey) {
			t.Error("mutating getter result changed signed wire")
		}
	}
}

type mutatingRandomReader struct {
	fixedReader
	mutate func()
}

func (r *mutatingRandomReader) Read(p []byte) (int, error) {
	r.mutate()
	return r.fixedReader.Read(p)
}

func TestSenderKeySigningInputSnapshot(t *testing.T) {
	key := fixedKeyPair(t, 2)
	body := []byte("encrypted")
	rng := &mutatingRandomReader{fixedReader: fixedReader{b: 4}, mutate: func() { body[0] ^= 1 }}
	msg, err := NewSenderKeyMessage(testDistributionID(), 1, 2, body, rng, key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := DeserializeSenderKeyMessage(msg.Serialized())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg.Ciphertext(), parsed.Ciphertext()) || !msg.VerifySignature(key.PublicKey) {
		t.Fatal("signed ciphertext differs from parsed ciphertext after caller callback")
	}
}
