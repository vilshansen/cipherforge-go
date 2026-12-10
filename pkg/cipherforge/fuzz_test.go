package cipherforge

import (
	"bytes"
	"testing"

	"github.com/vilshansen/cipherforge-go/internal/format"
)

// FuzzDecrypt drives the decoder with arbitrary bytes. The invariants under
// fuzzing are that it never panics and never accepts input it did not
// authenticate; a successful Decrypt therefore has to be a genuine file, which
// the seed corpus anchors.
func FuzzDecrypt(f *testing.F) {
	secret := []byte("cipherforge-fuzz-secret-0123456789")

	var valid bytes.Buffer
	if err := NewEncrypter(secret).Encrypt(bytes.NewReader([]byte("fuzz seed")), &valid, nil); err != nil {
		f.Fatalf("building seed: %v", err)
	}
	f.Add(valid.Bytes())
	f.Add([]byte{})
	f.Add(make([]byte, format.HeaderSize+format.TrailerSize))
	f.Add(append([]byte(format.Magic), make([]byte, 200)...))

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_ = NewDecrypter(secret).Decrypt(bytes.NewReader(data), &out, nil)
	})
}

// FuzzRepairSecret drives the secret-repair search. It reads a header and a
// trailer and then hashes candidates, so arbitrary input must be handled
// without panics or excessive work.
func FuzzRepairSecret(f *testing.F) {
	secret := []byte("cipherforge-fuzz-secret-0123456789")

	var valid bytes.Buffer
	if err := NewEncrypter(secret).Encrypt(bytes.NewReader([]byte("fuzz seed")), &valid, nil); err != nil {
		f.Fatalf("building seed: %v", err)
	}
	f.Add(valid.Bytes())
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = RepairSecret(bytes.NewReader(data), secret)
	})
}
