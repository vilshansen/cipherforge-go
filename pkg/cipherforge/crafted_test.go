package cipherforge

// This file is the regression suite for everything the decoder is supposed to
// refuse. Each case starts from a valid ciphertext, applies one attacker-style
// edit, and asserts that Decrypt rejects it without producing plaintext.
//
// The cases are deliberately explicit rather than generated: a failure names the
// exact property that regressed (segment ordering, header binding, truncation,
// key commitment, and so on).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand"
	"strings"
	"testing"

	"github.com/vilshansen/cipherforge-go/internal/crypto"
	"github.com/vilshansen/cipherforge-go/internal/format"
)

const craftedSecretLiteral = "cipherforge-crafted-secret-0123456789"

// craftedFile returns a valid three-segment .cfo (two full 1 MiB segments plus a
// short tail) and the secret it was encrypted with. The first two segments have
// identical lengths so that a swap is a meaningful attack.
func craftedFile(t *testing.T) ([]byte, []byte) {
	t.Helper()

	secret := []byte(craftedSecretLiteral)
	plaintext := append(bytes.Repeat([]byte("A"), format.SegmentSize),
		append(bytes.Repeat([]byte("B"), format.SegmentSize), []byte("tail")...)...)

	var out bytes.Buffer
	if err := NewEncrypter(secret).Encrypt(bytes.NewReader(plaintext), &out, nil); err != nil {
		t.Fatalf("building crafted fixture: %v", err)
	}
	return out.Bytes(), secret
}

// segmentBounds returns the [start,end) offsets of each length-prefixed segment
// blob in a valid file.
func segmentBounds(t *testing.T, file []byte) [][2]int {
	t.Helper()

	var bounds [][2]int
	off := format.HeaderSize
	end := len(file) - format.TrailerSize
	for off+8 <= end {
		n := binary.BigEndian.Uint64(file[off:])
		// A segment is at least the 16-byte GCM tag.
		if n < 16 || off+8+int(n) > end {
			t.Fatalf("fixture segment at %d has impossible length %d", off, n)
		}
		bounds = append(bounds, [2]int{off, off + 8 + int(n)})
		off += 8 + int(n)
	}
	if off != end {
		t.Fatalf("fixture segments end at %d, trailer starts at %d", off, end)
	}
	return bounds
}

func decryptBytes(file, secret []byte) ([]byte, error) {
	var out bytes.Buffer
	err := NewDecrypter(secret).Decrypt(bytes.NewReader(file), &out, nil)
	return out.Bytes(), err
}

// TestCraftedFileMutations is the core anti-tamper matrix.
func TestCraftedFileMutations(t *testing.T) {
	valid, secret := craftedFile(t)
	segs := segmentBounds(t, valid)
	if len(segs) != 3 {
		t.Fatalf("fixture has %d segments, want 3", len(segs))
	}

	// A second file under the same secret but a different salt, used for
	// cross-file splicing.
	otherValid, _ := craftedFile(t)
	otherSegs := segmentBounds(t, otherValid)

	cases := []struct {
		name       string
		mutate     func([]byte) []byte
		wantSub    string // optional substring the error must contain
		wantNoLeak bool   // true when the failure must precede all payload work
	}{
		{
			name:   "flip one ciphertext bit",
			mutate: func(f []byte) []byte { f[segs[0][0]+24] ^= 0x01; return f },
		},
		{
			name:   "flip a segment length prefix",
			mutate: func(f []byte) []byte { f[segs[1][0]+7] ^= 0x01; return f },
		},
		{
			name: "zero a segment length",
			mutate: func(f []byte) []byte {
				binary.BigEndian.PutUint64(f[segs[0][0]:], 0)
				return f
			},
			wantSub: "corrupt segment",
		},
		{
			name: "segment length above the 1 MiB ceiling",
			mutate: func(f []byte) []byte {
				binary.BigEndian.PutUint64(f[segs[0][0]:], uint64(format.SegmentSize+17))
				return f
			},
			wantSub: "corrupt segment",
		},
		{
			name: "swap two equal-length segments",
			mutate: func(f []byte) []byte {
				a, b := segs[0], segs[1]
				tmp := append([]byte(nil), f[a[0]:a[1]]...)
				copy(f[a[0]:a[1]], f[b[0]:b[1]])
				copy(f[b[0]:b[1]], tmp)
				return f
			},
		},
		{
			name: "duplicate a segment into another index",
			mutate: func(f []byte) []byte {
				copy(f[segs[1][0]:segs[1][1]], f[segs[0][0]:segs[0][1]])
				return f
			},
		},
		{
			name: "drop the trailing segment but keep the trailer",
			mutate: func(f []byte) []byte {
				out := append([]byte(nil), f[:segs[2][0]]...)
				return append(out, f[len(f)-format.TrailerSize:]...)
			},
		},
		{
			name: "zero the segment count",
			mutate: func(f []byte) []byte {
				binary.BigEndian.PutUint64(f[len(f)-format.TrailerSize:], 0)
				return f
			},
			wantSub:    "authentication failed",
			wantNoLeak: true,
		},
		{
			name: "increment the segment count",
			mutate: func(f []byte) []byte {
				at := len(f) - format.TrailerSize
				n := binary.BigEndian.Uint64(f[at:])
				binary.BigEndian.PutUint64(f[at:], n+1)
				return f
			},
			wantSub:    "authentication failed",
			wantNoLeak: true,
		},
		{
			name: "segment count above the GCM per-key bound",
			mutate: func(f []byte) []byte {
				binary.BigEndian.PutUint64(f[len(f)-format.TrailerSize:], format.MaxSegments+1)
				return f
			},
			wantSub:    "exceeds limit",
			wantNoLeak: true,
		},
		{
			name:       "flip the file salt",
			mutate:     func(f []byte) []byte { f[15] ^= 0x01; return f },
			wantSub:    "authentication failed",
			wantNoLeak: true,
		},
		{
			name:       "flip the nonce prefix",
			mutate:     func(f []byte) []byte { f[31] ^= 0x01; return f },
			wantSub:    "authentication failed",
			wantNoLeak: true,
		},
		{
			name:       "set the reserved flags",
			mutate:     func(f []byte) []byte { f[14] = 0x01; return f },
			wantSub:    "unsupported format flags",
			wantNoLeak: true,
		},
		{
			name:       "switch to an unknown suite",
			mutate:     func(f []byte) []byte { f[13] = 0x02; return f },
			wantSub:    "unsupported encryption suite",
			wantNoLeak: true,
		},
		{
			name:       "change the format version",
			mutate:     func(f []byte) []byte { f[9] ^= 0x01; return f },
			wantSub:    "unsupported file version",
			wantNoLeak: true,
		},
		{
			name:       "corrupt the magic",
			mutate:     func(f []byte) []byte { f[0] ^= 0x01; return f },
			wantSub:    "not a .cfo file",
			wantNoLeak: true,
		},
		{
			name:       "flip the trailer HMAC",
			mutate:     func(f []byte) []byte { f[len(f)-64] ^= 0x01; return f },
			wantSub:    "authentication failed",
			wantNoLeak: true,
		},
		{
			name:       "flip the key commitment",
			mutate:     func(f []byte) []byte { f[len(f)-32] ^= 0x01; return f },
			wantSub:    "key commitment verification failed",
			wantNoLeak: true,
		},
		{
			// Appending shifts the trailer window, so the bytes read as a
			// segment count are arbitrary: the count bound or the HMAC rejects
			// it. Either way the file never reaches the payload.
			name:       "append bytes after the trailer",
			mutate:     func(f []byte) []byte { return append(f, 0xDE, 0xAD, 0xBE, 0xEF) },
			wantNoLeak: true,
		},
		{
			name: "insert bytes before the trailer",
			mutate: func(f []byte) []byte {
				out := append([]byte(nil), f[:len(f)-format.TrailerSize]...)
				out = append(out, 0, 0, 0, 0)
				return append(out, f[len(f)-format.TrailerSize:]...)
			},
		},
		{
			name: "splice a segment from another file with the same secret",
			mutate: func(f []byte) []byte {
				copy(f[segs[0][0]:segs[0][1]], otherValid[otherSegs[0][0]:otherSegs[0][1]])
				return f
			},
		},
		{
			name: "substitute the whole header from another file",
			mutate: func(f []byte) []byte {
				copy(f[:format.HeaderSize], otherValid[:format.HeaderSize])
				return f
			},
			wantSub: "authentication failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := tc.mutate(append([]byte(nil), valid...))
			got, err := decryptBytes(tampered, secret)
			if err == nil {
				t.Fatalf("Decrypt accepted a tampered file and produced %d plaintext bytes", len(got))
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantSub)
			}
			// A file-level failure must be caught before any plaintext is
			// emitted. Payload-level failures (a tampered segment) may leave the
			// intact leading segments with the caller, which is why the CLI
			// stages output instead of streaming it.
			if tc.wantNoLeak && len(got) != 0 {
				t.Fatalf("wrote %d plaintext bytes before the file was authenticated", len(got))
			}
			if len(got) > 3*format.SegmentSize {
				t.Fatalf("leaked %d plaintext bytes, more than the fixture contains", len(got))
			}
		})
	}
}

// TestDecryptWritesNothingWhenFileAuthenticationFails pins the property the CLI
// relies on for staging: a file-level failure never releases plaintext.
func TestDecryptWritesNothingWhenFileAuthenticationFails(t *testing.T) {
	valid, secret := craftedFile(t)

	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"trailer HMAC", func(f []byte) { f[len(f)-64] ^= 0x01 }},
		{"key commitment", func(f []byte) { f[len(f)-32] ^= 0x01 }},
		{"salt", func(f []byte) { f[15] ^= 0x01 }},
		{"nonce prefix", func(f []byte) { f[31] ^= 0x01 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := append([]byte(nil), valid...)
			tc.mutate(tampered)

			got, err := decryptBytes(tampered, secret)
			if err == nil {
				t.Fatal("expected rejection")
			}
			if len(got) != 0 {
				t.Fatalf("wrote %d plaintext bytes before authenticating the file", len(got))
			}
		})
	}
}

func TestWrongSecretIsAnAuthenticationFailure(t *testing.T) {
	valid, _ := craftedFile(t)

	got, err := decryptBytes(valid, []byte("some-other-secret-that-is-long-enough"))
	if err == nil {
		t.Fatal("expected an authentication failure")
	}
	if !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("error = %v, want ErrAuthenticationFailed", err)
	}
	if !isSecretError(err) {
		t.Fatal("a trailer-authentication failure must be classified as a secret error")
	}
	if len(got) != 0 {
		t.Fatalf("wrong secret produced %d plaintext bytes", len(got))
	}
}

// TestPayloadTamperingIsInvalidFormat confirms the error classification the CLI
// uses for its exit codes: once the trailer authenticates, a segment failure is
// corruption/tampering, not a wrong secret.
func TestPayloadTamperingIsInvalidFormat(t *testing.T) {
	valid, secret := craftedFile(t)
	valid[format.HeaderSize+24] ^= 0x01

	_, err := decryptBytes(valid, secret)
	if err == nil {
		t.Fatal("expected rejection")
	}
	if !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("error = %v, want ErrInvalidFormat", err)
	}
	if isSecretError(err) {
		t.Fatal("payload tampering must not be classified as a secret error")
	}
}

// TestRandomSingleBitFlipsRejected gives the mutation matrix a probabilistic
// companion: every single-bit edit of a valid file must be rejected, and none
// may panic. The PRNG is seeded so a failure is reproducible.
func TestRandomSingleBitFlipsRejected(t *testing.T) {
	// A smaller fixture keeps the test fast; one full segment plus a tail is
	// enough to exercise both the segment and trailer paths.
	secret := []byte(craftedSecretLiteral)
	plaintext := append(bytes.Repeat([]byte("A"), format.SegmentSize), []byte("tail")...)
	var buf bytes.Buffer
	if err := NewEncrypter(secret).Encrypt(bytes.NewReader(plaintext), &buf, nil); err != nil {
		t.Fatalf("building fixture: %v", err)
	}
	valid := buf.Bytes()

	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 250; i++ {
		tampered := append([]byte(nil), valid...)
		at := rng.Intn(len(tampered))
		tampered[at] ^= 1 << uint(rng.Intn(8))

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("flipping byte %d panicked: %v", at, r)
				}
			}()
			if _, err := decryptBytes(tampered, secret); err == nil {
				t.Fatalf("flip of byte %d was accepted", at)
			}
		}()
	}
}

func TestEncryptRejectsShortSecret(t *testing.T) {
	short := []byte("password123") // 11 bytes
	if len(short) >= crypto.MinSecretLength {
		t.Fatal("fixture must be shorter than the minimum")
	}

	var out bytes.Buffer
	err := NewEncrypter(short).Encrypt(bytes.NewReader([]byte("x")), &out, nil)
	if !errors.Is(err, ErrWeakSecret) {
		t.Fatalf("error = %v, want ErrWeakSecret", err)
	}
	if out.Len() != 0 {
		t.Fatalf("a rejected encryption wrote %d bytes", out.Len())
	}
}

// TestV9RejectsV8Files pins the clean break: a file whose header says v8 is
// rejected with an invalid-format error rather than being guessed at.
func TestV9RejectsV8Files(t *testing.T) {
	valid, secret := craftedFile(t)
	// Header layout: magic(9) then version(4) at offset 9.
	binary.BigEndian.PutUint32(valid[9:13], 8)

	_, err := decryptBytes(valid, secret)
	if err == nil {
		t.Fatal("expected a v8 file to be rejected by the v9 decoder")
	}
	if !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("error = %v, want ErrInvalidFormat", err)
	}
	if !strings.Contains(err.Error(), "unsupported file version 8") {
		t.Fatalf("error = %q, want it to name the unsupported version", err)
	}
}

// TestBuildAADBindsSegmentIndex pins the v9 AAD layout: it contains only the
// segment index, so a tag cannot be replayed at another position.
func TestBuildAADBindsSegmentIndex(t *testing.T) {
	aad := make([]byte, format.AADSize)
	buildAAD(aad, 7)

	if len(aad) != 8 {
		t.Fatalf("AAD is %d bytes, want 8", len(aad))
	}
	if got := binary.BigEndian.Uint64(aad); got != 7 {
		t.Errorf("segment index = %d, want 7", got)
	}

	other := make([]byte, format.AADSize)
	buildAAD(other, 8)
	if bytes.Equal(aad, other) {
		t.Error("AAD must depend on the segment index")
	}
}

// TestHeaderAndCountAreAuthenticated pins the v9 change: every header byte is
// covered by both the trailer HMAC and the key commitment, and the segment
// count is covered by the trailer HMAC.
func TestHeaderAndCountAreAuthenticated(t *testing.T) {
	salt := bytes.Repeat([]byte{0x11}, format.SaltSize)
	prefix := []byte{1, 2, 3, 4}
	header := encodeHeader(salt, prefix)
	if len(header) != format.HeaderSize {
		t.Fatalf("header is %d bytes, want %d", len(header), format.HeaderSize)
	}

	macKey := bytes.Repeat([]byte{0x22}, 32)
	commitKey := bytes.Repeat([]byte{0x33}, 32)
	baseHMAC := computeTrailerHMAC(macKey, header, 1)
	baseCommit := computeKeyCommitTag(commitKey, header)

	for i := range header {
		altered := append([]byte(nil), header...)
		altered[i] ^= 0x01
		if bytes.Equal(baseHMAC, computeTrailerHMAC(macKey, altered, 1)) {
			t.Fatalf("trailer HMAC does not bind header byte %d", i)
		}
		if bytes.Equal(baseCommit, computeKeyCommitTag(commitKey, altered)) {
			t.Fatalf("key commitment does not bind header byte %d", i)
		}
	}

	if bytes.Equal(baseHMAC, computeTrailerHMAC(macKey, header, 2)) {
		t.Error("trailer HMAC does not bind the segment count")
	}
}

// isSecretError reports whether err means the supplied secret did not derive the
// file's keys, as opposed to the file itself being invalid or damaged.
func isSecretError(err error) bool {
	return errors.Is(err, ErrAuthenticationFailed) || errors.Is(err, ErrKeyCommitmentFailed)
}
