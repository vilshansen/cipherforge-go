package main

// Integration suite for the built CLI.
//
// This replaces test/test.sh, which had to be maintained in bash and had drifted
// from the program: it still passed the removed -p flag to supply a password and
// hard-coded a header offset from an older format. Running the suite from the Go
// build tool means it ships and executes with the same code on Linux, macOS and
// Windows, and it exercises the real binary through os/exec exactly as a user
// would.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// harness owns the temporary workspace for one integration run.
type harness struct {
	bin string
	dir string
}

type integrationTest struct {
	name string
	run  func(h *harness) error
}

// runIntegrationSuite builds a table of results and returns the names of the
// tests that failed (with their reason), so the caller can abort the build.
//
// workRoot is where the fixtures and ciphertext live. It is deliberately a
// directory owned by the build (under the dist tree) rather than the system temp
// directory: the CLI stages output in a temp file *next to its destination*, and
// on hardened or sandboxed Windows setups a child process can be denied write
// access inside %TEMP% even when the parent wrote the fixtures there. That
// surfaces as "Access is denied" on every encrypt.
func runIntegrationSuite(bin, workRoot string) ([]string, error) {
	if err := os.MkdirAll(workRoot, 0o755); err != nil {
		return nil, fmt.Errorf("creating integration workspace %s: %w", workRoot, err)
	}
	dir, err := os.MkdirTemp(workRoot, "run-*")
	if err != nil {
		return nil, fmt.Errorf("creating integration workspace in %s: %w", workRoot, err)
	}

	var failures []string
	defer func() {
		// Keep the directory for inspection when something failed.
		if len(failures) == 0 {
			os.RemoveAll(dir)
		}
	}()

	h := &harness{bin: bin, dir: dir}

	fmt.Printf("%-52s %s\n", "WORKDIR", dir)
	fmt.Printf("\n%-52s %s\n", "TEST", "RESULT")
	fmt.Printf("%-52s %s\n", strings.Repeat("-", 52), strings.Repeat("-", 6))

	for _, tc := range integrationTests() {
		if err := tc.run(h); err != nil {
			fmt.Printf("%-52s FAIL %v\n", tc.name, err)
			failures = append(failures, tc.name)
			continue
		}
		fmt.Printf("%-52s PASS\n", tc.name)
	}
	if len(failures) > 0 {
		fmt.Printf("\n%-52s %s\n", "artifacts kept in", dir)
	}
	return failures, nil
}

func integrationTests() []integrationTest {
	return []integrationTest{
		{"Single (10k)", func(h *harness) error { return h.roundTrip(10 * 1024) }},
		{"Single (1M)", func(h *harness) error { return h.roundTrip(1 << 20) }},
		{"3 files (1k)", (*harness).multiFile},
		{"Zero-byte file", (*harness).zeroByte},
		{"Tamper detection", (*harness).tamperPayload},
		{"Header tamper (salt)", (*harness).tamperHeader},
		{"Wrong secret", (*harness).wrongSecret},
		{"Stdin → stdout", (*harness).stdinStdout},
		{"Atomic decrypt", (*harness).atomicDecrypt},
		{"Custom output (-o)", (*harness).customOutput},
		{"Quiet mode (-q)", (*harness).quietMode},
		{"Secret file (-s)", (*harness).secretFile},
		{"Format version (v9)", (*harness).formatVersion},
		{"Fault: truncated", (*harness).truncated},
		{"Fault: killed mid-encrypt (×3)", (*harness).killMidEncrypt},
	}
}

// ---- process plumbing ------------------------------------------------------

type runResult struct {
	stdout []byte
	stderr []byte
	code   int
}

// exec runs the CLI with a timeout, optionally feeding stdin.
func (h *harness) exec(stdin []byte, args ...string) (runResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, h.bin, args...)
	cmd.Dir = h.dir
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}

	err := cmd.Run()
	res := runResult{stdout: out.Bytes(), stderr: errb.Bytes()}
	switch {
	case err == nil:
		return res, nil
	case ctx.Err() != nil:
		return res, errors.New("timed out")
	default:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.code = exitErr.ExitCode()
			return res, nil
		}
		return res, err
	}
}

// encrypt runs `cfo -e <file>` and returns the generated secret plus the cipher
// path. It fails the test if the CLI did not exit 0.
func (h *harness) encrypt(file string) (secret string, cfoPath string, err error) {
	res, runErr := h.exec(nil, "-e", file)
	if runErr != nil {
		return "", "", runErr
	}
	if res.code != 0 {
		return "", "", fmt.Errorf("encrypt exited %d: %s", res.code, strings.TrimSpace(string(res.stderr)))
	}
	secret = strings.TrimSpace(string(res.stdout))
	if secret == "" {
		return "", "", errors.New("encrypt printed no secret on stdout")
	}
	return secret, file + ".cfo", nil
}

// writeSecret stores the secret in a file so decryption can use -s.
func (h *harness) writeSecret(secret string) (string, error) {
	path := filepath.Join(h.dir, "secret.txt")
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// decrypt runs `cfo -d <cfo> -s <secretFile> -f -o <out>`.
func (h *harness) decrypt(cfoPath, secret, outPath string) (runResult, error) {
	secretPath, err := h.writeSecret(secret)
	if err != nil {
		return runResult{}, err
	}
	return h.exec(nil, "-d", cfoPath, "-s", secretPath, "-f", "-o", outPath)
}

// decryptOK decrypts and requires exit status 0.
func (h *harness) decryptOK(cfoPath, secret, outPath string) error {
	res, err := h.decrypt(cfoPath, secret, outPath)
	if err != nil {
		return err
	}
	if res.code != 0 {
		return fmt.Errorf("decrypt exited %d: %s", res.code, strings.TrimSpace(string(res.stderr)))
	}
	return nil
}

// ---- fixtures --------------------------------------------------------------

func (h *harness) randomFile(name string, size int) (string, error) {
	path := filepath.Join(h.dir, name)
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, data, 0o600)
}

func fileDigest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ---- tests -----------------------------------------------------------------

func (h *harness) roundTrip(size int) error {
	src, err := h.randomFile(fmt.Sprintf("roundtrip_%d.bin", size), size)
	if err != nil {
		return err
	}
	want, err := fileDigest(src)
	if err != nil {
		return err
	}
	secret, cfoPath, err := h.encrypt(src)
	if err != nil {
		return err
	}
	if err := os.Remove(src); err != nil {
		return err
	}
	dst := filepath.Join(h.dir, fmt.Sprintf("roundtrip_%d.out", size))
	if err := h.decryptOK(cfoPath, secret, dst); err != nil {
		return err
	}
	got, err := fileDigest(dst)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("checksum mismatch")
	}
	return nil
}

func (h *harness) multiFile() error {
	const count = 3
	digests := make([]string, count)
	paths := make([]string, count)
	for i := 0; i < count; i++ {
		p, err := h.randomFile(fmt.Sprintf("multi_%d.bin", i), 1024)
		if err != nil {
			return err
		}
		digests[i], err = fileDigest(p)
		if err != nil {
			return err
		}
		paths[i] = p
	}

	// One secret covers every input in a single invocation.
	res, err := h.exec(nil, append([]string{"-e"}, paths...)...)
	if err != nil {
		return err
	}
	if res.code != 0 {
		return fmt.Errorf("encrypt exited %d: %s", res.code, strings.TrimSpace(string(res.stderr)))
	}
	secret := strings.TrimSpace(string(res.stdout))
	if secret == "" {
		return errors.New("no secret emitted")
	}

	for i, p := range paths {
		if err := os.Remove(p); err != nil {
			return err
		}
		out := filepath.Join(h.dir, fmt.Sprintf("multi_%d.out", i))
		if err := h.decryptOK(p+".cfo", secret, out); err != nil {
			return err
		}
		got, err := fileDigest(out)
		if err != nil {
			return err
		}
		if got != digests[i] {
			return fmt.Errorf("file %d checksum mismatch", i)
		}
	}
	return nil
}

func (h *harness) zeroByte() error {
	path := filepath.Join(h.dir, "zero.bin")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return err
	}
	secret, cfoPath, err := h.encrypt(path)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	out := filepath.Join(h.dir, "zero.out")
	if err := h.decryptOK(cfoPath, secret, out); err != nil {
		return err
	}
	info, err := os.Stat(out)
	if err != nil {
		return err
	}
	if info.Size() != 0 {
		return fmt.Errorf("expected empty output, got %d bytes", info.Size())
	}
	return nil
}

func (h *harness) tamperPayload() error {
	path, err := h.randomFile("tamper.bin", 4096)
	if err != nil {
		return err
	}
	secret, cfoPath, err := h.encrypt(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(cfoPath)
	if err != nil {
		return err
	}
	// Flip a byte in the payload region (past the 35-byte header, before the
	// 72-byte trailer).
	at := len(data) / 2
	data[at] ^= 0xFF
	if err := os.WriteFile(cfoPath, data, 0o600); err != nil {
		return err
	}

	out := filepath.Join(h.dir, "tamper.out")
	res, err := h.decrypt(cfoPath, secret, out)
	if err != nil {
		return err
	}
	if res.code == 0 {
		return errors.New("tampered payload was accepted")
	}
	if _, statErr := os.Stat(out); statErr == nil {
		return errors.New("failed decryption left an output file")
	}
	return nil
}

func (h *harness) tamperHeader() error {
	path, err := h.randomFile("header.bin", 4096)
	if err != nil {
		return err
	}
	secret, cfoPath, err := h.encrypt(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(cfoPath)
	if err != nil {
		return err
	}
	if len(data) < 35 {
		return errors.New("ciphertext shorter than the header")
	}
	data[15] ^= 0xFF // first salt byte: changes every derived key
	if err := os.WriteFile(cfoPath, data, 0o600); err != nil {
		return err
	}

	res, err := h.decrypt(cfoPath, secret, filepath.Join(h.dir, "header.out"))
	if err != nil {
		return err
	}
	if res.code != 2 {
		return fmt.Errorf("expected exit 2 (authentication), got %d", res.code)
	}
	return nil
}

func (h *harness) wrongSecret() error {
	path, err := h.randomFile("wrong.bin", 1024)
	if err != nil {
		return err
	}
	_, cfoPath, err := h.encrypt(path)
	if err != nil {
		return err
	}
	// A well-formed secret for a different key: decoding succeeds, so the
	// failure is an authentication failure (exit 2), not a malformed secret.
	wrong := "GAYT-EMZU-GU3D-OOBZ-MFRG-GZDF-MYYD-CMRT-GQ2T-MNZY-HFQW-EY3E-MVTA"

	res, err := h.decrypt(cfoPath, wrong, filepath.Join(h.dir, "wrong.out"))
	if err != nil {
		return err
	}
	if res.code != 2 {
		return fmt.Errorf("expected exit 2, got %d", res.code)
	}
	return nil
}

func (h *harness) stdinStdout() error {
	plaintext := []byte("Hello, Cipherforge stdin test! UTF-8: café résumé π ≈ 3.14\n")
	cfo := filepath.Join(h.dir, "stdin.cfo")

	res, err := h.exec(plaintext, "-e", "-o", cfo)
	if err != nil {
		return err
	}
	if res.code != 0 {
		return fmt.Errorf("stdin encrypt exited %d: %s", res.code, strings.TrimSpace(string(res.stderr)))
	}
	secret := strings.TrimSpace(string(res.stdout))
	if secret == "" {
		return errors.New("no secret emitted")
	}

	secretPath, err := h.writeSecret(secret)
	if err != nil {
		return err
	}
	out, err := h.exec(nil, "-d", cfo, "-s", secretPath, "-o", "-")
	if err != nil {
		return err
	}
	if out.code != 0 {
		return fmt.Errorf("stdout decrypt exited %d: %s", out.code, strings.TrimSpace(string(out.stderr)))
	}
	if !bytes.Equal(out.stdout, plaintext) {
		return errors.New("decrypted content mismatch")
	}
	return nil
}

func (h *harness) atomicDecrypt() error {
	path, err := h.randomFile("atomic.bin", 10*1024)
	if err != nil {
		return err
	}
	secret, cfoPath, err := h.encrypt(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(cfoPath)
	if err != nil {
		return err
	}
	data[len(data)/2] ^= 0xFF
	if err := os.WriteFile(cfoPath, data, 0o600); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}

	out := filepath.Join(h.dir, "atomic.out")
	res, err := h.decrypt(cfoPath, secret, out)
	if err != nil {
		return err
	}
	if res.code == 0 {
		return errors.New("corrupted ciphertext decrypted successfully")
	}
	if _, statErr := os.Stat(out); statErr == nil {
		return errors.New("failed decryption published an output file")
	}
	// No staging files may be left behind.
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".cfo-") {
			return fmt.Errorf("staging file left behind: %s", e.Name())
		}
	}
	return nil
}

func (h *harness) customOutput() error {
	src, err := h.randomFile("custom.bin", 1024)
	if err != nil {
		return err
	}
	want, err := fileDigest(src)
	if err != nil {
		return err
	}
	custom := filepath.Join(h.dir, "renamed.enc")

	res, err := h.exec(nil, "-e", src, "-o", custom)
	if err != nil {
		return err
	}
	if res.code != 0 {
		return fmt.Errorf("encrypt exited %d", res.code)
	}
	secret := strings.TrimSpace(string(res.stdout))
	if _, err := os.Stat(custom); err != nil {
		return errors.New("custom output file was not created")
	}

	out := filepath.Join(h.dir, "custom.out")
	if err := h.decryptOK(custom, secret, out); err != nil {
		return err
	}
	got, err := fileDigest(out)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("checksum mismatch")
	}
	return nil
}

func (h *harness) quietMode() error {
	path, err := h.randomFile("quiet.bin", 1024)
	if err != nil {
		return err
	}
	res, err := h.exec(nil, "-e", path, "-q")
	if err != nil {
		return err
	}
	if res.code != 0 {
		return fmt.Errorf("encrypt exited %d", res.code)
	}
	if len(res.stderr) != 0 {
		return fmt.Errorf("quiet mode wrote to stderr: %q", res.stderr)
	}
	if strings.TrimSpace(string(res.stdout)) == "" {
		return errors.New("quiet mode suppressed the secret itself")
	}
	return nil
}

func (h *harness) secretFile() error {
	src, err := h.randomFile("secretfile.bin", 2048)
	if err != nil {
		return err
	}
	want, err := fileDigest(src)
	if err != nil {
		return err
	}
	secret, cfoPath, err := h.encrypt(src)
	if err != nil {
		return err
	}
	if err := os.Remove(src); err != nil {
		return err
	}

	out := filepath.Join(h.dir, "secretfile.out")
	if err := h.decryptOK(cfoPath, secret, out); err != nil {
		return err
	}
	got, err := fileDigest(out)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("checksum mismatch")
	}
	return nil
}

func (h *harness) formatVersion() error {
	path, err := h.randomFile("version.bin", 16)
	if err != nil {
		return err
	}
	if _, _, err := h.encrypt(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path + ".cfo")
	if err != nil {
		return err
	}
	if len(data) < 13 {
		return errors.New("ciphertext too short")
	}
	if version := data[12]; version != 9 {
		return fmt.Errorf("format version byte = %d, want 9", version)
	}
	if magic := data[:9]; !bytes.Equal(magic, []byte{0xC1, 0x50, 0x48, 0x52, 0x46, 0x30, 0x52, 0x47, 0x45}) {
		return fmt.Errorf("unexpected magic: %x", magic)
	}
	return nil
}

func (h *harness) truncated() error {
	path, err := h.randomFile("trunc.bin", 1<<20)
	if err != nil {
		return err
	}
	secret, cfoPath, err := h.encrypt(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(cfoPath)
	if err != nil {
		return err
	}
	if len(data) <= 100 {
		return errors.New("ciphertext too short to truncate")
	}
	if err := os.WriteFile(cfoPath, data[:len(data)-100], 0o600); err != nil {
		return err
	}

	res, err := h.decrypt(cfoPath, secret, filepath.Join(h.dir, "trunc.out"))
	if err != nil {
		return err
	}
	// Removing the trailer can surface either as a bad trailer HMAC (2) or as
	// an impossible segment count (3); both are file-level rejections.
	if res.code != 2 && res.code != 3 {
		return fmt.Errorf("expected a file-level rejection (2 or 3), got %d", res.code)
	}
	return nil
}

// killMidEncrypt kills the encoder partway through and checks that no usable
// ciphertext appears at the final path. Finishing before the kill is also a
// pass — the kill simply arrived too late.
func (h *harness) killMidEncrypt() error {
	for i := 0; i < 3; i++ {
		src, err := h.randomFile(fmt.Sprintf("kill_%d.bin", i), 4<<20)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(ctx, h.bin, "-e", src)
		cmd.Dir = h.dir
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Start(); err != nil {
			cancel()
			return err
		}
		time.Sleep(time.Duration(10+i*20) * time.Millisecond)
		cancel()
		_ = cmd.Wait()

		cfoPath := src + ".cfo"
		if _, statErr := os.Stat(cfoPath); statErr != nil {
			// Nothing published: the staging design worked.
			continue
		}
		// A file exists: it must not decrypt. The secret is printed before any
		// encryption starts, so it is normally captured even though the process
		// was killed.
		secret := strings.TrimSpace(out.String())
		if secret == "" {
			return errors.New("ciphertext exists but the secret was not captured")
		}
		outPath := filepath.Join(h.dir, fmt.Sprintf("kill_%d.out", i))
		res, err := h.decrypt(cfoPath, secret, outPath)
		if err != nil {
			return err
		}
		if res.code == 0 {
			// The encoder may simply have finished before the kill landed. That
			// is a pass, not a failure, as long as the output is the original.
			if sameContent(src, outPath) {
				continue
			}
			return errors.New("partial encryption produced a decryptable file with wrong content")
		}
	}
	return nil
}

// sameContent reports whether two files hash identically.
func sameContent(a, b string) bool {
	da, err := fileDigest(a)
	if err != nil {
		return false
	}
	db, err := fileDigest(b)
	if err != nil {
		return false
	}
	return da == db
}
