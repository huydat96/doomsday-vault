package vault

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewPassphrasePolicy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		p     string
		valid bool
	}{
		{"minimum", "abcdefghijkl", true},
		{"printable endpoints", " !Abcdefgh~ ", true},
		{"maximum", strings.Repeat("x", 1024), true},
		{"short", "abcdefghijk", false},
		{"overlong", strings.Repeat("x", 1025), false},
		{"Vietnamese", "mật khẩu riêng đủ dài", false},
		{"decomposed", "Synthetic e\u0301 only pass", false},
		{"emoji", "Synthetic 🔑 only pass", false},
		{"tab", "Synthetic\tlong password", false},
		{"newline", "Synthetic\nlong password", false},
		{"NUL", "Synthetic\x00long password", false},
		{"DEL", "Synthetic\x7flong password", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := []byte(tc.p)
			if (ValidateNewPassphrase(p) == nil) != tc.valid {
				t.Fatal("unexpected enrollment validation")
			}
			if !tc.valid {
				out := filepath.Join(t.TempDir(), "A.wrap.json")
				_, err := CreateWrap(out, "A", p)
				mustReject(t, err)
				if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("invalid password created a file")
				}
				_, err = Register("A", p)
				mustReject(t, err)
			}
		})
	}
	if !WeakNewPassphrase([]byte("abcdefghijkl")) ||
		!WeakNewPassphrase([]byte(strings.Repeat("abcd", 8))) ||
		WeakNewPassphrase([]byte("Synthetic-Only-9*G4_W!z+7^u")) {
		t.Fatal("unexpected warning classification")
	}
}

func TestCreateAndCheckWrap(t *testing.T) {
	dir := t.TempDir()
	seen := map[string]bool{}
	for _, role := range roles {
		t.Run(role, func(t *testing.T) {
			path := filepath.Join(dir, role+".wrap.json")
			p := []byte("Synthetic-Only-9*G4_W!z+7^u-" + role)
			info, err := CreateWrap(path, role, p)
			must(t, err)
			b, err := os.ReadFile(path)
			must(t, err)
			if info.Role != role || info.SHA256 != digest(b) ||
				info.RecipientFingerprint != digest([]byte(info.Recipient)) ||
				seen[info.Recipient] {
				t.Fatal("incorrect public verification information")
			}
			seen[info.Recipient] = true
			rechecked, err := CheckWrap(path, p)
			must(t, err)
			if rechecked != info {
				t.Fatal("read-back differs")
			}
			if _, err := CheckWrap(path, []byte("Synthetic wrong password")); !errors.Is(err, ErrPassword) {
				t.Fatal("wrong password accepted")
			}
			_, err = CreateWrap(path, role, p)
			mustReject(t, err)
			after, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(after, b) {
				t.Fatal("existing wrap changed")
			}
			if role == "A" {
				var env Envelope
				must(t, decodeJSON(b, &env))
				env.Role = "B" // AEAD must bind the role.
				mutated, err := encodeJSON(env)
				must(t, err)
				bad := filepath.Join(t.TempDir(), "B.wrap.json")
				must(t, os.WriteFile(bad, mutated, 0600))
				if _, err := CheckWrap(bad, p); !errors.Is(err, ErrPassword) {
					t.Fatal("tampered role accepted")
				}
			}
		})
	}
	d, err := os.ReadDir(dir)
	must(t, err)
	if len(d) != 4 {
		t.Fatal("unexpected temporary files")
	}
	// Two concurrent attempts at the same destination cannot overwrite.
	target := filepath.Join(t.TempDir(), "A.wrap.json")
	type response struct {
		info WrapInfo
		err  error
	}
	ch := make(chan response, 2)
	for range 2 {
		go func() {
			info, err := CreateWrap(target, "A", []byte("Synthetic-concurrent-Only+1234"))
			ch <- response{info, err}
		}()
	}
	succeeded := 0
	var winner WrapInfo
	for range 2 {
		res := <-ch
		if res.err == nil {
			succeeded++
			winner = res.info
		}
	}
	if succeeded != 1 {
		t.Fatalf("expected one winner, got %d", succeeded)
	}
	read, err := CheckWrap(target, []byte("Synthetic-concurrent-Only+1234"))
	must(t, err)
	if read != winner {
		t.Fatal("winner wrap replaced")
	}
}

func TestLegacyStandaloneWrap(t *testing.T) {
	for _, role := range roles {
		t.Run(role, func(t *testing.T) {
			path := filepath.Join("testdata", "v010", "package", role+".wrap.json")
			info, err := CheckWrap(path, legacyPassword(role))
			must(t, err)
			raw, err := os.ReadFile(path)
			must(t, err)
			if info.Role != role || info.SHA256 != digest(raw) ||
				info.RecipientFingerprint != digest([]byte(info.Recipient)) {
				t.Fatal("legacy wrap metadata mismatch")
			}
			_, err = CheckWrap(path, []byte("Public synthetic fixture - role "+role+" only 2026"))
			if !errors.Is(err, ErrPassword) {
				t.Fatal("legacy password normalized or substituted")
			}
		})
	}
}

func TestCheckWrapMalformed(t *testing.T) {
	p := []byte("Synthetic invalid input test")
	dir := t.TempDir()
	for _, tc := range []struct {
		name     string
		contents []byte
	}{
		{"empty", nil}, {"random", []byte("not JSON")}, {"oversized", make([]byte, 4097)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			must(t, os.WriteFile(path, tc.contents, 0600))
			_, err := CheckWrap(path, p)
			mustReject(t, err)
		})
	}
	_, err := CheckWrap(dir, p)
	mustReject(t, err)
	_, err = CheckWrap(filepath.Join(dir, "missing"), p)
	mustReject(t, err)
}

// Old encrypted wraps remain valid registry inputs for entirely new backup
// packages, without reenrollment or a password on the sender.
func TestPackWithLegacyRegistry(t *testing.T) {
	base := filepath.Join("testdata", "v010")
	registry := t.TempDir()
	for _, role := range roles {
		name := role + ".wrap.json"
		b, err := os.ReadFile(filepath.Join(base, "package", name))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(registry, name), b, 0600))
	}
	dir := t.TempDir()
	pin, err := WriteSigner(filepath.Join(dir, "synthetic.seed"))
	must(t, err)
	pkg := filepath.Join(dir, "new-package")
	ctx := context.Background()
	m, err := Pack(ctx, filepath.Join(base, "expected"), registry, filepath.Join(dir, "synthetic.seed"), pkg)
	must(t, err)
	if m.Format != "doomsday-vault/1" {
		t.Fatal("package format changed")
	}
	for _, role := range roles {
		name := role + ".wrap.json"
		original, err := os.ReadFile(filepath.Join(registry, name))
		must(t, err)
		copied, err := os.ReadFile(filepath.Join(pkg, name))
		must(t, err)
		if !bytes.Equal(original, copied) {
			t.Fatal("registry wrap changed")
		}
	}
	for _, order := range []string{"A", "BD"} {
		v, err := Open(pkg, pin)
		must(t, err)
		must(t, v.Check(ctx))
		for _, char := range order {
			role := string(char)
			password := legacyPassword(role)
			must(t, v.Unlock(role, password))
			clear(password)
		}
		dst := filepath.Join(dir, "restored-"+order)
		must(t, v.Restore(ctx, dst))
		must(t, v.Close())
		compareTrees(t, filepath.Join(base, "expected"), dst)
	}
}
