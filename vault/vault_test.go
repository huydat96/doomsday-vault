package vault

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
)

var demo = map[string][]byte{
	"A": []byte("Synthetic Master ASCII Pass 7"), "B": []byte("Synthetic B ASCII Pass 7"),
	"C": []byte("Synthetic C ASCII Pass 7"), "D": []byte("Synthetic D ASCII Pass 7"),
}

type fixture struct{ p, src, reg, sk, pin string }

func mkfixture(t *testing.T, base string, large int64) fixture {
	t.Helper()
	f := fixture{p: filepath.Join(base, "package"), src: filepath.Join(base, "source"), reg: filepath.Join(base, "registry"), sk: filepath.Join(base, "seed")}
	for _, d := range []string{f.src, f.reg, filepath.Join(f.src, "Hồ sơ", "Bản vẽ"), filepath.Join(f.src, ".git", "refs", "heads")} {
		must(t, os.MkdirAll(d, 0700))
	}
	must(t, os.WriteFile(filepath.Join(f.src, "Hồ sơ", "Bản vẽ", "Δ.txt"), []byte("Dữ liệu hoàn toàn giả – kiểm tra UTF-8\n"), 0600))
	must(t, os.WriteFile(filepath.Join(f.src, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0600))
	must(t, os.WriteFile(filepath.Join(f.src, ".git", "refs", "heads", "main"), []byte(strings.Repeat("a", 40)+"\n"), 0600))
	if large > 0 {
		w, e := os.Create(filepath.Join(f.src, "large.synthetic"))
		must(t, e)
		_, e = io.CopyN(w, rand.New(rand.NewSource(701)), large)
		must(t, e)
		must(t, w.Close())
	}
	var e error
	f.pin, e = WriteSigner(f.sk)
	must(t, e)
	for _, r := range roles {
		_, e = WriteEnvelope(filepath.Join(f.reg, r+".wrap.json"), r, demo[r])
		must(t, e)
	}
	_, e = Pack(context.Background(), f.src, f.reg, f.sk, f.p)
	must(t, e)
	return f
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func mustReject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("unexpected success")
	}
}
func compareTrees(t *testing.T, src, dst string) {
	t.Helper()
	collect := func(base string) map[string]Entry {
		hashes := map[string]Entry{}
		must(t, filepath.WalkDir(base, func(p string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			rel, e := filepath.Rel(base, p)
			if e != nil {
				return e
			}
			if d.IsDir() {
				hashes[rel] = Entry{Size: -1}
				return nil
			}
			r, e := os.Open(p)
			if e != nil {
				return e
			}
			defer r.Close()
			h, e := fileHash(context.Background(), r)
			if e == nil {
				hashes[rel] = h
			}
			return e
		}))
		return hashes
	}
	a, b := collect(src), collect(dst)
	if len(a) != len(b) {
		t.Fatalf("file counts differ: %d vs %d", len(a), len(b))
	}
	for k, x := range a {
		if y, ok := b[k]; !ok || x != y {
			t.Fatalf("SHA-256/size/type mismatch: %q", k)
		}
	}
}

func TestRecoveryMatrix(t *testing.T) {
	base := t.TempDir()
	f := mkfixture(t, base, 0)
	for _, order := range []string{"A", "BC", "CB", "BD", "DB", "CD", "DC", "B", "C", "D", "BB", "CC", "DD", "wrong", "reset", "ambient", "BThenA"} {
		t.Run(order, func(t *testing.T) {
			v, e := Open(f.p, f.pin)
			must(t, e)
			defer v.Close()
			dst := filepath.Join(base, "restored-"+order)
			if order == "wrong" {
				if !errors.Is(v.Unlock("A", []byte("This is the wrong passphrase")), ErrPassword) {
					t.Fatal("wrong password not rejected")
				}
				if v.Ready() {
					t.Fatal("wrong password unlocked")
				}
				return
			}
			if order == "ambient" {
				r, e := os.OpenRoot(f.reg)
				must(t, e)
				defer r.Close()
				env, e := loadEnvelopes(r)
				must(t, e)
				c, e := env["C"].unlock(demo["C"])
				must(t, e)
				t.Setenv("SOPS_AGE_KEY", c.String())
				order = "B"
			}
			if order == "reset" {
				must(t, v.Unlock("B", demo["B"]))
				must(t, v.Unlock("C", demo["C"]))
				must(t, v.Close())
				v, e = Open(f.p, f.pin)
				must(t, e)
				defer v.Close()
				order = "B"
			}
			if order == "BThenA" {
				order = "BA"
			}
			for i, r := range order {
				role := string(r)
				e = v.Unlock(role, demo[role])
				if i == 1 && order[0] == order[1] {
					if !errors.Is(e, ErrDuplicate) {
						t.Fatalf("duplicate role not rejected: %v", e)
					}
					break
				}
				must(t, e)
			}
			if order == "A" || len(order) == 2 && order[0] != order[1] {
				if !v.Ready() {
					t.Fatal("expected ready")
				}
				must(t, v.Restore(context.Background(), dst))
				compareTrees(t, f.src, dst)
				mustReject(t, v.Restore(context.Background(), dst))
			} else {
				if v.Ready() {
					t.Fatal("single or duplicate role unlocked")
				}
				if !errors.Is(v.Restore(context.Background(), dst), ErrNotReady) {
					t.Fatal("unready session allowed restore")
				}
				if _, e = os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("invalid attempt created destination")
				}
			}
		})
	}
}

func TestIntegrityAndInterruption(t *testing.T) {
	b := t.TempDir()
	f := mkfixture(t, b, 0)
	ctx := context.Background()
	_, e := Open(f.p, strings.Repeat("00", 32))
	mustReject(t, e)
	for _, name := range []string{manifest, signature, marker, escrow, "B.wrap.json", payload} {
		p := filepath.Join(f.p, name)
		data, e := os.ReadFile(p)
		must(t, e)
		must(t, os.Remove(p))
		_, e = Open(f.p, f.pin)
		mustReject(t, e)
		if name == marker {
			v, e := OpenForReadback(f.p, f.pin)
			must(t, e)
			must(t, v.Check(ctx))
			must(t, v.Close())
		}
		data[0] ^= 1
		must(t, os.WriteFile(p, data, 0600))
		v, e := Open(f.p, f.pin)
		if name == payload {
			must(t, e)
			mustReject(t, v.Check(ctx))
			must(t, v.Unlock("A", demo["A"]))
			mustReject(t, v.Restore(ctx, filepath.Join(b, "bad-payload")))
			v.Close()
		} else {
			mustReject(t, e)
		}
		data[0] ^= 1
		must(t, os.WriteFile(p, data, 0600))
	}
	// Swapping equal-shape files across independently built packages.
	other := mkfixture(t, filepath.Join(b, "other"), 0)
	c, e := os.ReadFile(filepath.Join(other.p, escrow))
	must(t, e)
	target := filepath.Join(f.p, escrow)
	original, e := os.ReadFile(target)
	must(t, e)
	must(t, os.WriteFile(target, c, 0600))
	_, e = Open(f.p, f.pin)
	mustReject(t, e)
	must(t, os.WriteFile(target, original, 0600))
	v, e := Open(f.p, f.pin)
	must(t, e)
	defer v.Close()
	must(t, v.Check(ctx))
	must(t, v.Unlock("A", demo["A"]))
	cancelled, stop := context.WithCancel(ctx)
	stop()
	dst := filepath.Join(b, "cancelled")
	mustReject(t, v.Restore(cancelled, dst))
	if _, e = os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("cancel published an output")
	}
	interrupted := filepath.Join(b, "incomplete-pack")
	_, e = Pack(cancelled, f.src, f.reg, f.sk, interrupted)
	mustReject(t, e)
	if _, e = os.Stat(filepath.Join(interrupted, marker)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("cancel published marker")
	}
	must(t, v.Restore(ctx, filepath.Join(b, "ok-after-cancel")))
	compareTrees(t, f.src, filepath.Join(b, "ok-after-cancel"))
}

func TestUnsafeArchives(t *testing.T) {
	for _, name := range []string{"../escape", "/absolute", "C:/escape", "dir\\out", "a:stream", "CON", "NUL.txt", "LPT².log", "trailing.", "trailing ", "a//b", "a/./b", "."} {
		if safePath(name) {
			t.Errorf("accepted %q", name)
		}
	}
	for _, c := range []struct {
		name string
		typ  byte
	}{{"../escape", tar.TypeReg}, {"hard", tar.TypeLink}, {"link", tar.TypeSymlink}, {"pipe", tar.TypeFifo}} {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			gz := gzip.NewWriter(&b)
			tw := tar.NewWriter(gz)
			h := &tar.Header{Name: c.name, Typeflag: c.typ, Mode: 0600}
			if c.typ == tar.TypeLink || c.typ == tar.TypeSymlink {
				h.Linkname = "../escape"
			}
			must(t, tw.WriteHeader(h))
			must(t, tw.Close())
			must(t, gz.Close())
			dir := t.TempDir()
			root, e := os.OpenRoot(dir)
			must(t, e)
			defer root.Close()
			mustReject(t, unpack(context.Background(), &b, root))
		})
	}
	t.Run("collision", func(t *testing.T) {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		for _, n := range []string{"file", "FILE"} {
			must(t, tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0600}))
		}
		must(t, tw.Close())
		must(t, gz.Close())
		r, e := os.OpenRoot(t.TempDir())
		must(t, e)
		defer r.Close()
		mustReject(t, unpack(context.Background(), &b, r))
	})
}

func TestDuplicateRecipientAndTamperedEnvelope(t *testing.T) {
	e, err := Register("B", demo["B"])
	must(t, err)
	e.Role = "C"
	if !errors.Is(func() error { _, err = e.unlock(demo["B"]); return err }(), ErrPassword) {
		t.Fatal("AAD did not bind role")
	}
	d := t.TempDir()
	for _, r := range []string{"A", "B", "D"} {
		_, err = WriteEnvelope(filepath.Join(d, r+".wrap.json"), r, demo[r])
		must(t, err)
	}
	raw, err := os.ReadFile(filepath.Join(d, "B.wrap.json"))
	must(t, err)
	var copy Envelope
	must(t, decodeJSON(raw, &copy))
	copy.Role = "C"
	raw, err = encodeJSON(copy)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(d, "C.wrap.json"), raw, 0600))
	root, err := os.OpenRoot(d)
	must(t, err)
	defer root.Close()
	_, err = loadEnvelopes(root)
	mustReject(t, err)
}

func TestSOPSHasNoAmbientKeyAccess(t *testing.T) {
	t.Setenv("SOPS_AGE_KEY_FILE", filepath.Join(t.TempDir(), "ambient.txt"))
	id, err := age.GenerateX25519Identity()
	must(t, err)
	t.Setenv("SOPS_AGE_KEY", id.String())
	_, err = localAge{}.Decrypt(context.Background(), nil)
	mustReject(t, err)
}

type cancelMidstream struct {
	context.Context
	parent string
	fired  bool
}

func (c *cancelMidstream) Err() error {
	if c.fired {
		return context.Canceled
	}
	paths, _ := filepath.Glob(filepath.Join(c.parent, ".dv-restore-*", "large.synthetic"))
	for _, p := range paths {
		st, err := os.Stat(p)
		if err == nil && st.Size() > 0 && st.Size() < 128<<20 {
			c.fired = true
			return context.Canceled
		}
	}
	return nil
}

func TestOfflineFixture(t *testing.T) {
	p := os.Getenv("DV_OFFLINE_FIXTURE")
	if p == "" {
		t.Skip("run via scripts/offline-test.sh")
	}
	pin, e := os.ReadFile(filepath.Join(p, "pin"))
	must(t, e)
	v, e := Open(filepath.Join(p, "package"), strings.TrimSpace(string(pin)))
	must(t, e)
	defer v.Close()
	ctx := context.Background()
	must(t, v.Check(ctx))
	must(t, v.Unlock("C", demo["C"]))
	must(t, v.Unlock("B", demo["B"]))
	parent := t.TempDir()
	dst := filepath.Join(parent, "offline-output")
	cancelled := &cancelMidstream{Context: ctx, parent: parent}
	if err := v.Restore(cancelled, dst); !errors.Is(err, context.Canceled) || !cancelled.fired {
		t.Fatalf("expected midstream cancellation, got %v", err)
	}
	files, err := os.ReadDir(parent)
	must(t, err)
	if len(files) != 0 {
		t.Fatal("cancelled restore left visible destination or plaintext staging")
	}
	t.Log("cancelled after the large file started writing; staging removed, no destination committed")
	must(t, v.Restore(ctx, dst))
	compareTrees(t, filepath.Join(p, "source"), dst)
	if len(os.Getenv("DV_GUI_FIXTURE")) > 0 {
		t.Log("fixture has data for GUI")
	}
	t.Log("C→B verified and restored every file by SHA-256")
}

func TestExportSyntheticFixture(t *testing.T) {
	p := os.Getenv("DV_WRITE_FIXTURE")
	if p == "" {
		t.Skip("explicit synthetic fixture output not requested")
	}
	must(t, os.Mkdir(p, 0700))
	mib := 128
	if a := os.Getenv("DV_FIXTURE_MIB"); a != "" {
		n, err := strconv.Atoi(a)
		must(t, err)
		if n < 0 || n > 256 {
			t.Fatal("DV_FIXTURE_MIB must be 0–256")
		}
		mib = n
	}
	f := mkfixture(t, p, int64(mib)<<20)
	must(t, os.WriteFile(filepath.Join(p, "pin"), []byte(f.pin+"\n"), 0600))
}

func TestOfficialSOPSInterop(t *testing.T) {
	cli := os.Getenv("DV_SOPS_CLI")
	if cli == "" {
		t.Skip("set DV_SOPS_CLI to official pinned SOPS CLI")
	}
	f := mkfixture(t, t.TempDir(), 0)
	root, err := os.OpenRoot(f.reg)
	must(t, err)
	defer root.Close()
	env, err := loadEnvelopes(root)
	must(t, err)
	a, err := env["B"].unlock(demo["B"])
	must(t, err)
	b, err := env["D"].unlock(demo["D"])
	must(t, err)
	run := func(ids string) ([]byte, error) {
		cmd := exec.Command(cli, "--disable-version-check", "decrypt", filepath.Join(f.p, escrow))
		dir := t.TempDir()
		cmd.Env = []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "PATH=" + os.Getenv("PATH"), "SOPS_AGE_KEY=" + ids}
		return cmd.Output()
	}
	unexpected, err := run(a.String())
	clear(unexpected)
	mustReject(t, err)
	raw, err := run(a.String() + "\n" + b.String())
	must(t, err)
	defer clear(raw)
	var out struct {
		Identity string `json:"identity"`
	}
	must(t, decodeJSON(raw, &out))
	id, err := age.ParseX25519Identity(out.Identity)
	must(t, err)
	in, err := os.Open(filepath.Join(f.p, payload))
	must(t, err)
	defer in.Close()
	cleartext, err := age.Decrypt(in, id)
	must(t, err)
	dest := t.TempDir()
	target, err := os.OpenRoot(dest)
	must(t, err)
	defer target.Close()
	must(t, unpack(context.Background(), cleartext, target))
	compareTrees(t, f.src, dest)
	t.Log("official SOPS rejected B alone; B+D recovered T; age decrypted full archive")
}
