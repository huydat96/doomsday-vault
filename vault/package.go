package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
)

const Version = "0.1.0"
const format = "doomsday-vault/1"
const payload = "payload.tar.gz.age"
const escrow = "recovery.sops.json"
const manifest = "manifest.json"
const signature = "manifest.ed25519"
const marker = "COMPLETE"
const smallLimit = 64 << 10

var ErrNotReady = errors.New("unlock A or two distinct roles B/C/D")
var ErrDuplicate = errors.New("this role is already unlocked")

type Entry struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type Manifest struct {
	Format     string           `json:"format"`
	ID         string           `json:"id"`
	CreatedUTC string           `json:"created_utc"`
	Files      map[string]Entry `json:"files"`
}

func bodyNames() []string {
	return []string{payload, escrow, "A.wrap.json", "B.wrap.json", "C.wrap.json", "D.wrap.json"}
}
func encodeJSON(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), err
}
func decodeJSON(in []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(in))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func saveExclusive(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	err1 := func() error {
		if _, err := f.Write(b); err != nil {
			return err
		}
		return f.Sync()
	}()
	return errors.Join(err1, f.Close())
}
func WriteSigner(path string) (string, error) {
	pk, seed, err := NewSigner()
	if err != nil {
		return "", err
	}
	defer clear(seed)
	return pk, saveExclusive(path, seed, 0600)
}
func WriteEnvelope(path, role string, password []byte) (string, error) {
	e, err := Register(role, password)
	if err != nil {
		return "", err
	}
	b, err := encodeJSON(e)
	if err != nil {
		return "", err
	}
	return e.Recipient, saveExclusive(path, b, 0600)
}
func loadEnvelopes(root *os.Root) (map[string]Envelope, error) {
	envs := make(map[string]Envelope, 4)
	seen := map[string]bool{}
	for _, role := range roles {
		b, err := readRoot(root, role+".wrap.json", 4096)
		var e Envelope
		if err != nil || decodeJSON(b, &e) != nil || !e.valid(role) {
			return nil, fmt.Errorf("invalid identity envelope %s", role)
		}
		if seen[e.Recipient] {
			return nil, errors.New("every role must have a different age recipient")
		}
		envs[role] = e
		seen[e.Recipient] = true
	}
	return envs, nil
}
func randomID() string       { v := make([]byte, 16); rand.Read(v); return hex.EncodeToString(v) }
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func openRegular(r *os.Root, name string) (*os.File, error) {
	a, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !a.Mode().IsRegular() {
		return nil, errors.New("not a regular file: " + name)
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	b, err := f.Stat()
	if err != nil || !os.SameFile(a, b) || !b.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("file changed: " + name)
	}
	return f, nil
}
func small(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("metadata exceeds size limit")
	}
	return b, nil
}
func readRoot(r *os.Root, name string, max int64) ([]byte, error) {
	f, err := openRegular(r, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return small(f, max)
}
func fileHash(ctx context.Context, r io.Reader) (Entry, error) {
	h := sha256.New()
	n, err := io.Copy(h, ctxReader{ctx, r})
	return Entry{Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, err
}
func hashRoot(ctx context.Context, r *os.Root, name string) (Entry, error) {
	f, err := openRegular(r, name)
	if err != nil {
		return Entry{}, err
	}
	defer f.Close()
	return fileHash(ctx, f)
}

func inside(parent, item string) bool {
	rel, err := filepath.Rel(parent, item)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func Pack(ctx context.Context, source, registry, signer, dest string) (Manifest, error) {
	var m Manifest
	src, err := filepath.EvalSymlinks(source)
	if err != nil {
		return m, err
	}
	src, err = filepath.Abs(src)
	if err != nil {
		return m, err
	}
	dest, err = filepath.Abs(dest)
	if err != nil {
		return m, err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dest))
	if err != nil {
		return m, err
	}
	dest = filepath.Join(parent, filepath.Base(dest))
	if inside(src, dest) {
		return m, errors.New("package destination must be outside source")
	}
	signerPath, err := filepath.EvalSymlinks(signer)
	if err != nil {
		return m, err
	}
	signerPath, err = filepath.Abs(signerPath)
	if err != nil {
		return m, err
	}
	if inside(src, signerPath) {
		return m, errors.New("signing seed must be outside the source tree")
	}
	reg, err := os.OpenRoot(registry)
	if err != nil {
		return m, err
	}
	defer reg.Close()
	envs, err := loadEnvelopes(reg)
	if err != nil {
		return m, err
	}
	sk, err := loadSigner(signerPath)
	if err != nil {
		return m, err
	}
	defer clear(sk)
	master, err := age.ParseX25519Recipient(envs["A"].Recipient)
	if err != nil {
		return m, err
	}
	t, err := age.GenerateX25519Identity()
	if err != nil {
		return m, err
	}
	enc, err := sopsWrap(t, envs)
	if err != nil {
		return m, err
	}
	m = Manifest{Format: format, ID: randomID(), CreatedUTC: time.Now().UTC().Format(time.RFC3339), Files: make(map[string]Entry)}
	if err = os.Mkdir(dest, 0700); err != nil {
		return m, err
	}
	// A failed or interrupted pack is never a completed package.
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(filepath.Join(dest, marker))
		}
	}()
	root, err := os.OpenRoot(dest)
	if err != nil {
		return m, err
	}
	defer root.Close()
	for _, role := range roles {
		b, e := encodeJSON(envs[role])
		if e != nil {
			return m, e
		}
		if e = saveExclusive(filepath.Join(dest, role+".wrap.json"), b, 0600); e != nil {
			return m, e
		}
	}
	if err = saveExclusive(filepath.Join(dest, escrow), enc, 0600); err != nil {
		return m, err
	}
	if err = writePayload(ctx, src, filepath.Join(dest, payload), master, t.Recipient()); err != nil {
		return m, err
	}
	for _, name := range bodyNames() {
		h, e := hashRoot(ctx, root, name)
		if e != nil {
			return m, e
		}
		m.Files[name] = h
	}
	b, err := encodeJSON(m)
	if err != nil {
		return m, err
	}
	if err = saveExclusive(filepath.Join(dest, manifest), b, 0600); err != nil {
		return m, err
	}
	sig := ed25519.Sign(sk, b)
	if err = saveExclusive(filepath.Join(dest, signature), sig, 0600); err != nil {
		return m, err
	}
	v, err := openVerified(dest, hex.EncodeToString(sk.Public().(ed25519.PublicKey)), false)
	if err != nil {
		return m, err
	}
	err = v.Check(ctx)
	v.Close()
	if err != nil {
		return m, err
	}
	if err = ctx.Err(); err != nil {
		return m, err
	}
	if err = syncDirectory(dest); err != nil {
		return m, err
	}
	if err = saveExclusive(filepath.Join(dest, marker), []byte(digest(b)+"\n"), 0600); err != nil {
		return m, err
	}
	if err = syncDirectory(dest); err != nil {
		return m, err
	}
	if err = syncDirectory(parent); err != nil {
		return m, err
	}
	ok = true
	return m, nil
}

type Verified struct {
	readbackOnly bool
	root         *os.Root
	m            Manifest
	envs         map[string]Envelope
	escrowBytes  []byte
	unlocked     localAge
	identity     *age.X25519Identity
}

func (v *Verified) ID() string  { return v.m.ID }
func (v *Verified) Ready() bool { return v.identity != nil }
func (v *Verified) Close() error {
	v.identity = nil
	clear(v.unlocked)
	return v.root.Close()
}
func Open(packageDir, trustedEd25519Hex string) (*Verified, error) {
	return openVerified(packageDir, trustedEd25519Hex, true)
}
func OpenForReadback(packageDir, trustedEd25519Hex string) (*Verified, error) {
	return openVerified(packageDir, trustedEd25519Hex, false)
}
func validHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && hex.EncodeToString(b) == s
}
func openVerified(dir, pin string, requireMarker bool) (*Verified, error) {
	pub, err := hex.DecodeString(strings.TrimSpace(pin))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("expected independently trusted 64-hex-character Ed25519 public key")
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			r.Close()
		}
	}()
	b, err := readRoot(r, manifest, smallLimit)
	if err != nil {
		return nil, err
	}
	s, err := readRoot(r, signature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), b, s) {
		return nil, errors.New("manifest signature rejected")
	}
	if requireMarker {
		got, err := readRoot(r, marker, 65)
		if err != nil || string(got) != digest(b)+"\n" {
			return nil, errors.New("missing or invalid completion marker")
		}
	}
	var m Manifest
	if decodeJSON(b, &m) != nil || m.Format != format || !validHex(m.ID, 16) || len(m.Files) != len(bodyNames()) {
		return nil, errors.New("unsupported or malformed manifest")
	}
	if _, err := time.Parse(time.RFC3339, m.CreatedUTC); err != nil {
		return nil, errors.New("invalid creation time")
	}
	smallFiles := map[string][]byte{}
	for _, name := range bodyNames() {
		e, ok := m.Files[name]
		if !ok || e.Size <= 0 || !validHex(e.SHA256, 32) {
			return nil, errors.New("invalid signed file metadata")
		}
		if name == payload {
			f, err := openRegular(r, name)
			if err != nil {
				return nil, err
			}
			st, err := f.Stat()
			f.Close()
			if err != nil || st.Size() != e.Size {
				return nil, errors.New("incorrect payload length")
			}
		} else {
			raw, err := readRoot(r, name, smallLimit)
			if err != nil || int64(len(raw)) != e.Size || digest(raw) != e.SHA256 {
				return nil, fmt.Errorf("failed integrity check: %s", name)
			}
			smallFiles[name] = raw
		}
	}
	envs := make(map[string]Envelope, 4)
	seen := map[string]bool{}
	for _, role := range roles {
		var env Envelope
		if decodeJSON(smallFiles[role+".wrap.json"], &env) != nil || !env.valid(role) || seen[env.Recipient] {
			return nil, errors.New("invalid or duplicate recovery role")
		}
		seen[env.Recipient] = true
		envs[role] = env
	}
	if _, err = loadEscrow(smallFiles[escrow], envs); err != nil {
		return nil, err
	}
	ok = true
	return &Verified{readbackOnly: !requireMarker, root: r, m: m, envs: envs, escrowBytes: smallFiles[escrow], unlocked: make(localAge)}, nil
}
func (v *Verified) Check(ctx context.Context) error {
	for _, name := range bodyNames() {
		h, err := hashRoot(ctx, v.root, name)
		if err != nil {
			return err
		}
		if h != v.m.Files[name] {
			return fmt.Errorf("SHA-256 or length mismatch: %s", name)
		}
	}
	return nil
}

// Verified is single-owner; callers must serialize Check, Unlock, Restore and Close.
func (v *Verified) Unlock(role string, password []byte) error {
	if v.readbackOnly {
		return errors.New("readback session does not allow recovery")
	}

	e, ok := v.envs[role]
	if !ok {
		return errors.New("choose role A, B, C or D")
	}
	if v.unlocked[e.Recipient] != nil {
		return ErrDuplicate
	}
	if v.Ready() {
		return errors.New("recovery already unlocked")
	}
	id, err := e.unlock(password)
	if err != nil {
		return err
	}
	if role == "A" {
		v.identity = id
		clear(v.unlocked)
		return nil
	}
	v.unlocked[e.Recipient] = id
	if len(v.unlocked) == 2 {
		t, err := loadEscrow(v.escrowBytes, v.envs)
		if err == nil {
			v.identity, err = sopsUnwrap(t, v.unlocked)
		}
		clear(v.unlocked)
		if err != nil {
			return err
		}
	}
	return nil
}
