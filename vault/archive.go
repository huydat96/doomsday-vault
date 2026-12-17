package vault

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"filippo.io/age"
)

const MaxExpanded int64 = 1 << 40
const MaxEntries = 1_000_000

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

func safePath(s string) bool {
	if len(s) > 1024 || !utf8.ValidString(s) || !fs.ValidPath(s) || s == "." || path.Clean(s) != s {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if len(utf16.Encode([]rune(p))) > 255 || strings.ContainsAny(p, "\\:<>\x22|?*") || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return false
		}
		for _, r := range p {
			if unicode.IsControl(r) {
				return false
			}
		}
		name, _, _ := strings.Cut(strings.ToUpper(p), ".")
		name = strings.TrimRight(name, " ")
		switch name {
		case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
			return false
		}
		if len([]rune(name)) == 4 && (strings.HasPrefix(name, "COM") || strings.HasPrefix(name, "LPT")) && strings.ContainsRune("0123456789¹²³", []rune(name)[3]) {
			return false
		}
	}
	return true
}

type archiveLimits struct {
	names map[string]bool
	total int64
}

func (l *archiveLimits) accept(name string, size int64) error {
	if !safePath(name) {
		return fmt.Errorf("unsafe archive path: %q", name)
	}
	folded := strings.ToUpper(name)
	if l.names[folded] {
		return fmt.Errorf("duplicate/case collision: %q", name)
	}
	if len(l.names) >= MaxEntries || size < 0 || size > MaxExpanded-l.total {
		return errors.New("exceeded archive limits")
	}
	l.names[folded] = true
	l.total += size
	return nil
}
func writePayload(ctx context.Context, src, dest string, recipients ...age.Recipient) error {
	root, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err1 := func() error {
		encrypted, err := age.Encrypt(f, recipients...)
		if err != nil {
			return err
		}
		gz, err := gzip.NewWriterLevel(encrypted, gzip.BestSpeed)
		if err != nil {
			return err
		}
		gz.Header.OS = 255
		tw := tar.NewWriter(gz)
		limits := archiveLimits{names: map[string]bool{}}
		err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if p == "." {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			size := info.Size()
			mode := int64(0600)
			typ := byte(tar.TypeReg)
			if d.IsDir() {
				size = 0
				mode = 0700
				typ = tar.TypeDir
			} else if !info.Mode().IsRegular() {
				return fmt.Errorf("unsupported source entry: %q", p)
			}
			if err = limits.accept(p, size); err != nil {
				return err
			}
			h := &tar.Header{Name: p, Mode: mode, Size: size, Typeflag: typ, ModTime: info.ModTime().UTC().Truncate(time.Second), Format: tar.FormatPAX}
			if err = tw.WriteHeader(h); err != nil {
				return err
			}
			if typ == tar.TypeDir {
				return nil
			}
			in, err := openRegular(root, p)
			if err != nil {
				return err
			}
			defer in.Close()
			a, err := in.Stat()
			if err != nil || !os.SameFile(info, a) || a.Size() != size || !info.ModTime().Equal(a.ModTime()) {
				return errors.New("source changed; use a consistent snapshot")
			}
			if _, err = io.CopyN(tw, ctxReader{ctx, in}, size); err != nil {
				return err
			}
			b, err := in.Stat()
			if err != nil || b.Size() != size || !info.ModTime().Equal(b.ModTime()) {
				return errors.New("source changed; use a consistent snapshot")
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err = tw.Close(); err != nil {
			return err
		}
		if err = gz.Close(); err != nil {
			return err
		}
		if err = encrypted.Close(); err != nil {
			return err
		}
		return f.Sync()
	}()
	return errors.Join(err1, f.Close())
}

func unpack(ctx context.Context, plain io.Reader, dest *os.Root) error {
	buf := bufio.NewReader(ctxReader{ctx, plain})
	gz, err := gzip.NewReader(buf)
	if err != nil {
		return err
	}
	defer gz.Close()
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	limits := archiveLimits{names: map[string]bool{}}
	dirs := map[string]bool{".": true}
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		// Only simple regular files/directories and known metadata are allowed.
		for k := range h.PAXRecords {
			switch k {
			case "path", "size", "mtime", "atime", "ctime":
			default:
				return errors.New("unsupported tar extension")
			}
		}
		if h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeReg {
			return errors.New("links and special archive objects are forbidden")
		}
		name := h.Name
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
			if h.Size != 0 {
				return errors.New("directory has nonzero size")
			}
		}
		if !dirs[path.Dir(name)] {
			return errors.New("archive parent missing or out of order")
		}
		if err = limits.accept(name, h.Size); err != nil {
			return err
		}
		nameOS := filepath.FromSlash(name)
		if h.Typeflag == tar.TypeDir {
			if err = dest.Mkdir(nameOS, 0700); err != nil {
				return err
			}
			dirs[name] = true
			continue
		}
		f, err := dest.OpenFile(nameOS, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(f, ctxReader{ctx, tr}, h.Size)
		if copyErr == nil {
			copyErr = f.Sync()
		}
		if e := errors.Join(copyErr, f.Close()); e != nil {
			return e
		}
	}
	var extra [1]byte
	if n, err := io.ReadFull(gz, extra[:]); n != 0 || err != io.EOF {
		return errors.New("trailing tar contents or invalid gzip trailer")
	}
	if _, err := buf.Peek(1); err != io.EOF {
		return errors.New("trailing plaintext or invalid age stream")
	}
	return nil
}
func syncTree(ctx context.Context, stage string) error {
	return filepath.WalkDir(stage, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if d.IsDir() {
			return syncDirectory(p)
		}
		return nil
	})
}

func (v *Verified) Restore(ctx context.Context, newDestination string) error {
	if !v.Ready() {
		return ErrNotReady
	}
	dst, err := filepath.Abs(newDestination)
	if err != nil {
		return err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dst))
	if err != nil {
		return err
	}
	dst = filepath.Join(parent, filepath.Base(dst))
	if _, err = os.Lstat(dst); err == nil {
		return errors.New("destination already exists; choose a new name")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := openRegular(v.root, payload)
	if err != nil {
		return err
	}
	defer f.Close()
	expected := v.m.Files[payload]
	st, err := f.Stat()
	if err != nil || st.Size() != expected.Size {
		return errors.New("payload length changed")
	}
	if expected.Size == int64(1<<63-1) {
		return errors.New("unsupported payload length")
	}
	limit := &io.LimitedReader{R: ctxReader{ctx, f}, N: expected.Size + 1}
	h := sha256.New()
	plain, err := age.Decrypt(io.TeeReader(limit, h), v.identity)
	if err != nil {
		return errors.New("age did not accept the selected identity or the payload is damaged")
	}
	stage, err := os.MkdirTemp(parent, ".dv-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	r, err := os.OpenRoot(stage)
	if err != nil {
		return err
	}
	e := unpack(ctx, plain, r)
	if err = errors.Join(e, r.Close()); err != nil {
		return err
	}
	if limit.N != 1 || hex.EncodeToString(h.Sum(nil)) != expected.SHA256 {
		return errors.New("payload SHA-256 or size mismatch")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = syncTree(ctx, stage); err != nil {
		return err
	}
	if err = noReplace(stage, dst); err != nil {
		return err
	}
	if err = syncDirectory(parent); err != nil {
		return fmt.Errorf("destination was promoted, but its parent could not be synced: %w", err)
	}
	return nil
}
