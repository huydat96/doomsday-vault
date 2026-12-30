package vault

import (
	"errors"
	"os"
	"path/filepath"
)

const RecommendedPassphraseLength = 24

// ValidateNewPassphrase defines enrollment policy only. Existing envelopes
// still use the exact original password bytes, including legacy UTF-8.
func ValidateNewPassphrase(password []byte) error {
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("new passphrase must be 12–1024 printable ASCII characters")
	}
	for _, b := range password {
		if b < 0x20 || b > 0x7e {
			return errors.New("new passphrase must contain only printable ASCII (U+0020–U+007E)")
		}
	}
	return nil
}

// WeakNewPassphrase flags short and obviously repeated patterns. This is a
// limited warning, not an estimate of entropy or a guarantee of strength.
func WeakNewPassphrase(password []byte) bool {
	if len(password) < RecommendedPassphraseLength {
		return true
	}
	for period := 1; period <= 8 && period*2 <= len(password); period++ {
		repeated := true
		for i := period; i < len(password); i++ {
			if password[i] != password[i%period] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}
	return false
}

// WrapInfo contains only public verification information, never a secret.
// RecipientFingerprint is SHA-256 of the canonical age recipient string
// encoded as UTF-8, with no trailing LF. SHA256 covers the exact file bytes.
type WrapInfo struct {
	Role                 string
	Recipient            string
	RecipientFingerprint string
	SHA256               string
}

// CheckWrap validates and unlocks a standalone envelope; no backup package,
// signature pin, network call, or password normalization is involved.
func CheckWrap(path string, password []byte) (WrapInfo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return WrapInfo{}, errors.New("invalid wrap path")
	}
	root, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return WrapInfo{}, errors.New("cannot open wrap directory")
	}
	defer root.Close()
	b, err := readRoot(root, filepath.Base(abs), 4096)
	if err != nil {
		return WrapInfo{}, errors.New("cannot read wrap: expected a small regular file")
	}
	var env Envelope
	if decodeJSON(b, &env) != nil || !env.valid(env.Role) {
		return WrapInfo{}, errors.New("invalid identity envelope")
	}
	// unlock verifies AEAD and that the decrypted identity matches Recipient.
	// Drop the identity immediately; Go cannot promise zeroization of all copies.
	if _, err := env.unlock(password); err != nil {
		return WrapInfo{}, err
	}
	return WrapInfo{Role: env.Role, Recipient: env.Recipient,
		RecipientFingerprint: digest([]byte(env.Recipient)), SHA256: digest(b)}, nil
}

// CreateWrap generates a new envelope in a private sibling temporary file,
// verifies it from disk, promotes without overwrite, and reopens the exact
// final file. The caller must use an access-controlled local directory.
func CreateWrap(path, role string, password []byte) (WrapInfo, error) {
	if !validRole(role) {
		return WrapInfo{}, errors.New("choose role A, B, C or D")
	}
	if err := ValidateNewPassphrase(password); err != nil {
		return WrapInfo{}, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return WrapInfo{}, errors.New("invalid wrap output path")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return WrapInfo{}, errors.New("wrap output directory must exist")
	}
	abs = filepath.Join(parent, filepath.Base(abs))
	if _, err := os.Lstat(abs); !errors.Is(err, os.ErrNotExist) {
		return WrapInfo{}, errors.New("wrap output must be a new file")
	}
	env, err := Register(role, password)
	if err != nil {
		return WrapInfo{}, err
	}
	raw, err := encodeJSON(env)
	if err != nil {
		return WrapInfo{}, err
	}
	temp, err := os.CreateTemp(parent, ".dv-enroll-*")
	if err != nil {
		return WrapInfo{}, errors.New("cannot create a temporary wrap in the chosen directory")
	}
	tmp := temp.Name()
	promoted := false
	defer func() {
		if !promoted {
			_ = os.Remove(tmp)
		}
	}()
	_, err = temp.Write(raw)
	if err == nil {
		err = temp.Sync()
	}
	if err = errors.Join(err, temp.Close()); err != nil {
		return WrapInfo{}, errors.New("cannot write the temporary wrap")
	}
	info, err := CheckWrap(tmp, password)
	if err != nil || info.Role != role || info.Recipient != env.Recipient || info.SHA256 != digest(raw) {
		return WrapInfo{}, errors.New("temporary wrap failed self-verification")
	}
	if err := noReplace(tmp, abs); err != nil {
		return WrapInfo{}, errors.New("could not save wrap without overwriting an existing file")
	}
	promoted = true
	if err := syncDirectory(parent); err != nil {
		return WrapInfo{}, errors.New("wrap saved but directory sync failed; check the saved wrap before use")
	}
	final, err := CheckWrap(abs, password)
	if err != nil || final != info {
		return WrapInfo{}, errors.New("saved wrap failed self-verification; do not use it")
	}
	return final, nil
}
