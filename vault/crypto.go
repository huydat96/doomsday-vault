package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	"filippo.io/age"
	sops "github.com/getsops/sops/v3"
	saes "github.com/getsops/sops/v3/aes"
	sage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	"github.com/getsops/sops/v3/stores/json"
	"golang.org/x/crypto/argon2"
	"google.golang.org/grpc"
)

const sopsVersion = "3.13.0"
const wrapVersion = "DV-WRAP-v1"

var roles = [...]string{"A", "B", "C", "D"}
var ErrPassword = errors.New("wrong password or invalid identity envelope")

type Envelope struct {
	Version    string
	Role       string
	Recipient  string
	Salt       []byte
	Nonce      []byte
	Ciphertext []byte
}

func validRole(r string) bool {
	return len(r) == 1 && r[0] >= 'A' && r[0] <= 'D'
}
func (e Envelope) valid(role string) bool {
	if e.Version != wrapVersion || e.Role != role || !validRole(role) || len(e.Salt) != 16 || len(e.Nonce) != 12 || len(e.Ciphertext) != 90 {
		return false
	}
	r, err := age.ParseX25519Recipient(e.Recipient)
	return err == nil && r.String() == e.Recipient
}
func (e Envelope) aad() []byte { return []byte(e.Version + "\x00" + e.Role + "\x00" + e.Recipient) }

func (e Envelope) aead(password []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(password, e.Salt, 3, 64*1024, 2, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func Register(role string, password []byte) (Envelope, error) {
	if !validRole(role) || len(password) < 12 || len(password) > 1024 {
		return Envelope{}, errors.New("use role A-D and a unique high-entropy passphrase of 12–1024 UTF-8 bytes")
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return Envelope{}, err
	}
	e := Envelope{Version: wrapVersion, Role: role, Recipient: id.Recipient().String(), Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	rand.Read(e.Salt)
	rand.Read(e.Nonce)
	g, err := e.aead(password)
	if err != nil {
		return Envelope{}, err
	}
	secret := []byte(id.String())
	defer clear(secret)
	e.Ciphertext = g.Seal(nil, e.Nonce, secret, e.aad())
	if !e.valid(role) {
		return Envelope{}, errors.New("unsupported age identity length")
	}
	return e, nil
}
func (e Envelope) unlock(password []byte) (*age.X25519Identity, error) {
	if len(password) < 12 || len(password) > 1024 {
		return nil, ErrPassword
	}
	g, err := e.aead(password)
	if err != nil {
		return nil, err
	}
	raw, err := g.Open(nil, e.Nonce, e.Ciphertext, e.aad())
	if err != nil {
		return nil, ErrPassword
	}
	defer clear(raw)
	id, err := age.ParseX25519Identity(string(raw))
	if err != nil || id.Recipient().String() != e.Recipient {
		return nil, ErrPassword
	}
	return id, nil
}

// The caller holds the signing seed separately from all decryption passwords.
func NewSigner() (string, []byte, error) {
	pk, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	defer clear(priv)
	seed := priv.Seed()
	defer clear(seed)
	return hex.EncodeToString(pk), append(hex.AppendEncode(nil, seed), '\n'), nil
}
func loadSigner(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 120 || !secureMode(st.Mode()) {
		return nil, errors.New("signing seed must be a small regular file; on Unix require mode 0600 or stricter")
	}
	raw, err := small(f, 120)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	seed := make([]byte, ed25519.SeedSize)
	defer clear(seed)
	trim := bytes.TrimSpace(raw)
	if len(trim) != 2*ed25519.SeedSize {
		return nil, errors.New("invalid signing seed length")
	}
	n, err := hex.Decode(seed, trim)
	if err != nil || n != ed25519.SeedSize {
		return nil, errors.New("invalid signing seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func sopsWrap(t *age.X25519Identity, envs map[string]Envelope) ([]byte, error) {
	groups := make([]sops.KeyGroup, 0, 3)
	for _, role := range roles[1:] {
		mk, err := sage.MasterKeyFromRecipient(envs[role].Recipient)
		if err != nil {
			return nil, err
		}
		groups = append(groups, sops.KeyGroup{mk})
	}
	c := saes.NewCipher()
	tree := sops.Tree{
		Branches: sops.TreeBranches{sops.TreeBranch{{Key: "identity", Value: t.String()}}},
		Metadata: sops.Metadata{Version: sopsVersion, KeyGroups: groups, ShamirThreshold: 2, UnencryptedSuffix: "_unencrypted"},
	}
	dk, errs := tree.GenerateDataKey()
	if len(errs) > 0 {
		return nil, errors.New("SOPS key group encryption failed")
	}
	defer clear(dk)
	mac, err := tree.Encrypt(dk, c)
	if err != nil {
		return nil, errors.New("SOPS identity encryption failed")
	}
	tree.Metadata.LastModified = time.Now().UTC().Truncate(time.Second)
	tree.Metadata.MessageAuthenticationCode, err = c.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return nil, errors.New("SOPS MAC encryption failed")
	}
	return json.NewStore(&config.JSONStoreConfig{Indent: 2}).EmitEncryptedFile(tree)
}

// This in-process keyservice accepts only age and only identities explicitly
// unlocked from this verified package. No env, filesystem, RPC server or fallback.
type localAge map[string]*age.X25519Identity

func (l localAge) Encrypt(context.Context, *keyservice.EncryptRequest, ...grpc.CallOption) (*keyservice.EncryptResponse, error) {
	return nil, errors.New("decrypt-only keyservice")
}
func (l localAge) Decrypt(_ context.Context, r *keyservice.DecryptRequest, _ ...grpc.CallOption) (*keyservice.DecryptResponse, error) {
	a := r.GetKey().GetAgeKey()
	if a == nil {
		return nil, errors.New("only age key groups are allowed")
	}
	id := l[a.Recipient]
	if id == nil {
		return nil, errors.New("role not unlocked")
	}
	mk, err := sage.MasterKeyFromRecipient(a.Recipient)
	if err != nil {
		return nil, errors.New("invalid age group")
	}
	mk.SetEncryptedDataKey(r.Ciphertext)
	sage.ParsedIdentities{id}.ApplyToMasterKey(mk)
	dk, err := mk.Decrypt()
	if err != nil {
		return nil, errors.New("age group rejected its share")
	}
	return &keyservice.DecryptResponse{Plaintext: dk}, nil
}

func loadEscrow(in []byte, envs map[string]Envelope) (sops.Tree, error) {
	tree, err := json.NewStore(&config.JSONStoreConfig{Indent: 2}).LoadEncryptedFile(in)
	if err != nil {
		return tree, errors.New("invalid SOPS escrow")
	}
	m := tree.Metadata
	if m.Version != sopsVersion || m.ShamirThreshold != 2 || len(m.KeyGroups) != 3 || m.UnencryptedSuffix != "_unencrypted" || m.EncryptedSuffix != "" || m.UnencryptedRegex != "" || m.EncryptedRegex != "" || m.MACOnlyEncrypted {
		return tree, errors.New("unexpected SOPS metadata")
	}
	for i, group := range m.KeyGroups {
		if len(group) != 1 {
			return tree, errors.New("expected one key per group")
		}
		key, ok := group[0].(*sage.MasterKey)
		if !ok || key.Recipient != envs[roles[i+1]].Recipient {
			return tree, errors.New("SOPS group and envelope mismatch")
		}
	}
	return tree, nil
}
func sopsUnwrap(tree sops.Tree, identities localAge) (*age.X25519Identity, error) {
	c := saes.NewCipher()
	dk, err := tree.Metadata.GetDataKeyWithKeyServices([]keyservice.KeyServiceClient{identities}, nil)
	if err != nil {
		return nil, errors.New("SOPS could not combine two distinct roles")
	}
	defer clear(dk)
	mac, err := tree.Decrypt(dk, c)
	if err != nil {
		return nil, errors.New("SOPS escrow could not be opened")
	}
	expected, err := c.Decrypt(tree.Metadata.MessageAuthenticationCode, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil || mac != expected {
		return nil, errors.New("invalid SOPS MAC")
	}
	if len(tree.Branches) != 1 || len(tree.Branches[0]) != 1 || tree.Branches[0][0].Key != "identity" {
		return nil, errors.New("unexpected escrow content")
	}
	s, ok := tree.Branches[0][0].Value.(string)
	if !ok {
		return nil, errors.New("invalid escrow identity")
	}
	id, err := age.ParseX25519Identity(s)
	if err != nil {
		return nil, fmt.Errorf("invalid decrypted age identity")
	}
	return id, nil
}
