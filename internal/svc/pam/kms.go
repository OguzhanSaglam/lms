package pam

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	p "github.com/kurum/lms/internal/platform"
)

// KMS, veri anahtarlarını (DEK) saran ana anahtar (KEK) hizmetidir. HSM/bulut KMS bu arayüzle bağlanır.
type KMS interface {
	Wrap(dek []byte, aad string) (wrapped []byte, kekID string, err error)
	Unwrap(wrapped []byte, kekID, aad string) ([]byte, error)
	Active() string
}

type localKMS struct {
	keys   map[string]*p.Sealer
	active string
}

// newLocalKMS, "kimlik:base64anahtar;kimlik2:…" biçimini okur. İlk anahtar etkindir;
// diğerleri yalnızca eski kayıtları açmak için durur (KEK rotasyonu).
func newLocalKMS(spec string) (*localKMS, error) {
	k := &localKMS{keys: map[string]*p.Sealer{}}
	for _, part := range strings.Split(spec, ";") {
		id, b64, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok || id == "" {
			return nil, errors.New("PAM_MASTER_KEYS biçimi: kimlik:base64(32 bayt)")
		}
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("PAM_MASTER_KEYS: %s anahtarı 32 bayt base64 olmalı", id)
		}
		s, err := p.NewSealer(b)
		if err != nil {
			return nil, err
		}
		k.keys[id] = s
		if k.active == "" {
			k.active = id
		}
	}
	return k, nil
}

func (k *localKMS) Active() string { return k.active }
func (k *localKMS) Wrap(dek []byte, aad string) ([]byte, string, error) {
	return k.keys[k.active].Seal(dek, aad), k.active, nil
}
func (k *localKMS) Unwrap(w []byte, id, aad string) ([]byte, error) {
	s := k.keys[id]
	if s == nil {
		return nil, fmt.Errorf("ana anahtar bulunamadı: %s", id)
	}
	return s.Open(w, aad)
}

type envelope struct {
	Cipher, DEK []byte
	KEK         string
}

// encrypt, her gizli değeri kendi rastgele DEK'i ile şifreler; DEK yalnızca KEK ile sarılı saklanır.
func encrypt(k KMS, plain, id string) (envelope, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return envelope{}, err
	}
	s, err := p.NewSealer(dek)
	if err != nil {
		return envelope{}, err
	}
	w, kek, err := k.Wrap(dek, id)
	return envelope{s.Seal([]byte(plain), id), w, kek}, err
}

func decrypt(k KMS, e envelope, id string) (string, error) {
	dek, err := k.Unwrap(e.DEK, e.KEK, id)
	if err != nil {
		return "", err
	}
	s, err := p.NewSealer(dek)
	if err != nil {
		return "", err
	}
	b, err := s.Open(e.Cipher, id)
	return string(b), err
}

func derivePublic(priv *[32]byte) (*[32]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil, err
	}
	pub := [32]byte(k.PublicKey().Bytes())
	return &pub, nil
}
