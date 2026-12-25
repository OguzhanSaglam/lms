package platform

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// Sealer, AES-256-GCM ile uygulama katmanında şifreler. Çıktı biçimi: nonce || ciphertext.
type Sealer struct{ aead cipher.AEAD }

func NewSealer(key []byte) (*Sealer, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	return &Sealer{g}, err
}

// DeriveKey, uzun bir gizli değerden amaca özel 256 bit anahtar türetir.
func DeriveKey(secret, purpose string) ([]byte, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("%s için gizli anahtar en az 32 karakter olmalı", purpose)
	}
	return hkdf.Key(sha256.New, []byte(secret), nil, "lms/"+purpose, 32)
}

// Sealer, DATA_KEY ayarından amaca özel şifreleyici üretir.
func (a *App) Sealer(purpose string) (*Sealer, error) {
	k, err := DeriveKey(a.Cfg["DATA_KEY"], purpose)
	if err != nil {
		return nil, fmt.Errorf("DATA_KEY: %w", err)
	}
	return NewSealer(k)
}

func (s *Sealer) Seal(plain []byte, aad string) []byte {
	n := make([]byte, s.aead.NonceSize(), s.aead.NonceSize()+len(plain)+s.aead.Overhead())
	_, _ = rand.Read(n)
	return s.aead.Seal(n, n, plain, []byte(aad))
}

func (s *Sealer) Open(b []byte, aad string) ([]byte, error) {
	if len(b) < s.aead.NonceSize() {
		return nil, errors.New("şifreli veri kısa")
	}
	return s.aead.Open(nil, b[:s.aead.NonceSize()], b[s.aead.NonceSize():], []byte(aad))
}

func RandomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func HashToken(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
