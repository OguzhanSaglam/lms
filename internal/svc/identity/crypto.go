package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const argonTime, argonMem, argonPar = 2, 64 * 1024, 2

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	h := argon2.IDKey([]byte(pw), salt, argonTime, argonMem, argonPar, 32)
	return fmt.Sprintf("argon2id$%d$%d$%d$%s$%s", argonTime, argonMem, argonPar, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(h))
}

var dummyHash = hashPassword("kullanici-yok")

func checkPassword(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 6 {
		_ = checkPassword(dummyHash, pw) // kullanıcı yokken de aynı süreyi harca
		return false
	}
	var t, m uint32
	var par uint8
	_, _ = fmt.Sscan(p[1], &t)
	_, _ = fmt.Sscan(p[2], &m)
	_, _ = fmt.Sscan(p[3], &par)
	salt, e1 := base64.RawStdEncoding.DecodeString(p[4])
	want, e2 := base64.RawStdEncoding.DecodeString(p[5])
	if e1 != nil || e2 != nil || t == 0 || par == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(argon2.IDKey([]byte(pw), salt, t, m, par, uint32(len(want))), want) == 1
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return b32.EncodeToString(b)
}

func totpAt(secret string, step int64) string {
	k, err := b32.DecodeString(secret)
	if err != nil {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	h := hmac.New(sha1.New, k)
	h.Write(msg[:])
	s := h.Sum(nil)
	o := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1000000)
}

// TOTPNow, testlerin ve kurulum aracının kullandığı güncel koddur.
func TOTPNow(secret string) string { return totpAt(secret, time.Now().Unix()/30) }

// checkTOTP, ±1 adım toleransla doğrular; lastStep aynı kodun yeniden kullanımını engeller.
func checkTOTP(secret, code string, lastStep int64) (int64, bool) {
	now := time.Now().Unix() / 30
	for s := now - 1; s <= now+1; s++ {
		if s > lastStep && subtle.ConstantTimeCompare([]byte(totpAt(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// newEnrollCode, 80 bit entropili, okunması kolay bir kod üretir.
func newEnrollCode() string {
	const alphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789QX" // karışabilen harfler yok
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[b[i]&31]
	}
	return fmt.Sprintf("%s-%s-%s-%s", b[:4], b[4:8], b[8:12], b[12:])
}

func normCode(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
}
