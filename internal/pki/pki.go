// Package pki, dahili cihaz sertifika otoritesidir (ADR-02).
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

const (
	KindDevice = "device"
	KindNode   = "distribution_node"
	KindServer = "server"
)

type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	PEM  []byte
}

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)) }

func NewCA(name string, years int) (*CA, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: name, Organization: []string{"LMS"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(years, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kp, err := KeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	ca, err := LoadCA(CertPEM(der), kp)
	return ca, kp, err
}

func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	c, err := ParseCert(certPEM)
	if err != nil {
		return nil, fmt.Errorf("CA sertifikası: %w", err)
	}
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return nil, errors.New("CA anahtarı PEM değil")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		if k, err = x509.ParseECPrivateKey(b.Bytes); err != nil {
			return nil, fmt.Errorf("CA anahtarı: %w", err)
		}
	}
	s, ok := k.(crypto.Signer)
	if !ok || !c.IsCA {
		return nil, errors.New("sertifika otorite sertifikası değil")
	}
	if pub, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(s.Public()) {
		return nil, errors.New("CA anahtarı sertifikayla eşleşmiyor")
	}
	return &CA{Cert: c, Key: s, PEM: certPEM}, nil
}

func CertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func KeyPEM(k any) ([]byte, error) {
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}

func ParseCert(p []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(p)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("PEM sertifika değil")
	}
	return x509.ParseCertificate(b.Bytes)
}

// NewCSR, agent tarafında anahtar üretir; özel anahtar cihazdan hiç çıkmaz.
func NewCSR(hostname string) (csrPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: hostname}}, key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = KeyPEM(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), keyPEM, err
}

func ParseCSR(p []byte) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, errors.New("CSR PEM değil")
	}
	c, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, err
	}
	return c, c.CheckSignature()
}

// Issue, CN=deviceID ve SAN=hosts ile sertifika imzalar. Konu bilgisi CSR'dan değil çağırandan gelir.
func (ca *CA) Issue(pub crypto.PublicKey, deviceID, kind string, hosts []string, ttl time.Duration) (*x509.Certificate, []byte, error) {
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: deviceID, OrganizationalUnit: []string{kind}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(ttl), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	switch kind {
	case KindNode:
		t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	case KindServer:
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else if h != "" {
			t.DNSNames = append(t.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, nil, err
	}
	c, err := x509.ParseCertificate(der)
	return c, CertPEM(der), err
}

// CRL, iptal listesini imzalar.
func (ca *CA) CRL(revoked []x509.RevocationListEntry, number int64, ttl time.Duration) ([]byte, error) {
	now := time.Now()
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(ttl), RevokedCertificateEntries: revoked}, ca.Cert, ca.Key)
}

// VerifyCRL, listeyi imza ve geçerlilikle doğrular ve iptal edilen seri numaralarını döndürür.
func VerifyCRL(der []byte, ca *x509.Certificate) (map[string]bool, time.Time, error) {
	l, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := l.CheckSignatureFrom(ca); err != nil {
		return nil, time.Time{}, fmt.Errorf("CRL imzası geçersiz: %w", err)
	}
	m := make(map[string]bool, len(l.RevokedCertificateEntries))
	for _, e := range l.RevokedCertificateEntries {
		m[e.SerialNumber.Text(16)] = true
	}
	return m, l.NextUpdate, nil
}
