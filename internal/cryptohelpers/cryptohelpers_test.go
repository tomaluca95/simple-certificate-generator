package cryptohelpers_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/tomaluca95/simple-certificate-generator/internal/cryptohelpers"
	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func TestGenerateRSAKey(t *testing.T) {
	key, err := cryptohelpers.GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	if key.N.BitLen() != 2048 {
		t.Fatalf("expected 2048-bit key, got %d bits", key.N.BitLen())
	}
}

func TestGenerateECDSAKey_P256(t *testing.T) {
	key, err := cryptohelpers.GenerateECDSAKey("P-256")
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve.Params().Name != "P-256" {
		t.Fatalf("expected P-256 curve, got %s", key.Curve.Params().Name)
	}
}

func TestGenerateECDSAKey_P384(t *testing.T) {
	key, err := cryptohelpers.GenerateECDSAKey("P-384")
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve.Params().Name != "P-384" {
		t.Fatalf("expected P-384 curve, got %s", key.Curve.Params().Name)
	}
}

func TestGenerateECDSAKey_P521(t *testing.T) {
	key, err := cryptohelpers.GenerateECDSAKey("P-521")
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve.Params().Name != "P-521" {
		t.Fatalf("expected P-521 curve, got %s", key.Curve.Params().Name)
	}
}

func TestGenerateECDSAKey_UnsupportedCurve(t *testing.T) {
	_, err := cryptohelpers.GenerateECDSAKey("P-666")
	if err == nil {
		t.Fatal("expected error for unsupported curve")
	}
}

func TestGenerateEd25519Key(t *testing.T) {
	key, err := cryptohelpers.GenerateEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != ed25519.PrivateKeySize {
		t.Fatalf("expected Ed25519 key size %d, got %d", ed25519.PrivateKeySize, len(key))
	}
}

func TestGenerateKey_RSA(t *testing.T) {
	key, err := cryptohelpers.GenerateKey(types.KeyConfig{
		Type:   "rsa",
		Config: types.KeyConfigData{Size: 2048},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := key.(*rsa.PrivateKey); !ok {
		t.Fatal("expected *rsa.PrivateKey")
	}
}

func TestGenerateKey_ECDSA(t *testing.T) {
	key, err := cryptohelpers.GenerateKey(types.KeyConfig{
		Type:   "ecdsa",
		Config: types.KeyConfigData{Curve: "P-256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := key.(*ecdsa.PrivateKey); !ok {
		t.Fatal("expected *ecdsa.PrivateKey")
	}
}

func TestGenerateKey_Ed25519(t *testing.T) {
	key, err := cryptohelpers.GenerateKey(types.KeyConfig{
		Type:   "ed25519",
		Config: types.KeyConfigData{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := key.(ed25519.PrivateKey); !ok {
		t.Fatal("expected ed25519.PrivateKey")
	}
}

func TestGenerateKey_UnsupportedType(t *testing.T) {
	_, err := cryptohelpers.GenerateKey(types.KeyConfig{
		Type:   "dsa",
		Config: types.KeyConfigData{},
	})
	if err == nil {
		t.Fatal("expected error for unsupported key type")
	}
}

func TestMarshalPrivateKeyToPEM_RSA(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pem, err := cryptohelpers.MarshalPrivateKeyToPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(pem) == 0 {
		t.Fatal("expected non-empty PEM")
	}
}

func TestMarshalPrivateKeyToPEM_ECDSA(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pem, err := cryptohelpers.MarshalPrivateKeyToPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(pem) == 0 {
		t.Fatal("expected non-empty PEM")
	}
}

func TestMarshalPrivateKeyToPEM_Ed25519(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	pem, err := cryptohelpers.MarshalPrivateKeyToPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(pem) == 0 {
		t.Fatal("expected non-empty PEM")
	}
}

func TestMarshalPrivateKeyToPEM_NonSigner(t *testing.T) {
	_, err := cryptohelpers.MarshalPrivateKeyToPEM(notASigner{})
	if err == nil {
		t.Fatal("expected error for non-Signer key")
	}
}

func TestMarshalCertToPEM(t *testing.T) {
	der := []byte{0x30, 0x00}
	pem := cryptohelpers.MarshalCertToPEM(der)
	if len(pem) == 0 {
		t.Fatal("expected non-empty PEM")
	}
}

func TestMarshalCRLToPEM(t *testing.T) {
	der := []byte{0x30, 0x00}
	pem := cryptohelpers.MarshalCRLToPEM(der)
	if len(pem) == 0 {
		t.Fatal("expected non-empty PEM")
	}
}

func TestParseCertificateFromFile_InvalidDER(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	os.WriteFile(path, []byte("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n"), 0644)
	_, err := cryptohelpers.ParseCertificateFromFile(path)
	if err == nil {
		t.Fatal("expected parse error for invalid DER")
	}
}

func TestParseCertificateFromFile_NoPEM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	os.WriteFile(path, []byte("not pem data\n"), 0644)
	_, err := cryptohelpers.ParseCertificateFromFile(path)
	if err == nil {
		t.Fatal("expected error for non-PEM data")
	}
}

func TestParseCertificateFromFile_Missing(t *testing.T) {
	_, err := cryptohelpers.ParseCertificateFromFile("/nonexistent/cert.pem")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestParsePrivateKeyPEM_RSA_PKCS1(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der := x509.MarshalPKCS1PrivateKey(key)
	pemBlock := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}
	pemData := pem.EncodeToMemory(pemBlock)
	parsed, err := cryptohelpers.ParsePrivateKeyPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(*rsa.PrivateKey); !ok {
		t.Fatal("expected *rsa.PrivateKey")
	}
}

func TestParsePrivateKeyPEM_RSA_PKCS8(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemBlock := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	pemData := pem.EncodeToMemory(pemBlock)
	parsed, err := cryptohelpers.ParsePrivateKeyPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(*rsa.PrivateKey); !ok {
		t.Fatal("expected *rsa.PrivateKey")
	}
}

func TestParsePrivateKeyPEM_EC(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	pemBlock := &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	pemData := pem.EncodeToMemory(pemBlock)
	parsed, err := cryptohelpers.ParsePrivateKeyPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(*ecdsa.PrivateKey); !ok {
		t.Fatal("expected *ecdsa.PrivateKey")
	}
}

func TestParsePrivateKeyPEM_Ed25519(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemBlock := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	pemData := pem.EncodeToMemory(pemBlock)
	parsed, err := cryptohelpers.ParsePrivateKeyPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(ed25519.PrivateKey); !ok {
		t.Fatal("expected ed25519.PrivateKey")
	}
}

func TestParsePrivateKeyPEM_Invalid(t *testing.T) {
	_, err := cryptohelpers.ParsePrivateKeyPEM([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	if err == nil {
		t.Fatal("expected error for invalid PEM data")
	}
}

func TestParsePrivateKeyPEM_NoBlock(t *testing.T) {
	_, err := cryptohelpers.ParsePrivateKeyPEM([]byte("no pem data"))
	if err == nil {
		t.Fatal("expected error for no PEM block")
	}
}

func TestParsePrivateKeyFromFile(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pem, _ := cryptohelpers.MarshalPrivateKeyToPEM(key)

	dir := t.TempDir()
	path := filepath.Join(dir, "key.pem")
	os.WriteFile(path, pem, 0600)

	parsed, err := cryptohelpers.ParsePrivateKeyFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(*rsa.PrivateKey); !ok {
		t.Fatal("expected *rsa.PrivateKey")
	}
}

func TestPublicKeyMatchesPrivateKey_Match_RSA(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	match, err := cryptohelpers.PublicKeyMatchesPrivateKey(&key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if !match {
		t.Fatal("expected keys to match")
	}
}

func TestPublicKeyMatchesPrivateKey_Mismatch(t *testing.T) {
	key1, _ := rsa.GenerateKey(rand.Reader, 2048)
	key2, _ := rsa.GenerateKey(rand.Reader, 2048)
	match, err := cryptohelpers.PublicKeyMatchesPrivateKey(&key2.PublicKey, key1)
	if err != nil {
		t.Fatal(err)
	}
	if match {
		t.Fatal("expected keys not to match")
	}
}

type notASigner struct{}

func (n notASigner) Public() crypto.PublicKey { return nil }

func TestPublicKeyMatchesPrivateKey_NonSigner(t *testing.T) {
	_, err := cryptohelpers.PublicKeyMatchesPrivateKey(nil, notASigner{})
	if err == nil {
		t.Fatal("expected error for non-Signer key")
	}
}

func TestPublicKeyMatchesPrivateKey_ECDSA(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	match, err := cryptohelpers.PublicKeyMatchesPrivateKey(&key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if !match {
		t.Fatal("expected ECDSA keys to match")
	}
}

func TestPublicKeyMatchesPrivateKey_Ed25519(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	match, err := cryptohelpers.PublicKeyMatchesPrivateKey(key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !match {
		t.Fatal("expected Ed25519 keys to match")
	}
}

func TestBuildSubject(t *testing.T) {
	s := cryptohelpers.BuildSubject(types.Subject{
		CommonName:         "test.example.com",
		Country:            []string{"IT"},
		Organization:       []string{"Org"},
		OrganizationalUnit: []string{"OU"},
		Locality:           []string{"Milan"},
		Province:           []string{"MI"},
		StreetAddress:      []string{"123 St"},
		PostalCode:         []string{"20100"},
	})
	if s.CommonName != "test.example.com" {
		t.Fatalf("expected CommonName test.example.com, got %s", s.CommonName)
	}
}

func TestBuildValidity(t *testing.T) {
	nb, na := cryptohelpers.BuildValidity(types.Validity{Years: 2, Months: 3, Days: 5})
	if na.Before(nb) {
		t.Fatal("notAfter should be after notBefore")
	}
}

func TestBuildCACertificateTemplate(t *testing.T) {
	tmpl, err := cryptohelpers.BuildCACertificateTemplate(types.CertificateOptions{
		SerialNumber: 1,
		Subject:      types.Subject{CommonName: "Test CA"},
		Validity:     types.Validity{Years: 1},
		DNSSANs:      []string{"ca.example.com"},
		IPSANs:       []string{"10.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tmpl.IsCA {
		t.Fatal("expected CA template to have IsCA=true")
	}
}

func TestBuildCACertificateTemplate_InvalidIP(t *testing.T) {
	_, err := cryptohelpers.BuildCACertificateTemplate(types.CertificateOptions{
		SerialNumber: 1,
		Subject:      types.Subject{CommonName: "Test"},
		Validity:     types.Validity{Years: 1},
		IPSANs:       []string{"not-an-ip"},
	})
	if err == nil {
		t.Fatal("expected error for invalid IP SAN")
	}
}

func TestBuildCACertificateTemplate_InvalidURI(t *testing.T) {
	_, err := cryptohelpers.BuildCACertificateTemplate(types.CertificateOptions{
		SerialNumber: 1,
		Subject:      types.Subject{CommonName: "Test"},
		Validity:     types.Validity{Years: 1},
		URISANs:      []string{"\x00"},
	})
	if err == nil {
		t.Fatal("expected error for invalid URI SAN")
	}
}

func TestBuildCACertificateTemplate_NameConstraints(t *testing.T) {
	tmpl, err := cryptohelpers.BuildCACertificateTemplate(types.CertificateOptions{
		SerialNumber:                1,
		Subject:                     types.Subject{CommonName: "Test CA"},
		Validity:                    types.Validity{Years: 1},
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"example.com"},
		ExcludedDNSDomains:          []string{"bad.example.com"},
		PermittedEmailAddresses:     []string{"admin@example.com"},
		ExcludedEmailAddresses:      []string{"spam@example.com"},
		PermittedURIDomains:         []string{"example.com"},
		ExcludedURIDomains:          []string{"evil.com"},
		PermittedIPRanges:           []string{"10.0.0.0/8"},
		ExcludedIPRanges:            []string{"10.0.1.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tmpl.PermittedDNSDomainsCritical {
		t.Fatal("expected PermittedDNSDomainsCritical=true")
	}
}

func TestBuildCACertificateTemplate_InvalidPermittedIPRange(t *testing.T) {
	_, err := cryptohelpers.BuildCACertificateTemplate(types.CertificateOptions{
		SerialNumber:       1,
		Subject:            types.Subject{CommonName: "Test CA"},
		Validity:           types.Validity{Years: 1},
		PermittedIPRanges:  []string{"not-a-cidr"},
	})
	if err == nil {
		t.Fatal("expected error for invalid PermittedIPRange")
	}
}

func TestBuildCACertificateTemplate_InvalidExcludedIPRange(t *testing.T) {
	_, err := cryptohelpers.BuildCACertificateTemplate(types.CertificateOptions{
		SerialNumber:     1,
		Subject:          types.Subject{CommonName: "Test CA"},
		Validity:         types.Validity{Years: 1},
		ExcludedIPRanges: []string{"not-a-cidr"},
	})
	if err == nil {
		t.Fatal("expected error for invalid ExcludedIPRange")
	}
}

func TestBuildLeafCertificateTemplate(t *testing.T) {
	tmpl, err := cryptohelpers.BuildLeafCertificateTemplate(types.CertificateOptions{
		SerialNumber: 1,
		Subject:      types.Subject{CommonName: "leaf.example.com"},
		Validity:     types.Validity{Years: 1},
		DNSSANs:      []string{"leaf.example.com"},
		EmailSANs:    []string{"admin@example.com"},
		URISANs:      []string{"spiffe://example.org/service"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if tmpl.IsCA {
		t.Fatal("expected leaf template to have IsCA=false")
	}
}

func TestBuildLeafCertificateTemplate_InvalidIP(t *testing.T) {
	_, err := cryptohelpers.BuildLeafCertificateTemplate(types.CertificateOptions{
		SerialNumber: 1,
		Subject:      types.Subject{CommonName: "Test"},
		Validity:     types.Validity{Years: 1},
		IPSANs:       []string{"bad-ip"},
	})
	if err == nil {
		t.Fatal("expected error for invalid IP SAN")
	}
}

func TestBuildLeafCertificateTemplate_InvalidURI(t *testing.T) {
	_, err := cryptohelpers.BuildLeafCertificateTemplate(types.CertificateOptions{
		SerialNumber: 1,
		Subject:      types.Subject{CommonName: "Test"},
		Validity:     types.Validity{Years: 1},
		URISANs:      []string{"\x00"},
	})
	if err == nil {
		t.Fatal("expected error for invalid URI SAN")
	}
}

func TestCreateCertificate(t *testing.T) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
	}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, err := cryptohelpers.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) == 0 {
		t.Fatal("expected non-empty DER bytes")
	}
}

func TestCreateCRL_WithRevoked(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	der, _ := cryptohelpers.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)

	crlDER, err := cryptohelpers.CreateCRL(cert, key, []int64{1, 2, 3}, "876000h")
	if err != nil {
		t.Fatal(err)
	}
	if len(crlDER) == 0 {
		t.Fatal("expected non-empty CRL DER")
	}
}

func TestCreateCRL_WithoutRevoked(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	der, _ := cryptohelpers.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)

	crlDER, err := cryptohelpers.CreateCRL(cert, key, nil, "876000h")
	if err != nil {
		t.Fatal(err)
	}
	if len(crlDER) == 0 {
		t.Fatal("expected non-empty CRL DER")
	}
}

type badSigner struct{}

func (badSigner) Public() crypto.PublicKey { return nil }

func (badSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

type badPublicKey struct{}

type badSignerWithBadPub struct{}

func (badSignerWithBadPub) Public() crypto.PublicKey { return badPublicKey{} }

func (badSignerWithBadPub) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func TestMarshalPrivateKeyToPEM_CustomSignerError(t *testing.T) {
	_, err := cryptohelpers.MarshalPrivateKeyToPEM(badSigner{})
	if err == nil {
		t.Fatal("expected error for custom signer that x509 cannot marshal")
	}
}

func TestPublicKeyMatchesPrivateKey_CustomPublicKey(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, err := cryptohelpers.PublicKeyMatchesPrivateKey(badPublicKey{}, key)
	if err == nil {
		t.Fatal("expected error for custom public key type")
	}
}

func TestPublicKeyMatchesPrivateKey_CustomSignerBadPub(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, err := cryptohelpers.PublicKeyMatchesPrivateKey(&key.PublicKey, badSignerWithBadPub{})
	if err == nil {
		t.Fatal("expected error for bad signer public key")
	}
}

func TestCreateCertificate_CustomPublicKey(t *testing.T) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
	}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, err := cryptohelpers.CreateCertificate(tmpl, tmpl, badPublicKey{}, key)
	if err == nil {
		t.Fatal("expected error for unsupported public key type")
	}
}

func TestParsePrivateKeyFromFile_Missing(t *testing.T) {
	_, err := cryptohelpers.ParsePrivateKeyFromFile("/nonexistent/key.pem")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestParseCertificateFromFile_Valid(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "valid"},
	}
	der, _ := cryptohelpers.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
	pemBytes := cryptohelpers.MarshalCertToPEM(der)

	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	os.WriteFile(path, pemBytes, 0644)

	cert, err := cryptohelpers.ParseCertificateFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "valid" {
		t.Fatalf("expected CN=valid, got %q", cert.Subject.CommonName)
	}
}

func TestPublicKeyMatchesPrivateKey_LengthMismatch(t *testing.T) {
	key1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	key2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	match, err := cryptohelpers.PublicKeyMatchesPrivateKey(&key2048.PublicKey, key1024)
	if err != nil {
		t.Fatal(err)
	}
	if match {
		t.Fatal("expected keys not to match")
	}
}

func TestCreateCRL_NoSubjectKeyId(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, _ := cryptohelpers.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)

	_, err := cryptohelpers.CreateCRL(cert, key, nil, "876000h")
	if err == nil {
		t.Fatal("expected error for cert without SubjectKeyId")
	}
}

func TestParseCertificateFromFile_InvalidPEMBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	os.WriteFile(path, []byte("-----BEGIN CERTIFICATE-----\n\u0000\u0000\u0000\n-----END CERTIFICATE-----\n"), 0644)
	_, err := cryptohelpers.ParseCertificateFromFile(path)
	if err == nil {
		t.Fatal("expected parse error for invalid DER")
	}
}

func TestParsePrivateKeyFromFile_BadPEM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.pem")
	os.WriteFile(path, []byte("garbage"), 0644)
	_, err := cryptohelpers.ParsePrivateKeyFromFile(path)
	if err == nil {
		t.Fatal("expected error for bad PEM data")
	}
}

func TestCreateCRL_NoCRLSignKeyUsage(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	der, _ := cryptohelpers.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)

	_, err := cryptohelpers.CreateCRL(cert, key, nil, "876000h")
	if err == nil {
		t.Fatal("expected error for cert without crlSign key usage")
	}
}

func TestCreateCRL_BadTTL(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	der, _ := cryptohelpers.CreateCertificate(tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)

	_, err := cryptohelpers.CreateCRL(cert, key, nil, "bad-duration")
	if err == nil {
		t.Fatal("expected error for bad TTL")
	}
}
