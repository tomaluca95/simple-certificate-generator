package cryptohelpers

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
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func GenerateRSAKey(bits int) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, bits)
}

func GenerateECDSAKey(curve string) (*ecdsa.PrivateKey, error) {
	var c elliptic.Curve
	switch curve {
	case "P-256":
		c = elliptic.P256()
	case "P-384":
		c = elliptic.P384()
	case "P-521":
		c = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported ECDSA curve %q: supported curves are P-256, P-384, P-521", curve)
	}
	return ecdsa.GenerateKey(c, rand.Reader)
}

func GenerateEd25519Key() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

func GenerateKey(keyCfg types.KeyConfig) (crypto.Signer, error) {
	switch keyCfg.Type {
	case "rsa":
		return GenerateRSAKey(keyCfg.Config.Size)
	case "ecdsa":
		return GenerateECDSAKey(keyCfg.Config.Curve)
	case "ed25519":
		return GenerateEd25519Key()
	default:
		return nil, fmt.Errorf("unsupported key type %q: supported types are rsa, ecdsa, ed25519", keyCfg.Type)
	}
}

func MarshalPrivateKeyToPEM(key crypto.PrivateKey) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key does not implement crypto.Signer")
	}
	derBytes, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: derBytes,
	}), nil
}

func MarshalCertToPEM(certDER []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})
}

func MarshalCRLToPEM(crlDER []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: crlDER,
	})
}

func ParseCertificateFromFile(path string) (*x509.Certificate, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cert file %q: %w", path, err)
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %q", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse cert from %q: %w", path, err)
	}
	return cert, nil
}

func ParsePrivateKeyFromFile(path string) (crypto.PrivateKey, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %q: %w", path, err)
	}
	return ParsePrivateKeyPEM(pemData)
}

func ParsePrivateKeyPEM(pemData []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in private key data")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unsupported private key format")
}

func PublicKeyMatchesPrivateKey(pub crypto.PublicKey, priv crypto.PrivateKey) (bool, error) {
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return false, fmt.Errorf("private key does not implement crypto.Signer")
	}
	signerPub := signer.Public()
	pubBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return false, fmt.Errorf("marshal public key: %w", err)
	}
	signerPubBytes, err := x509.MarshalPKIXPublicKey(signerPub)
	if err != nil {
		return false, fmt.Errorf("marshal signer public key: %w", err)
	}
	if len(pubBytes) != len(signerPubBytes) {
		return false, nil
	}
	for i := range pubBytes {
		if pubBytes[i] != signerPubBytes[i] {
			return false, nil
		}
	}
	return true, nil
}

func BuildSubject(opts types.Subject) pkix.Name {
	return pkix.Name{
		CommonName:         opts.CommonName,
		Country:            opts.Country,
		Organization:       opts.Organization,
		OrganizationalUnit: opts.OrganizationalUnit,
		Locality:           opts.Locality,
		Province:           opts.Province,
		StreetAddress:      opts.StreetAddress,
		PostalCode:         opts.PostalCode,
	}
}

func BuildValidity(opts types.Validity) (notBefore, notAfter time.Time) {
	notBefore = time.Now()
	notAfter = notBefore.AddDate(opts.Years, opts.Months, opts.Days)
	return
}

func BuildCACertificateTemplate(opts types.CertificateOptions) (*x509.Certificate, error) {
	notBefore, notAfter := BuildValidity(opts.Validity)
	serial := big.NewInt(opts.SerialNumber)

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      BuildSubject(opts.Subject),
		NotBefore:    notBefore,
		NotAfter:     notAfter,

		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}

	dnsSANs, ipSANs, emailSANs, uriSANs, err := parseSANs(opts)
	if err != nil {
		return nil, err
	}
	template.DNSNames = dnsSANs
	template.IPAddresses = ipSANs
	template.EmailAddresses = emailSANs
	template.URIs = uriSANs

	if opts.PermittedDNSDomainsCritical {
		template.PermittedDNSDomainsCritical = true
	}

	template.PermittedDNSDomains = opts.PermittedDNSDomains
	template.ExcludedDNSDomains = opts.ExcludedDNSDomains

	for _, cidr := range opts.PermittedIPRanges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("parse permitted IP range %q: %w", cidr, err)
		}
		template.PermittedIPRanges = append(template.PermittedIPRanges, ipNet)
	}
	for _, cidr := range opts.ExcludedIPRanges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("parse excluded IP range %q: %w", cidr, err)
		}
		template.ExcludedIPRanges = append(template.ExcludedIPRanges, ipNet)
	}

	template.PermittedEmailAddresses = opts.PermittedEmailAddresses
	template.ExcludedEmailAddresses = opts.ExcludedEmailAddresses
	template.PermittedURIDomains = opts.PermittedURIDomains
	template.ExcludedURIDomains = opts.ExcludedURIDomains

	return template, nil
}

func BuildLeafCertificateTemplate(opts types.CertificateOptions) (*x509.Certificate, error) {
	notBefore, notAfter := BuildValidity(opts.Validity)
	serial := big.NewInt(opts.SerialNumber)

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      BuildSubject(opts.Subject),
		NotBefore:    notBefore,
		NotAfter:     notAfter,

		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
	}

	dnsSANs, ipSANs, emailSANs, uriSANs, err := parseSANs(opts)
	if err != nil {
		return nil, err
	}
	template.DNSNames = dnsSANs
	template.IPAddresses = ipSANs
	template.EmailAddresses = emailSANs
	template.URIs = uriSANs

	return template, nil
}

func parseSANs(opts types.CertificateOptions) (dnsNames []string, ipAddresses []net.IP, emailAddresses []string, uris []*url.URL, err error) {
	dnsNames = opts.DNSSANs

	for _, ipStr := range opts.IPSANs {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, nil, nil, nil, fmt.Errorf("invalid IP SAN %q", ipStr)
		}
		ipAddresses = append(ipAddresses, ip)
	}

	emailAddresses = opts.EmailSANs

	for _, uriStr := range opts.URISANs {
		uri, parseErr := url.Parse(uriStr)
		if parseErr != nil {
			return nil, nil, nil, nil, fmt.Errorf("invalid URI SAN %q: %w", uriStr, parseErr)
		}
		uris = append(uris, uri)
	}

	return
}

func CreateCertificate(template, parent *x509.Certificate, pubKey crypto.PublicKey, parentKey crypto.PrivateKey) ([]byte, error) {
	derBytes, err := x509.CreateCertificate(rand.Reader, template, parent, pubKey, parentKey)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	return derBytes, nil
}

func CreateCRL(cert *x509.Certificate, key crypto.Signer, revokedSerials []int64, ttl string) ([]byte, error) {
	dur, err := time.ParseDuration(ttl)
	if err != nil {
		return nil, fmt.Errorf("parse CRL TTL %q: %w", ttl, err)
	}

	now := time.Now()
	entries := make([]x509.RevocationListEntry, len(revokedSerials))
	for i, s := range revokedSerials {
		entries[i] = x509.RevocationListEntry{
			SerialNumber:   big.NewInt(s),
			RevocationTime: now,
		}
	}

	rl := &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                now,
		NextUpdate:                now.Add(dur),
		RevokedCertificateEntries: entries,
	}

	derBytes, err := x509.CreateRevocationList(rand.Reader, rl, cert, key)
	if err != nil {
		return nil, fmt.Errorf("create CRL: %w", err)
	}
	return derBytes, nil
}
