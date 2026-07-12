package mainprocess

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/tomaluca95/simple-certificate-generator/internal/cryptohelpers"
	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func processCert(ctx context.Context, logger types.Logger, cert *types.CertConfig, makeDirs bool) error {
	keyPath := cert.Options.PrivateKeyFilename
	certPath := cert.Options.CertificateFilename

	keyExists := fileExists(keyPath)
	certExists := fileExists(certPath)

	if keyExists && certExists {
		certObj, err := cryptohelpers.ParseCertificateFromFile(certPath)
		if err != nil {
			return fmt.Errorf("load cert for validation: %w", err)
		}
		keyObj, err := cryptohelpers.ParsePrivateKeyFromFile(keyPath)
		if err != nil {
			return fmt.Errorf("load key for validation: %w", err)
		}
		match, err := cryptohelpers.PublicKeyMatchesPrivateKey(certObj.PublicKey, keyObj)
		if err != nil {
			return fmt.Errorf("validate key/cert pair: %w", err)
		}
		if !match {
			return fmt.Errorf("private key and certificate do not match")
		}
		if err := validateCertAgainstConfig(certObj, cert.Options, cert.Kind); err != nil {
			return fmt.Errorf("certificate options mismatch: %w", err)
		}
		logger.Debug("msg=%q common_name=%q", "already valid, skipping", cert.Options.Subject.CommonName)
		return nil
	}

	if keyExists != certExists {
		return fmt.Errorf("inconsistent state: only one of key/cert exists (key_exists=%v cert_exists=%v)", keyExists, certExists)
	}

	if makeDirs {
		dirs := []string{filepath.Dir(keyPath), filepath.Dir(certPath)}
		if cert.Kind == types.CertKindCA && cert.Options.CRLFilename != "" {
			dirs = append(dirs, filepath.Dir(cert.Options.CRLFilename))
		}
		for _, dir := range dirs {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("create directory %q: %w", dir, err)
			}
		}
	}

	switch cert.Kind {
	case types.CertKindCA:
		return generateCA(logger, cert)
	case types.CertKindLeaf:
		return generateLeaf(logger, cert)
	default:
		return fmt.Errorf("unknown certificate kind: %s", cert.Kind)
	}
}

func generateCA(logger types.Logger, cert *types.CertConfig) error {
	opts := cert.Options

	key, err := cryptohelpers.GenerateKey(opts.KeyConfig)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	var (
		template   *x509.Certificate
		issuerKey  crypto.PrivateKey
		issuerCert *x509.Certificate
	)

	template, err = cryptohelpers.BuildCACertificateTemplate(opts)
	if err != nil {
		return err
	}

	if cert.Issuer != nil {
		issuerKey, err = cryptohelpers.ParsePrivateKeyFromFile(cert.Issuer.PrivateKeyFilename)
		if err != nil {
			return fmt.Errorf("load issuer key: %w", err)
		}
		issuerCert, err = cryptohelpers.ParseCertificateFromFile(cert.Issuer.CertificateFilename)
		if err != nil {
			return fmt.Errorf("load issuer cert: %w", err)
		}
	} else {
		issuerKey = key
		issuerCert = template
	}

	certDER, err := cryptohelpers.CreateCertificate(template, issuerCert, key.Public(), issuerKey)
	if err != nil {
		return fmt.Errorf("create CA certificate: %w", err)
	}

	keyPEM, err := cryptohelpers.MarshalPrivateKeyToPEM(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	if err := os.WriteFile(opts.PrivateKeyFilename, keyPEM, 0600); err != nil {
		return fmt.Errorf("write key %q: %w", opts.PrivateKeyFilename, err)
	}

	certPEM := cryptohelpers.MarshalCertToPEM(certDER)
	if err := os.WriteFile(opts.CertificateFilename, certPEM, 0644); err != nil {
		return fmt.Errorf("write cert %q: %w", opts.CertificateFilename, err)
	}

	logger.Debug("msg=%q kind=CA common_name=%q key=%q cert=%q", "generated", opts.Subject.CommonName, opts.PrivateKeyFilename, opts.CertificateFilename)

	if opts.CRLFilename != "" {
		parsedCert, err := cryptohelpers.ParseCertificateFromFile(opts.CertificateFilename)
		if err != nil {
			return fmt.Errorf("parse generated cert for CRL: %w", err)
		}
		crlDER, err := cryptohelpers.CreateCRL(parsedCert, key, opts.RevokedSerials, opts.CRLTTL)
		if err != nil {
			return fmt.Errorf("create CRL: %w", err)
		}
		crlPEM := cryptohelpers.MarshalCRLToPEM(crlDER)
		if err := os.WriteFile(opts.CRLFilename, crlPEM, 0644); err != nil {
			return fmt.Errorf("write CRL %q: %w", opts.CRLFilename, err)
		}
		logger.Debug("msg=%q kind=CA common_name=%q crl=%q", "CRL generated", opts.Subject.CommonName, opts.CRLFilename)
	}

	return nil
}

func generateLeaf(logger types.Logger, cert *types.CertConfig) error {
	opts := cert.Options

	key, err := cryptohelpers.GenerateKey(opts.KeyConfig)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	template, err := cryptohelpers.BuildLeafCertificateTemplate(opts)
	if err != nil {
		return err
	}

	var (
		issuerKey  crypto.PrivateKey
		issuerCert *x509.Certificate
	)

	if cert.Issuer != nil {
		issuerKey, err = cryptohelpers.ParsePrivateKeyFromFile(cert.Issuer.PrivateKeyFilename)
		if err != nil {
			return fmt.Errorf("load issuer key: %w", err)
		}
		issuerCert, err = cryptohelpers.ParseCertificateFromFile(cert.Issuer.CertificateFilename)
		if err != nil {
			return fmt.Errorf("load issuer cert: %w", err)
		}
	} else {
		issuerKey = key
		issuerCert = template
	}

	certDER, err := cryptohelpers.CreateCertificate(template, issuerCert, key.Public(), issuerKey)
	if err != nil {
		return fmt.Errorf("create leaf certificate: %w", err)
	}

	keyPEM, err := cryptohelpers.MarshalPrivateKeyToPEM(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	if err := os.WriteFile(opts.PrivateKeyFilename, keyPEM, 0600); err != nil {
		return fmt.Errorf("write key %q: %w", opts.PrivateKeyFilename, err)
	}

	certPEM := cryptohelpers.MarshalCertToPEM(certDER)
	if err := os.WriteFile(opts.CertificateFilename, certPEM, 0644); err != nil {
		return fmt.Errorf("write cert %q: %w", opts.CertificateFilename, err)
	}

	logger.Debug("msg=%q kind=LEAF common_name=%q key=%q cert=%q", "generated", opts.Subject.CommonName, opts.PrivateKeyFilename, opts.CertificateFilename)

	return nil
}

func validateCertAgainstConfig(cert *x509.Certificate, opts types.CertificateOptions, kind types.CertKind) error {
	s := opts.Subject

	if cert.Subject.CommonName != s.CommonName {
		return fmt.Errorf("subject common_name: has %q, wants %q", cert.Subject.CommonName, s.CommonName)
	}
	if !strSliceSameElements(cert.Subject.Country, s.Country) {
		return fmt.Errorf("subject country: has %v, wants %v", cert.Subject.Country, s.Country)
	}
	if !strSliceSameElements(cert.Subject.Organization, s.Organization) {
		return fmt.Errorf("subject organization: has %v, wants %v", cert.Subject.Organization, s.Organization)
	}
	if !strSliceSameElements(cert.Subject.OrganizationalUnit, s.OrganizationalUnit) {
		return fmt.Errorf("subject organizational_unit: has %v, wants %v", cert.Subject.OrganizationalUnit, s.OrganizationalUnit)
	}
	if !strSliceSameElements(cert.Subject.Locality, s.Locality) {
		return fmt.Errorf("subject locality: has %v, wants %v", cert.Subject.Locality, s.Locality)
	}
	if !strSliceSameElements(cert.Subject.Province, s.Province) {
		return fmt.Errorf("subject province: has %v, wants %v", cert.Subject.Province, s.Province)
	}
	if !strSliceSameElements(cert.Subject.StreetAddress, s.StreetAddress) {
		return fmt.Errorf("subject street_address: has %v, wants %v", cert.Subject.StreetAddress, s.StreetAddress)
	}
	if !strSliceSameElements(cert.Subject.PostalCode, s.PostalCode) {
		return fmt.Errorf("subject postal_code: has %v, wants %v", cert.Subject.PostalCode, s.PostalCode)
	}

	if !strSliceSameElements(cert.DNSNames, opts.DNSSANs) {
		return fmt.Errorf("dns_sans: has %v, wants %v", cert.DNSNames, opts.DNSSANs)
	}

	certIPs := make([]string, len(cert.IPAddresses))
	for i, ip := range cert.IPAddresses {
		certIPs[i] = ip.String()
	}
	if !strSliceSameElements(certIPs, opts.IPSANs) {
		return fmt.Errorf("ip_sans: has %v, wants %v", certIPs, opts.IPSANs)
	}

	if !strSliceSameElements(cert.EmailAddresses, opts.EmailSANs) {
		return fmt.Errorf("email_sans: has %v, wants %v", cert.EmailAddresses, opts.EmailSANs)
	}

	certURIs := make([]string, len(cert.URIs))
	for i, u := range cert.URIs {
		certURIs[i] = u.String()
	}
	if !strSliceSameElements(certURIs, opts.URISANs) {
		return fmt.Errorf("uri_sans: has %v, wants %v", certURIs, opts.URISANs)
	}

	if kind == types.CertKindCA {
		if !cert.IsCA {
			return fmt.Errorf("certificate is not a CA but kind is CA")
		}
		expectedKU := x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
		if cert.KeyUsage != expectedKU {
			return fmt.Errorf("CA key_usage: has %d, wants %d", cert.KeyUsage, expectedKU)
		}
	} else {
		if cert.IsCA {
			return fmt.Errorf("certificate is a CA but kind is LEAF")
		}
		expectedKU := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		if cert.KeyUsage != expectedKU {
			return fmt.Errorf("leaf key_usage: has %d, wants %d", cert.KeyUsage, expectedKU)
		}
		expectedExtKU := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		if !extKeyUsageSliceSameElements(cert.ExtKeyUsage, expectedExtKU) {
			return fmt.Errorf("leaf extended_key_usage: has %v, wants %v", cert.ExtKeyUsage, expectedExtKU)
		}
	}

	if kind == types.CertKindCA {
		if !strSliceSameElements(cert.PermittedDNSDomains, opts.PermittedDNSDomains) {
			return fmt.Errorf("permitted_dns_domains: has %v, wants %v", cert.PermittedDNSDomains, opts.PermittedDNSDomains)
		}
		if !strSliceSameElements(cert.ExcludedDNSDomains, opts.ExcludedDNSDomains) {
			return fmt.Errorf("excluded_dns_domains: has %v, wants %v", cert.ExcludedDNSDomains, opts.ExcludedDNSDomains)
		}
		if !strSliceSameElements(cert.PermittedEmailAddresses, opts.PermittedEmailAddresses) {
			return fmt.Errorf("permitted_email_addresses: has %v, wants %v", cert.PermittedEmailAddresses, opts.PermittedEmailAddresses)
		}
		if !strSliceSameElements(cert.ExcludedEmailAddresses, opts.ExcludedEmailAddresses) {
			return fmt.Errorf("excluded_email_addresses: has %v, wants %v", cert.ExcludedEmailAddresses, opts.ExcludedEmailAddresses)
		}
		if !strSliceSameElements(cert.PermittedURIDomains, opts.PermittedURIDomains) {
			return fmt.Errorf("permitted_uri_domains: has %v, wants %v", cert.PermittedURIDomains, opts.PermittedURIDomains)
		}
		if !strSliceSameElements(cert.ExcludedURIDomains, opts.ExcludedURIDomains) {
			return fmt.Errorf("excluded_uri_domains: has %v, wants %v", cert.ExcludedURIDomains, opts.ExcludedURIDomains)
		}

		certPermittedIPs := make([]string, len(cert.PermittedIPRanges))
		for i, ipNet := range cert.PermittedIPRanges {
			certPermittedIPs[i] = ipNet.String()
		}
		if !strSliceSameElements(certPermittedIPs, opts.PermittedIPRanges) {
			return fmt.Errorf("permitted_ip_ranges: has %v, wants %v", certPermittedIPs, opts.PermittedIPRanges)
		}
		certExcludedIPs := make([]string, len(cert.ExcludedIPRanges))
		for i, ipNet := range cert.ExcludedIPRanges {
			certExcludedIPs[i] = ipNet.String()
		}
		if !strSliceSameElements(certExcludedIPs, opts.ExcludedIPRanges) {
			return fmt.Errorf("excluded_ip_ranges: has %v, wants %v", certExcludedIPs, opts.ExcludedIPRanges)
		}
	}

	return nil
}

func strSliceSameElements(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	tmpA := make([]string, len(a))
	tmpB := make([]string, len(b))
	copy(tmpA, a)
	copy(tmpB, b)
	sort.Strings(tmpA)
	sort.Strings(tmpB)
	for i := range tmpA {
		if tmpA[i] != tmpB[i] {
			return false
		}
	}
	return true
}

func extKeyUsageSliceSameElements(a, b []x509.ExtKeyUsage) bool {
	if len(a) != len(b) {
		return false
	}
	tmpA := make([]x509.ExtKeyUsage, len(a))
	tmpB := make([]x509.ExtKeyUsage, len(b))
	copy(tmpA, a)
	copy(tmpB, b)
	sort.Slice(tmpA, func(i, j int) bool { return tmpA[i] < tmpA[j] })
	sort.Slice(tmpB, func(i, j int) bool { return tmpB[i] < tmpB[j] })
	for i := range tmpA {
		if tmpA[i] != tmpB[i] {
			return false
		}
	}
	return true
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
