package mainprocess

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"testing"

	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func TestStrSliceSameElements_Equal(t *testing.T) {
	if !strSliceSameElements([]string{"a", "b"}, []string{"b", "a"}) {
		t.Fatal("expected equal slices")
	}
}

func TestStrSliceSameElements_DifferentLengths(t *testing.T) {
	if strSliceSameElements([]string{"a"}, []string{"a", "b"}) {
		t.Fatal("expected unequal slices")
	}
}

func TestStrSliceSameElements_SameLengthDifferent(t *testing.T) {
	if strSliceSameElements([]string{"a"}, []string{"b"}) {
		t.Fatal("expected unequal slices")
	}
}

func TestExtKeyUsageSliceSameElements_Equal(t *testing.T) {
	a := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	b := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	if !extKeyUsageSliceSameElements(a, b) {
		t.Fatal("expected equal slices")
	}
}

func TestExtKeyUsageSliceSameElements_DifferentLengths(t *testing.T) {
	a := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	b := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if extKeyUsageSliceSameElements(a, b) {
		t.Fatal("expected unequal slices")
	}
}

func TestExtKeyUsageSliceSameElements_DifferentElements(t *testing.T) {
	a := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	b := []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	if extKeyUsageSliceSameElements(a, b) {
		t.Fatal("expected unequal slices")
	}
}

func TestFileExists_Missing(t *testing.T) {
	if fileExists("/nonexistent/path") {
		t.Fatal("expected false for missing file")
	}
}

func TestValidateCertAgainstConfig_CA_Matching(t *testing.T) {
	cert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Test CA"},
		IsCA:      true,
		KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		DNSNames:  []string{"ca.example.com"},
		IPAddresses: []net.IP{net.ParseIP("10.0.0.1")},
	}
	opts := types.CertificateOptions{
		Subject:  types.Subject{CommonName: "Test CA"},
		DNSSANs:  []string{"ca.example.com"},
		IPSANs:   []string{"10.0.0.1"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateCertAgainstConfig_CN_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Original CN"},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Different CN"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for CN mismatch")
	}
}

func TestValidateCertAgainstConfig_Country_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test", Country: []string{"IT"}},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test", Country: []string{"US"}},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for country mismatch")
	}
}

func TestValidateCertAgainstConfig_OrgUnit_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test", OrganizationalUnit: []string{"OU1"}},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test", OrganizationalUnit: []string{"OU2"}},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for organizational_unit mismatch")
	}
}

func TestValidateCertAgainstConfig_Locality_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test", Locality: []string{"Milan"}},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test", Locality: []string{"Rome"}},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for locality mismatch")
	}
}

func TestValidateCertAgainstConfig_Province_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test", Province: []string{"MI"}},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test", Province: []string{"RM"}},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for province mismatch")
	}
}

func TestValidateCertAgainstConfig_Street_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test", StreetAddress: []string{"123 St"}},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test", StreetAddress: []string{"456 Ave"}},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for street_address mismatch")
	}
}

func TestValidateCertAgainstConfig_PostalCode_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:    pkix.Name{CommonName: "Test", PostalCode: []string{"20100"}},
		IsCA:       true,
		KeyUsage:   x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test", PostalCode: []string{"00100"}},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for postal_code mismatch")
	}
}

func TestValidateCertAgainstConfig_CA_IsCAMismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test"},
		IsCA:     false,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error: cert is not a CA but kind is CA")
	}
}

func TestValidateCertAgainstConfig_Leaf_IsCAMismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test"},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindLeaf)
	if err == nil {
		t.Fatal("expected error: cert is a CA but kind is LEAF")
	}
}

func TestValidateCertAgainstConfig_CA_KeyUsageMismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test"},
		IsCA:     true,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for CA key_usage mismatch")
	}
}

func TestValidateCertAgainstConfig_Leaf_KeyUsageMismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test"},
		IsCA:     false,
		KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindLeaf)
	if err == nil {
		t.Fatal("expected error for leaf key_usage mismatch")
	}
}

func TestValidateCertAgainstConfig_Leaf_ExtKeyUsageMismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "Test"},
		IsCA:        false,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindLeaf)
	if err == nil {
		t.Fatal("expected error for leaf extended_key_usage mismatch")
	}
}

func TestValidateCertAgainstConfig_IPSANs_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "Test"},
		IsCA:        true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IPAddresses: []net.IP{net.ParseIP("10.0.0.1")},
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
		IPSANs:  []string{"10.0.0.2"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for ip_sans mismatch")
	}
}

func TestValidateCertAgainstConfig_EmailSANs_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:        pkix.Name{CommonName: "Test"},
		IsCA:           true,
		KeyUsage:       x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		EmailAddresses: []string{"a@example.com"},
	}
	opts := types.CertificateOptions{
		Subject:   types.Subject{CommonName: "Test"},
		EmailSANs: []string{"b@example.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for email_sans mismatch")
	}
}

func TestValidateCertAgainstConfig_URISANs_Mismatch(t *testing.T) {
	u, _ := url.Parse("spiffe://example.org/a")
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test"},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		URIs:     []*url.URL{u},
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
		URISANs: []string{"spiffe://example.org/b"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for uri_sans mismatch")
	}
}

func TestValidateCertAgainstConfig_PermittedDNSDomains_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:             pkix.Name{CommonName: "Test"},
		IsCA:                true,
		KeyUsage:            x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedDNSDomains: []string{"example.com"},
	}
	opts := types.CertificateOptions{
		Subject:             types.Subject{CommonName: "Test"},
		PermittedDNSDomains: []string{"other.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for permitted_dns_domains mismatch")
	}
}

func TestValidateCertAgainstConfig_ExcludedDNSDomains_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:            pkix.Name{CommonName: "Test"},
		IsCA:               true,
		KeyUsage:           x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExcludedDNSDomains: []string{"bad.example.com"},
	}
	opts := types.CertificateOptions{
		Subject:            types.Subject{CommonName: "Test"},
		ExcludedDNSDomains: []string{"evil.example.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for excluded_dns_domains mismatch")
	}
}

func TestValidateCertAgainstConfig_PermittedEmail_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:                pkix.Name{CommonName: "Test"},
		IsCA:                   true,
		KeyUsage:               x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedEmailAddresses: []string{"a@example.com"},
	}
	opts := types.CertificateOptions{
		Subject:                types.Subject{CommonName: "Test"},
		PermittedEmailAddresses: []string{"b@example.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for permitted_email_addresses mismatch")
	}
}

func TestValidateCertAgainstConfig_ExcludedEmail_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:                pkix.Name{CommonName: "Test"},
		IsCA:                   true,
		KeyUsage:               x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExcludedEmailAddresses: []string{"a@example.com"},
	}
	opts := types.CertificateOptions{
		Subject:                types.Subject{CommonName: "Test"},
		ExcludedEmailAddresses: []string{"b@example.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for excluded_email_addresses mismatch")
	}
}

func TestValidateCertAgainstConfig_PermittedURI_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:           pkix.Name{CommonName: "Test"},
		IsCA:              true,
		KeyUsage:          x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedURIDomains: []string{"example.com"},
	}
	opts := types.CertificateOptions{
		Subject:           types.Subject{CommonName: "Test"},
		PermittedURIDomains: []string{"other.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for permitted_uri_domains mismatch")
	}
}

func TestValidateCertAgainstConfig_ExcludedURI_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:           pkix.Name{CommonName: "Test"},
		IsCA:              true,
		KeyUsage:          x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExcludedURIDomains: []string{"example.com"},
	}
	opts := types.CertificateOptions{
		Subject:           types.Subject{CommonName: "Test"},
		ExcludedURIDomains: []string{"other.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for excluded_uri_domains mismatch")
	}
}

func TestValidateCertAgainstConfig_PermittedIPRanges_Mismatch(t *testing.T) {
	_, ipNet1, _ := net.ParseCIDR("10.0.0.0/8")
	cert := &x509.Certificate{
		Subject:           pkix.Name{CommonName: "Test"},
		IsCA:              true,
		KeyUsage:          x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedIPRanges: []*net.IPNet{ipNet1},
	}
	opts := types.CertificateOptions{
		Subject:          types.Subject{CommonName: "Test"},
		PermittedIPRanges: []string{"192.168.0.0/16"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for permitted_ip_ranges mismatch")
	}
}

func TestValidateCertAgainstConfig_ExcludedIPRanges_Mismatch(t *testing.T) {
	_, ipNet1, _ := net.ParseCIDR("10.0.0.0/8")
	cert := &x509.Certificate{
		Subject:          pkix.Name{CommonName: "Test"},
		IsCA:             true,
		KeyUsage:         x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExcludedIPRanges: []*net.IPNet{ipNet1},
	}
	opts := types.CertificateOptions{
		Subject:         types.Subject{CommonName: "Test"},
		ExcludedIPRanges: []string{"192.168.0.0/16"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for excluded_ip_ranges mismatch")
	}
}

func TestValidateCertAgainstConfig_DNSSANs_Mismatch(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test"},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		DNSNames: []string{"a.example.com"},
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "Test"},
		DNSSANs: []string{"b.example.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err == nil {
		t.Fatal("expected error for dns_sans mismatch")
	}
}

func TestValidateCertAgainstConfig_Leaf_Matching(t *testing.T) {
	cert := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "leaf.example.com"},
		IsCA:        false,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	opts := types.CertificateOptions{
		Subject: types.Subject{CommonName: "leaf.example.com"},
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindLeaf)
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateCertAgainstConfig_EmptyNameConstraints(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Test"},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	opts := types.CertificateOptions{
		Subject:            types.Subject{CommonName: "Test"},
		PermittedDNSDomains: nil,
		ExcludedDNSDomains:  nil,
	}
	err := validateCertAgainstConfig(cert, opts, types.CertKindCA)
	if err != nil {
		t.Fatal(err)
	}
}
