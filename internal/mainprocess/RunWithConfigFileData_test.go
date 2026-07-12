package mainprocess_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tomaluca95/simple-certificate-generator/internal/mainprocess"
	"github.com/tomaluca95/simple-certificate-generator/internal/types"
	"gopkg.in/yaml.v3"
)

func writeConfig(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRootCA(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test Root CA
            country:
                - IT
            organization:
                - Test Org
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-cert.pem"))
}

func TestRootCAWithCRL(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        crl_filename: ca-crl.pem
        serial_number: 1
        subject:
            common_name: Test Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
        crl_ttl: 876000h
        revoked_serials:
        - 5
        - 6
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-crl.pem"))
}

func TestLeafSigning(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048

-   kind: LEAF
    issuer:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 2
        subject:
            common_name: test.example.com
        validity:
            years: 0
            months: 6
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-cert.pem"))
}

func TestSelfSignedLeaf(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: LEAF
    options:
        private_key_filename: selfsigned-key.pem
        certificate_filename: selfsigned-cert.pem
        serial_number: 1
        subject:
            common_name: selfsigned.example.com
            organization:
                - Test
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "selfsigned-key.pem"))
	assertFileExists(t, filepath.Join(dir, "selfsigned-cert.pem"))
}

func TestIntermediateCAChain(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: root-ca-key.pem
        certificate_filename: root-ca-cert.pem
        serial_number: 1
        subject:
            common_name: Root CA
        validity:
            years: 5
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048

-   kind: CA
    issuer:
        private_key_filename: root-ca-key.pem
        certificate_filename: root-ca-cert.pem
    options:
        private_key_filename: intermediate-ca-key.pem
        certificate_filename: intermediate-ca-cert.pem
        serial_number: 2
        subject:
            common_name: Intermediate CA
        validity:
            years: 2
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048

-   kind: LEAF
    issuer:
        private_key_filename: intermediate-ca-key.pem
        certificate_filename: intermediate-ca-cert.pem
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 3
        subject:
            common_name: deep.example.com
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "root-ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "root-ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "intermediate-ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "intermediate-ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-cert.pem"))
}

func TestIdempotency(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal("second run should succeed (idempotent): ", err)
	}
}

func TestInconsistentState(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	os.WriteFile(filepath.Join(dir, "ca-key.pem"), []byte("garbage"), 0600)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false)
	if err == nil {
		t.Fatal("expected error for inconsistent state (key exists, cert missing)")
	}
}

func TestMakeDirs(t *testing.T) {
	dir := t.TempDir()
	nestedDir := filepath.Join(dir, "deep", "nested")
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: deep/nested/ca-key.pem
        certificate_filename: deep/nested/ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, true); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(nestedDir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(nestedDir, "ca-cert.pem"))
}

func TestDNSandIPSANs(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: LEAF
    options:
        private_key_filename: san-key.pem
        certificate_filename: san-cert.pem
        serial_number: 1
        subject:
            common_name: san.example.com
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
        dns_sans:
            - san.example.com
            - www.san.example.com
        ip_sans:
            - 192.168.1.1
            - 10.0.0.1
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "san-key.pem"))
	assertFileExists(t, filepath.Join(dir, "san-cert.pem"))
}

func TestAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	absKeyPath := filepath.Join(dir, "abs-ca-key.pem")
	absCertPath := filepath.Join(dir, "abs-ca-cert.pem")

	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+absKeyPath+`
        certificate_filename: `+absCertPath+`
        serial_number: 1
        subject:
            common_name: Absolute Path CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, absKeyPath)
	assertFileExists(t, absCertPath)
}

func TestECDSA_P256(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: ECDSA Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: ecdsa
            config:
                curve: P-256

-   kind: LEAF
    issuer:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 2
        subject:
            common_name: ecdsa-leaf.example.com
        validity:
            years: 0
            months: 6
            days: 0
        key_config:
            type: ecdsa
            config:
                curve: P-256
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-cert.pem"))
}

func TestECDSA_P384(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: ECDSA P384 Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: ecdsa
            config:
                curve: P-384

-   kind: LEAF
    issuer:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 2
        subject:
            common_name: ecdsa-p384-leaf.example.com
        validity:
            years: 0
            months: 6
            days: 0
        key_config:
            type: ecdsa
            config:
                curve: P-384
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-cert.pem"))
}

func TestECDSA_P521(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: ECDSA P521 Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: ecdsa
            config:
                curve: P-521

-   kind: LEAF
    issuer:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 2
        subject:
            common_name: ecdsa-p521-leaf.example.com
        validity:
            years: 0
            months: 6
            days: 0
        key_config:
            type: ecdsa
            config:
                curve: P-521
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-cert.pem"))
}

func TestEd25519(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Ed25519 Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: ed25519
            config: {}

-   kind: LEAF
    issuer:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 2
        subject:
            common_name: ed25519-leaf.example.com
        validity:
            years: 0
            months: 6
            days: 0
        key_config:
            type: ed25519
            config: {}
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-cert.pem"))
}

func TestMixedKeyTypesChain(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: rsa-ca-key.pem
        certificate_filename: rsa-ca-cert.pem
        serial_number: 1
        subject:
            common_name: RSA Root CA
        validity:
            years: 1
            months: 0
            days: 0
        key_config:
            type: rsa
            config:
                size: 2048

-   kind: LEAF
    issuer:
        private_key_filename: rsa-ca-key.pem
        certificate_filename: rsa-ca-cert.pem
    options:
        private_key_filename: ecdsa-leaf-key.pem
        certificate_filename: ecdsa-leaf-cert.pem
        serial_number: 2
        subject:
            common_name: ecdsa-leaf.example.com
        validity:
            years: 0
            months: 6
            days: 0
        key_config:
            type: ecdsa
            config:
                curve: P-256

-   kind: LEAF
    issuer:
        private_key_filename: rsa-ca-key.pem
        certificate_filename: rsa-ca-cert.pem
    options:
        private_key_filename: ed25519-leaf-key.pem
        certificate_filename: ed25519-leaf-cert.pem
        serial_number: 3
        subject:
            common_name: ed25519-leaf.example.com
        validity:
            years: 0
            months: 6
            days: 0
        key_config:
            type: ed25519
            config: {}
`)

	logger := &types.StdLogger{}
	configFile := types.ConfigFileType{}
	parseConfig(t, configPath, &configFile)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configFile, dir, false); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "rsa-ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "rsa-ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "ecdsa-leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ecdsa-leaf-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "ed25519-leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "ed25519-leaf-cert.pem"))
}

func TestDuplicatePrivateKeyFilename(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: shared.pem
        certificate_filename: ca1-cert.pem
        serial_number: 1
        subject:
            common_name: First CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048

-   kind: CA
    options:
        private_key_filename: shared.pem
        certificate_filename: ca2-cert.pem
        serial_number: 2
        subject:
            common_name: Second CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for duplicate private_key_filename")
	}
}

func TestDuplicateCertificateFilename(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca1-key.pem
        certificate_filename: shared.pem
        serial_number: 1
        subject:
            common_name: First CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048

-   kind: CA
    options:
        private_key_filename: ca2-key.pem
        certificate_filename: shared.pem
        serial_number: 2
        subject:
            common_name: Second CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for duplicate certificate_filename")
	}
}

func TestCertOptionsSANsMismatch(t *testing.T) {
	dir := t.TempDir()
	logger := &types.StdLogger{}

	cfg1 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: LEAF
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 1
        subject:
            common_name: test.example.com
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        dns_sans:
            - a.example.com
`), &cfg1)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg1, dir, false); err != nil {
		t.Fatal(err)
	}

	cfg2 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: LEAF
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 1
        subject:
            common_name: test.example.com
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        dns_sans:
            - b.example.com
`), &cfg2)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg2, dir, false)
	if err == nil {
		t.Fatal("expected error for SAN mismatch")
	}
}

func TestCertOptionsSubjectMismatch(t *testing.T) {
	dir := t.TempDir()
	logger := &types.StdLogger{}

	cfg1 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: LEAF
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 1
        subject:
            common_name: test.example.com
            organization:
                - Original Corp
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg1)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg1, dir, false); err != nil {
		t.Fatal(err)
	}

	cfg2 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: LEAF
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 1
        subject:
            common_name: test.example.com
            organization:
                - Different Corp
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg2)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg2, dir, false)
	if err == nil {
		t.Fatal("expected error for subject mismatch")
	}
}

func TestUnknownCertKind(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: UNKNOWN
    options:
        private_key_filename: key.pem
        certificate_filename: cert.pem
        serial_number: 1
        subject:
            common_name: Unknown Kind
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for unknown certificate kind")
	}
}

func TestMakeDirsWithCRL(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: deep/ca-key.pem
        certificate_filename: deep/ca-cert.pem
        crl_filename: deep/ca-crl.pem
        serial_number: 1
        subject:
            common_name: Test CA with CRL
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        crl_ttl: 876000h
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, true); err != nil {
		t.Fatal(err)
	}

	assertFileExists(t, filepath.Join(dir, "deep", "ca-key.pem"))
	assertFileExists(t, filepath.Join(dir, "deep", "ca-cert.pem"))
	assertFileExists(t, filepath.Join(dir, "deep", "ca-crl.pem"))
}

func TestCAWithBadIPSan(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Bad IP CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        ip_sans:
            - not-an-ip
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for invalid IP SAN")
	}
}

func TestCAWithMissingIssuerKey(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    issuer:
        private_key_filename: nonexistent-key.pem
        certificate_filename: nonexistent-cert.pem
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 2
        subject:
            common_name: Intermediate CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for missing issuer key")
	}
}

func TestCAWithMissingIssuerCert(t *testing.T) {
	dir := t.TempDir()

	rootKeyPath := filepath.Join(dir, "root-key.pem")
	rootCertPath := filepath.Join(dir, "root-cert.pem")

	rootCfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+rootKeyPath+`
        certificate_filename: `+rootCertPath+`
        serial_number: 1
        subject:
            common_name: Root CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &rootCfg)

	logger := &types.StdLogger{}
	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, rootCfg, dir, false); err != nil {
		t.Fatal(err)
	}

	intermediateCfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    issuer:
        private_key_filename: `+rootKeyPath+`
        certificate_filename: `+filepath.Join(dir, "wrong-cert.pem")+`
    options:
        private_key_filename: int-key.pem
        certificate_filename: int-cert.pem
        serial_number: 2
        subject:
            common_name: Intermediate CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &intermediateCfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, intermediateCfg, dir, false)
	if err == nil {
		t.Fatal("expected error for missing issuer cert")
	}
}

func TestLeafWithBadURISan(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: LEAF
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 1
        subject:
            common_name: Bad URI Leaf
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        uri_sans:
            - "\x00"
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for invalid URI SAN")
	}
}

func TestLeafWithMissingIssuerKey(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: LEAF
    issuer:
        private_key_filename: nonexistent-key.pem
        certificate_filename: nonexistent-cert.pem
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 1
        subject:
            common_name: leaf.example.com
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for missing leaf issuer key")
	}
}

func TestGenerateKeyError(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Bad Key
        validity:
            years: 1
        key_config:
            type: unsupported
            config: {}
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for unsupported key type")
	}
}

func TestGenerateLeaf_GenerateKeyError(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
        serial_number: 1
        subject:
            common_name: Root CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
-   kind: LEAF
    issuer:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
    options:
        private_key_filename: `+filepath.Join(dir, "leaf-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "leaf-cert.pem")+`
        serial_number: 2
        subject:
            common_name: Bad Key Leaf
        validity:
            years: 1
        key_config:
            type: unsupported
            config: {}
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for unsupported key type in leaf")
	}
}

func TestGenerateLeaf_BuildLeafTemplateError(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
        serial_number: 1
        subject:
            common_name: Root CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
-   kind: LEAF
    issuer:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
    options:
        private_key_filename: `+filepath.Join(dir, "leaf-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "leaf-cert.pem")+`
        serial_number: 2
        subject:
            common_name: Bad SAN Leaf
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        ip_sans:
            - not-an-ip
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for bad IP SAN in leaf")
	}
}

func TestWriteKeyFileError(t *testing.T) {
	dir := t.TempDir()
	readonlyDir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(readonlyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readonlyDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(readonlyDir, 0755)

	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+filepath.Join(readonlyDir, "key.pem")+`
        certificate_filename: `+filepath.Join(dir, "cert.pem")+`
        serial_number: 1
        subject:
            common_name: Write Error CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error when writing key to read-only dir")
	}
}

func TestWriteCertFileError(t *testing.T) {
	dir := t.TempDir()
	readonlyDir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(readonlyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readonlyDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(readonlyDir, 0755)

	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+filepath.Join(dir, "key.pem")+`
        certificate_filename: `+filepath.Join(readonlyDir, "cert.pem")+`
        serial_number: 1
        subject:
            common_name: Write Error CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error when writing cert to read-only dir")
	}
}

func TestGenerateLeaf_WriteKeyFileError(t *testing.T) {
	dir := t.TempDir()
	readonlyDir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(readonlyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readonlyDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(readonlyDir, 0755)

	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
        serial_number: 1
        subject:
            common_name: Root CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
-   kind: LEAF
    issuer:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
    options:
        private_key_filename: `+filepath.Join(readonlyDir, "leaf-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "leaf-cert.pem")+`
        serial_number: 2
        subject:
            common_name: Write Error Leaf
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error when writing leaf key to read-only dir")
	}
}

func TestGenerateLeaf_WriteCertFileError(t *testing.T) {
	dir := t.TempDir()
	readonlyDir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(readonlyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readonlyDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(readonlyDir, 0755)

	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
        serial_number: 1
        subject:
            common_name: Root CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
-   kind: LEAF
    issuer:
        private_key_filename: `+filepath.Join(dir, "ca-key.pem")+`
        certificate_filename: `+filepath.Join(dir, "ca-cert.pem")+`
    options:
        private_key_filename: `+filepath.Join(dir, "leaf-key.pem")+`
        certificate_filename: `+filepath.Join(readonlyDir, "leaf-cert.pem")+`
        serial_number: 2
        subject:
            common_name: Write Error Leaf
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error when writing leaf cert to read-only dir")
	}
}

func TestExistingCertConfigMismatch(t *testing.T) {
	dir := t.TempDir()

	cfg1 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Original Name
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg1)

	logger := &types.StdLogger{}
	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg1, dir, false); err != nil {
		t.Fatal(err)
	}

	cfg2 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Different Name
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg2)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg2, dir, false)
	if err == nil {
		t.Fatal("expected error for config mismatch")
	}
}

func TestWriteCRLFileError(t *testing.T) {
	dir := t.TempDir()
	readonlyDir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(readonlyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readonlyDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(readonlyDir, 0755)

	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+filepath.Join(dir, "key.pem")+`
        certificate_filename: `+filepath.Join(dir, "cert.pem")+`
        crl_filename: `+filepath.Join(readonlyDir, "crl.pem")+`
        serial_number: 1
        subject:
            common_name: Write Error CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        crl_ttl: 876000h
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error when writing CRL to read-only dir")
	}
}

func TestMakeDirsCannotCreate(t *testing.T) {
	dir := t.TempDir()

	blockFile := filepath.Join(dir, "block")
	os.WriteFile(blockFile, []byte("I am a file"), 0644)

	cfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: block/key.pem
        certificate_filename: block/cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg)

	logger := &types.StdLogger{}
	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, true)
	if err == nil {
		t.Fatal("expected error when a file blocks directory creation")
	}
}

func TestCAWithBadCRLTTL(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        crl_filename: ca-crl.pem
        serial_number: 1
        subject:
            common_name: Bad TTL CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
        crl_ttl: not-a-duration
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for bad CRL TTL")
	}
}

func TestCircularDependency(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, `
certificates:
-   kind: CA
    issuer:
        private_key_filename: ca2-key.pem
        certificate_filename: ca2-cert.pem
    options:
        private_key_filename: ca1-key.pem
        certificate_filename: ca1-cert.pem
        serial_number: 1
        subject:
            common_name: CA One
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048

-   kind: CA
    issuer:
        private_key_filename: ca1-key.pem
        certificate_filename: ca1-cert.pem
    options:
        private_key_filename: ca2-key.pem
        certificate_filename: ca2-cert.pem
        serial_number: 2
        subject:
            common_name: CA Two
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`)

	logger := &types.StdLogger{}
	cfg := types.ConfigFileType{}
	parseConfig(t, configPath, &cfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for circular dependency")
	}
}

func TestExistingCertCorruptCert(t *testing.T) {
	dir := t.TempDir()

	cfg1 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg1)

	logger := &types.StdLogger{}
	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg1, dir, false); err != nil {
		t.Fatal(err)
	}

	os.WriteFile(filepath.Join(dir, "ca-cert.pem"), []byte("garbage"), 0644)

	cfg2 := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg2)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg2, dir, false)
	if err == nil {
		t.Fatal("expected error for corrupt cert file")
	}
}

func TestExistingCertKeyMismatch(t *testing.T) {
	dir := t.TempDir()

	genCfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &genCfg)

	logger := &types.StdLogger{}
	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, genCfg, dir, false); err != nil {
		t.Fatal(err)
	}

	regenCfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: other-key.pem
        certificate_filename: other-cert.pem
        serial_number: 2
        subject:
            common_name: Other CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &regenCfg)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, regenCfg, dir, false); err != nil {
		t.Fatal(err)
	}

	os.Remove(filepath.Join(dir, "ca-cert.pem"))
	os.Rename(filepath.Join(dir, "other-cert.pem"), filepath.Join(dir, "ca-cert.pem"))

	mismatchCfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &mismatchCfg)

	err := mainprocess.RunWithConfigFileData(context.Background(), logger, mismatchCfg, dir, false)
	if err == nil {
		t.Fatal("expected error for key/cert mismatch")
	}
}

func TestCAWithEmptyCert(t *testing.T) {
	dir := t.TempDir()

	os.WriteFile(filepath.Join(dir, "ca-key.pem"), []byte("garbage"), 0600)
	os.WriteFile(filepath.Join(dir, "ca-cert.pem"), []byte("garbage"), 0644)

	cfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: ca-key.pem
        certificate_filename: ca-cert.pem
        serial_number: 1
        subject:
            common_name: Test CA
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &cfg)

	logger := &types.StdLogger{}
	err := mainprocess.RunWithConfigFileData(context.Background(), logger, cfg, dir, false)
	if err == nil {
		t.Fatal("expected error for invalid key/cert pair")
	}
}

func TestIssuerNotInConfig(t *testing.T) {
	dir := t.TempDir()

	rootKeyPath := filepath.Join(dir, "root-key.pem")
	rootCertPath := filepath.Join(dir, "root-cert.pem")

	rootCfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: CA
    options:
        private_key_filename: `+rootKeyPath+`
        certificate_filename: `+rootCertPath+`
        serial_number: 1
        subject:
            common_name: External Root CA
        validity:
            years: 10
        key_config:
            type: rsa
            config:
                size: 2048
`), &rootCfg)

	logger := &types.StdLogger{}
	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, rootCfg, dir, false); err != nil {
		t.Fatal(err)
	}

	leafCfg := types.ConfigFileType{}
	parseConfig(t, writeConfig(t, dir, `
certificates:
-   kind: LEAF
    issuer:
        private_key_filename: `+rootKeyPath+`
        certificate_filename: `+rootCertPath+`
    options:
        private_key_filename: leaf-key.pem
        certificate_filename: leaf-cert.pem
        serial_number: 2
        subject:
            common_name: leaf.example.com
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), &leafCfg)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, leafCfg, dir, false); err != nil {
		t.Fatal(err)
	}
	assertFileExists(t, filepath.Join(dir, "leaf-key.pem"))
	assertFileExists(t, filepath.Join(dir, "leaf-cert.pem"))
}

func parseConfig(t *testing.T, configPath string, cfg *types.ConfigFileType) {
	t.Helper()
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil {
		t.Fatal(err)
	}
}

func assertFileExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected file %q to exist: %v", path, err)
	}
}
