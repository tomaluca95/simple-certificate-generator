package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func TestRunDefaultConfigNotFound(t *testing.T) {
	dir := t.TempDir()
	origDir, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origDir)

	err := run([]string{}, &types.StdLogger{}, context.Background())
	if err == nil {
		t.Fatal("expected error for missing default config.yml")
	}
}

func TestRunCustomConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "myconfig.yml")
	os.WriteFile(configPath, []byte("certificates:\n"), 0644)

	err := run([]string{configPath}, &types.StdLogger{}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
}

func TestRunMakeDirsFlag(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yml")
	os.WriteFile(configPath, []byte(`certificates:
-   kind: CA
    options:
        private_key_filename: nested/key.pem
        certificate_filename: nested/cert.pem
        serial_number: 1
        subject:
            common_name: Test
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), 0644)

	err := run([]string{"--make-dirs", configPath}, &types.StdLogger{}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "nested", "key.pem")); err != nil {
		t.Fatal("expected make-dirs to create nested directories: ", err)
	}
}

func TestRunMakeDirsFlagOrder(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yml")
	os.WriteFile(configPath, []byte("certificates:\n"), 0644)

	err := run([]string{configPath, "--make-dirs"}, &types.StdLogger{}, context.Background())
	if err == nil {
		t.Fatal("expected error: --make-dirs after config file")
	}
}

func TestRunUnknownFlag(t *testing.T) {
	err := run([]string{"--unknown-flag"}, &types.StdLogger{}, context.Background())
	if err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestRunExtraArg(t *testing.T) {
	err := run([]string{"config.yml", "extra-arg"}, &types.StdLogger{}, context.Background())
	if err == nil {
		t.Fatal("expected error for extra argument")
	}
}

func TestRunBadYAML(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yml")
	os.WriteFile(configPath, []byte("{{{bad yaml"), 0644)

	err := run([]string{configPath}, &types.StdLogger{}, context.Background())
	if err == nil {
		t.Fatal("expected error for bad YAML")
	}
}

func TestRunAbsPathError(t *testing.T) {
	err := run([]string{"\x00"}, &types.StdLogger{}, context.Background())
	if err == nil {
		t.Fatal("expected error for null-byte path")
	}
}

func TestRunProcessError(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yml")
	os.WriteFile(configPath, []byte(`certificates:
-   kind: UNKNOWN
    options:
        private_key_filename: key.pem
        certificate_filename: cert.pem
        serial_number: 1
        subject:
            common_name: Bad
        validity:
            years: 1
        key_config:
            type: rsa
            config:
                size: 2048
`), 0644)

	err := run([]string{configPath}, &types.StdLogger{}, context.Background())
	if err == nil {
		t.Fatal("expected error for bad cert kind in run")
	}
}
