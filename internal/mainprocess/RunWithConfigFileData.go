package mainprocess

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func RunWithConfigFileData(
	ctx context.Context,
	logger types.Logger,
	configFile types.ConfigFileType,
	configDir string,
	makeDirs bool,
) error {
	resolveRelativePaths(configFile.Certificates, configDir)

	if err := validateNoDuplicatePaths(configFile.Certificates); err != nil {
		return err
	}

	order, err := dependencyOrderByPrivateKeysReferences(configFile.Certificates)
	if err != nil {
		return err
	}

	for _, idx := range order {
		cert := &configFile.Certificates[idx]
		if err := processCert(ctx, logger, cert, makeDirs); err != nil {
			return fmt.Errorf("certificate %q (kind=%s): %w", cert.Options.Subject.CommonName, cert.Kind, err)
		}
	}

	return nil
}

func resolveRelativePaths(certs []types.CertConfig, configDir string) {
	for i, cert := range certs {
		cert.Options.PrivateKeyFilename = resolvePath(cert.Options.PrivateKeyFilename, configDir)
		cert.Options.CertificateFilename = resolvePath(cert.Options.CertificateFilename, configDir)
		cert.Options.CRLFilename = resolvePath(cert.Options.CRLFilename, configDir)

		if cert.Issuer != nil {
			cert.Issuer.PrivateKeyFilename = resolvePath(cert.Issuer.PrivateKeyFilename, configDir)
			cert.Issuer.CertificateFilename = resolvePath(cert.Issuer.CertificateFilename, configDir)
		}
		certs[i] = cert
	}
}

func validateNoDuplicatePaths(certs []types.CertConfig) error {
	keyPaths := make(map[string]string)
	certPaths := make(map[string]string)

	for _, cert := range certs {
		cn := cert.Options.Subject.CommonName

		if prev, ok := keyPaths[cert.Options.PrivateKeyFilename]; ok {
			return fmt.Errorf("duplicate private_key_filename %q used by %q and %q", cert.Options.PrivateKeyFilename, prev, cn)
		}
		keyPaths[cert.Options.PrivateKeyFilename] = cn

		if prev, ok := certPaths[cert.Options.CertificateFilename]; ok {
			return fmt.Errorf("duplicate certificate_filename %q used by %q and %q", cert.Options.CertificateFilename, prev, cn)
		}
		certPaths[cert.Options.CertificateFilename] = cn
	}

	return nil
}

func resolvePath(p, configDir string) string {
	if p == "" {
		return p
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(configDir, p)
}
