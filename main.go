package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/tomaluca95/simple-certificate-generator/internal/mainprocess"
	"github.com/tomaluca95/simple-certificate-generator/internal/types"
	"gopkg.in/yaml.v3"
)

const exitCodeOperationalFailure = 2

func run(args []string, logger types.Logger, ctx context.Context) error {
	configFilename := "config.yml"
	makeDirs := false
	argsConsumed := false

	for _, arg := range args {
		if argsConsumed {
			return fmt.Errorf("unexpected argument %q", arg)
		}
		switch {
		case arg == "--make-dirs":
			makeDirs = true
		case !strings.HasPrefix(arg, "-"):
			configFilename = arg
			argsConsumed = true
		default:
			return fmt.Errorf("unknown flag %q", arg)
		}
	}

	configFileBytes, err := os.ReadFile(configFilename)
	if err != nil {
		return fmt.Errorf("failed reading config file %q: %w", configFilename, err)
	}

	configFile := types.ConfigFileType{}
	decoder := yaml.NewDecoder(bytes.NewReader(configFileBytes))
	decoder.KnownFields(true)
	if err := decoder.Decode(&configFile); err != nil {
		return fmt.Errorf("failed parsing config file %q: %w", configFilename, err)
	}

	absConfigFilename, err := filepath.Abs(configFilename)
	if err != nil {
		return fmt.Errorf("failed getting abs dir from config file %q: %w", configFilename, err)
	}

	configDir := filepath.Dir(absConfigFilename)

	if err := mainprocess.RunWithConfigFileData(ctx, logger, configFile, configDir, makeDirs); err != nil {
		return fmt.Errorf("main process failed: %w", err)
	}

	return nil
}

func main() {
	logger := &types.StdLogger{}
	ctx := context.Background()

	if err := run(os.Args[1:], logger, ctx); err != nil {
		log.Printf("level=error %v", err)
		os.Exit(exitCodeOperationalFailure)
	}
}
