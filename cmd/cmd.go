package cmd

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/LucaTer0808/ESAE_Scanner/model"
)

// ProcessCliArgs parses command-line flags and validates the resulting configuration.
func ProcessCliArgs() (model.Configuration, error) {
	var cfg model.Configuration

	flag.IntVar(&cfg.Workers, "workers", 20, "Number of workers to use.")
	flag.StringVar(&cfg.FilePath, "file", "./input.csv", "Path to file to process")
	flag.StringVar(&cfg.OutputPath, "output", "./output.csv", "Path to file to write CSV output")
	flag.StringVar(&cfg.BlocklistPath, "blocklist", "./blocklist.csv", "Path to file to read blocklist")
	flag.Parse()

	if cfg.Workers <= 0 {
		return model.Configuration{}, fmt.Errorf("number of workers must be greater than zero. Received %d", cfg.Workers)
	}

	if !isValidInPath(cfg.FilePath) {
		return model.Configuration{}, fmt.Errorf("invalid file path: %s. Please provide an existing .csv file", cfg.FilePath)
	}

	if !isValidInPath(cfg.BlocklistPath) {
		return model.Configuration{}, fmt.Errorf("invalid blocklist path: %s. Please provide an existing .csv file", cfg.BlocklistPath)
	}

	if !isValidOutPath(cfg.OutputPath) {
		return model.Configuration{}, fmt.Errorf("invalid output path: %s. Please provide a .csv file that does not yet exist", cfg.OutputPath)
	}

	return cfg, nil
}

// isValidInPath reports whether path exists and has a .csv extension.
func isValidInPath(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	_, err := os.Stat(path)

	return strings.HasSuffix(lower, ".csv") &&
		len(lower) > len(".csv") &&
		err == nil
}

// isValidOutPath reports whether path names a CSV file that does not exist.
func isValidOutPath(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	_, err := os.Stat(path)

	return strings.HasSuffix(lower, ".csv") &&
		len(lower) > len(".csv") &&
		errors.Is(err, os.ErrNotExist)
}
