package cmd

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Configuration struct {
	Workers       int
	FilePath      string
	OutputPath    string
	BlocklistPath string
}

func processCliArgs() (Configuration, error) {
	var cfg Configuration

	flag.IntVar(&cfg.Workers, "workers", 20, "Number of workers to use.")
	flag.StringVar(&cfg.FilePath, "file", "./input.csv", "Path to file to process")
	flag.StringVar(&cfg.OutputPath, "output", "./output.csv", "Path to file to write CSV output")
	flag.StringVar(&cfg.BlocklistPath, "blocklist", "./blocklist.csv", "Path to file to read blocklist")
	flag.Parse()

	if cfg.Workers <= 0 {
		return Configuration{}, fmt.Errorf("number of workers must be greater than zero. Received %d", cfg.Workers)
	}

	if !isValidInPath(cfg.FilePath) {
		return Configuration{}, fmt.Errorf("invalid file path: %s. Please provide an existing .csv file", cfg.FilePath)
	}

	if !isValidInPath(cfg.BlocklistPath) {
		return Configuration{}, fmt.Errorf("invalid blocklist path: %s. Please provide an existing .csv file", cfg.BlocklistPath)
	}

	if !isValidOutPath(cfg.OutputPath) {
		return Configuration{}, fmt.Errorf("invalid output path: %s. Please provide a .csv file that does not yet exist", cfg.OutputPath)
	}

	return cfg, nil
}

func isValidInPath(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	_, err := os.Stat(path)

	return strings.HasSuffix(lower, ".csv") &&
		len(lower) > len(".csv") &&
		err == nil
}

func isValidOutPath(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	_, err := os.Stat(path)

	return strings.HasSuffix(lower, ".csv") &&
		len(lower) > len(".csv") &&
		errors.Is(err, os.ErrNotExist)
}
