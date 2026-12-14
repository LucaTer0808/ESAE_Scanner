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
func ProcessCliArgs() (*model.Configuration, error) {
	var cfg model.Configuration

	flag.Uint64Var(&cfg.Workers, "workers", 20, "Number of workers to use.")
	flag.StringVar(&cfg.FilePath, "file", "", "Path to file to process (required)")
	flag.StringVar(&cfg.OutputPath, "output", "", "Path to file to write CSV output (required)")
	flag.StringVar(&cfg.BlocklistPath, "blocklist", "", "Path to file to read blocklist (required)")
	flag.Uint64Var(&cfg.GlobalRateLimit, "global-rate-limit", 100, "Number of ClientHello Requests per second globally")
	flag.Uint64Var(&cfg.IPRateLimit, "ip-rate-limit", 2, "Number of ClientHello Requests per second per IP address")
	flag.Uint64Var(&cfg.CleanupInterval, "cleanup-interval", 60, "Seconds the cleanup worker sleeps between two runs")
	flag.Uint64Var(&cfg.DialTimeout, "dial-timeout", 5, "Seconds before establishing a TCP connection times out")
	flag.Uint64Var(&cfg.HandshakeTimeout, "handshake-timeout", 10, "Seconds to wait for a TLS ServerHello before timing out")
	flag.Uint64Var(&cfg.MaxTries, "max-retries", 3, "Maximum number of request sent to one target")
	flag.Parse()

	if cfg.FilePath == "" || cfg.BlocklistPath == "" || cfg.OutputPath == "" {
		return nil, fmt.Errorf("flags -file, -blocklist and -output are required")
	}

	if cfg.Workers <= 0 {
		return nil, fmt.Errorf("number of workers must be greater than zero. Received %d", cfg.Workers)
	}

	if cfg.GlobalRateLimit <= 0 {
		return nil, fmt.Errorf("global rate limit must be greater than zero. Received %d", cfg.GlobalRateLimit)
	}

	if cfg.IPRateLimit <= 0 {
		return nil, fmt.Errorf("ip rate limit must be greater than zero. Received %d", cfg.IPRateLimit)
	}

	if cfg.CleanupInterval <= 0 {
		return nil, fmt.Errorf("cleanup interval must be greater than zero. Received %d", cfg.CleanupInterval)
	}

	if cfg.DialTimeout <= 0 {
		return nil, fmt.Errorf("dial timeout must be greater than zero. Received %d", cfg.DialTimeout)
	}

	if cfg.HandshakeTimeout <= 0 {
		return nil, fmt.Errorf("handshake timeout must be greater than zero. Received %d", cfg.HandshakeTimeout)
	}

	if cfg.MaxTries <= 0 {
		return nil, fmt.Errorf("maximum number of request sent to one target must be greater than zero. Received %d", cfg.MaxTries)
	}

	if !isValidInPath(cfg.FilePath) {
		return nil, fmt.Errorf("invalid file path: %s. Please provide an existing .csv file", cfg.FilePath)
	}

	if !isValidInPath(cfg.BlocklistPath) {
		return nil, fmt.Errorf("invalid blocklist path: %s. Please provide an existing .csv file", cfg.BlocklistPath)
	}

	if !isValidOutPath(cfg.OutputPath) {
		return nil, fmt.Errorf("invalid output path: %s. Please provide a .csv file that does not yet exist", cfg.OutputPath)
	}

	return &cfg, nil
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
