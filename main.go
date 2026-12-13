package main

import (
	"fmt"
	"os"
	"time"

	"github.com/LucaTer0808/ESAE_Scanner/cmd"
	"github.com/LucaTer0808/ESAE_Scanner/limiter"
	"github.com/LucaTer0808/ESAE_Scanner/loader"
	"github.com/LucaTer0808/ESAE_Scanner/model"
)

// main parses the CLI flags, enables rate limiting, loads the blocklist and starts the host loader.
func main() {
	cfg, err := cmd.ProcessCliArgs()

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	inputChan := make(chan model.Host, cfg.Workers*4)      // choice just from the top of our heads, we just want to keep every worker busy
	outputChan := make(chan model.Analysis, cfg.Workers*4) // see above
	blocklist, err := loader.LoadBlockList(cfg.BlocklistPath)

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	limiter.EnableRateLimiting(cfg)

	// To signal the cleanup goroutine when to stop cleaning up!
	done := make(chan struct{})
	defer close(done)

	go limiter.Cleanup(done, time.Duration(cfg.CleanupInterval)*time.Second)

	go loader.LoadHosts(cfg.FilePath, &blocklist, inputChan)

	_, _ = inputChan, outputChan // temporarily mark the channels as used until the worker pipeline is wired up
}
