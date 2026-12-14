package main

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/LucaTer0808/ESAE_Scanner/cmd"
	"github.com/LucaTer0808/ESAE_Scanner/connection"
	"github.com/LucaTer0808/ESAE_Scanner/limiter"
	"github.com/LucaTer0808/ESAE_Scanner/loader"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	"github.com/LucaTer0808/ESAE_Scanner/scanner"
	"github.com/LucaTer0808/ESAE_Scanner/writer"
)

// main parses the CLI flags, enables rate limiting, loads the blocklist, starts the host loader and scanner workers, and waits until they finish.
func main() {
	cfg, err := cmd.ProcessCliArgs()
	if err != nil || cfg == nil {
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

	limiter.EnableRateLimiting(*cfg)
	connection.SetTimeoutConfiguration(*cfg)
	connection.SetTriesConfiguration(*cfg)

	// To signal the cleanup goroutine when to stop cleaning up!
	done := make(chan struct{})
	defer close(done)

	go limiter.Cleanup(done, time.Duration(cfg.CleanupInterval)*time.Second)

	go loader.LoadHosts(cfg.FilePath, &blocklist, inputChan)

	wg := startWorkers(*cfg, inputChan, outputChan)

	go waitAndCloseOutputChannel(wg, outputChan)
}

// waitAndCloseOutputChannel blocks until all scanner workers are done and then closes outputChan.
func waitAndCloseOutputChannel(wg *sync.WaitGroup, outputChan chan<- model.Analysis) {
	wg.Wait()
	close(outputChan)
}

// startWorkers starts cfg.Workers scanner goroutines that read from inputChan and write to outputChan. The returned WaitGroup is done once all of them have returned.
func startWorkers(cfg model.Configuration, inputChan <-chan model.Host, outputChan chan<- model.Analysis) *sync.WaitGroup {
	wg := &sync.WaitGroup{}
	for i := uint64(0); i < cfg.Workers; i++ {
		wg.Add(1)
		go scanner.ScanTarget(inputChan, outputChan, wg)
	}
	go writer.WriteToCSV(outputChan, cfg.OutputPath)
	return wg
}
