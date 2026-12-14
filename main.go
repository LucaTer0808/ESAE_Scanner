package main

import (
	"fmt"
	"os"
	"sync"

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

	// Acquire all files before starting any routines to allow for an easy early return
	inFile, err := os.Open(cfg.FilePath)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer inFile.Close()

	inputChan := make(chan model.Host, cfg.Workers*4)      // choice just from the top of our heads, we just want to keep every worker busy
	outputChan := make(chan model.Analysis, cfg.Workers*4) // see above
	blocklist, err := loader.LoadBlockList(cfg.BlocklistPath)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	// Open file with write permissions after validating the blocklist to avoid truncating output on blocklist errors.
	outFile, err := os.OpenFile(cfg.OutputPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer outFile.Close()

	err = writer.WriteHeaders(outFile)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	limiter.EnableRateLimiting(*cfg)
	connection.SetTimeoutConfiguration(*cfg)
	connection.SetTriesConfiguration(*cfg)

	// To signal the cleanup goroutine when to stop cleaning up!
	done := make(chan struct{})

	go loader.LoadHosts(inFile, &blocklist, inputChan)

	writerWg := startWriter(outFile, outputChan)
	workerWg := startWorkers(*cfg, inputChan, outputChan)
	cleanerWg := startCleanup(*cfg, done)

	workerWg.Wait()
	close(outputChan)
	close(done) // so that the cleaner knows he can stop
	cleanerWg.Wait()
	writerWg.Wait()
}

// startWorkers starts cfg.Workers scanner goroutines that read from inputChan and write to outputChan. The returned WaitGroup is done once all of them have returned.
func startWorkers(cfg model.Configuration, inputChan <-chan model.Host, outputChan chan model.Analysis) *sync.WaitGroup {
	wg := &sync.WaitGroup{}
	for i := uint64(0); i < cfg.Workers; i++ {
		wg.Add(1)
		go scanner.ScanTarget(inputChan, outputChan, wg)
	}
	return wg
}

func startWriter(file *os.File, outputChan <-chan model.Analysis) *sync.WaitGroup {
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go writer.WriteToCSV(file, outputChan, wg)
	return wg
}

func startCleanup(cfg model.Configuration, done <-chan struct{}) *sync.WaitGroup {
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go limiter.Cleanup(done, cfg, wg)
	return wg
}
