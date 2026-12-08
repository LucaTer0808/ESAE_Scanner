package main

import (
	"fmt"
	"os"

	"github.com/LucaTer0808/ESAE_Scanner/cmd"
	"github.com/LucaTer0808/ESAE_Scanner/model"
)

func main() {
	cfg, err := cmd.ProcessCliArgs()

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "An error occurred: ", err)
		os.Exit(1)
	}

	inputChan := make(chan model.Host, cfg.Workers*4)      // choice just from the top of our heads, we just want to keep every worker busy
	outputChan := make(chan model.Analysis, cfg.Workers*4) // see above

	_, _ = inputChan, outputChan // just to surpress pipeline
}
