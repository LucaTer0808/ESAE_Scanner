package scanner

import (
	"sync"

	"github.com/LucaTer0808/ESAE_Scanner/analyzer"
	"github.com/LucaTer0808/ESAE_Scanner/model"
)

func ScanTarget(hosts <-chan model.Host, ana chan<- model.Analysis, wg *sync.WaitGroup) {
	defer wg.Done()

	for host := range hosts {
		supportedTLSVersions := analyzer.SupportedTLSVersions(host)
		_ = supportedTLSVersions

		ana <- model.Analysis{}

	}
}
