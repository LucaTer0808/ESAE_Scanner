package scanner

import (
	"sync"

	"github.com/LucaTer0808/ESAE_Scanner/analyzer"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

// ScanTarget probes hosts for TLS versions, cipher suites, and groups and sends one Analysis per host to ana.
func ScanTarget(hosts <-chan model.Host, ana chan<- model.Analysis, wg *sync.WaitGroup) {
	defer wg.Done()

	for host := range hosts {
		supportedTLSVersions, versionErr := analyzer.SupportedTLSVersions(host)
		_ = versionErr

		cipherSuitesByVersion := make(map[uint16][]uint16)
		cipherSuitePreferences := make(map[uint16]model.Preference)
		cipherSuiteErrors := make(map[uint16]error)

		for _, tlsVersion := range []uint16{
			utls.VersionTLS13,
			utls.VersionTLS12,
			utls.VersionTLS11,
			utls.VersionTLS10,
		} {
			if supportedTLSVersions[tlsVersion] != model.TlsSuccess {
				continue
			}

			cipherSuites, preference, err := analyzer.AnalyseSupportedCipherSuites(host, tlsVersion)
			cipherSuitesByVersion[tlsVersion] = cipherSuites
			cipherSuitePreferences[tlsVersion] = preference
			cipherSuiteErrors[tlsVersion] = err
		}

		if supportedTLSVersions[utls.VersionTLS13] == model.TlsSuccess {
			groups, preferences, err := analyzer.AnalyseSupportedGroups(host, false)
			groupsWithKeyShare, preferencesWithKeyShare, errWithKeyShare := analyzer.AnalyseSupportedGroups(host, true)

			_, _, _, _, _, _ = groups, groupsWithKeyShare, preferences, preferencesWithKeyShare, err, errWithKeyShare
		}

		ana <- model.Analysis{}

	}
}
