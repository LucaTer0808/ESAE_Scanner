package scanner

import (
	"log"
	"slices"
	"sync"

	"github.com/LucaTer0808/ESAE_Scanner/analyzer"
	"github.com/LucaTer0808/ESAE_Scanner/limiter"
	"github.com/LucaTer0808/ESAE_Scanner/metrics"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	"github.com/LucaTer0808/ESAE_Scanner/utils"
	utls "github.com/refraction-networking/utls"
)

// tlsVersions lists the probed TLS versions from highest to lowest.
var tlsVersions = []uint16{
	utls.VersionTLS13,
	utls.VersionTLS12,
	utls.VersionTLS11,
	utls.VersionTLS10,
}

// ScanTarget probes hosts for TLS versions, cipher suites, groups and error behavior and sends one Analysis per host to ana.
func ScanTarget(hosts <-chan model.Host, ana chan<- model.Analysis, wg *sync.WaitGroup) {
	defer wg.Done()

	for host := range hosts {
		limiter.Register(host)

		ana <- analyzeHostTLSSetup(host)

		limiter.Unregister(host)
		log.Printf("%d targets scanned so far; last: %s:%s", metrics.TargetsProcessed.Add(1), host.IPv4, host.Domain)
	}
}

// analyzeHostTLSSetup runs all analyzes for the host.
func analyzeHostTLSSetup(host model.Host) model.Analysis {
	supportedTLSVersions := analyzer.SupportedTLSVersions(host)
	supportedCipherSuites := analyzeSupportedCipherSuites(host, supportedTLSVersions)
	supportedGroups := model.GroupAnalysis{Preference: model.Indeterminable}

	if supportedTLSVersions[utls.VersionTLS13] == model.TlsSuccess {
		supportedGroups = analyzeSupportedGroups(host)
	}

	tlsErrorBehavior := analyzeUnsupportedTLSVersionBehavior(host, supportedTLSVersions)
	csErrorBehavior := analyzeUnsupportedCipherSuiteBehavior(host, supportedTLSVersions, supportedCipherSuites)
	groupErrorBehavior := analyzeUnsupportedGroupBehavior(host, supportedGroups, supportedTLSVersions)
	clientHellos := metrics.TakeClientHelloCount(host)
	scsvSupport := analyzer.AnalyzeSCSVSupport(host, supportedTLSVersions)

	return model.Analysis{
		Host:                      host,
		SupportedTLSVersions:      supportedTLSVersions,
		SupportedCipherSuites:     supportedCipherSuites,
		SupportedGroups:           supportedGroups,
		TlsErrorBehaviour:         tlsErrorBehavior,
		CipherSuiteErrorBehaviour: csErrorBehavior,
		GroupErrorBehavior:        groupErrorBehavior,
		ClientHelloCount:          clientHellos,
		SCSVSupport:               scsvSupport,
	}
}

// analyzeSupportedCipherSuites returns the cipher suite analysis for every TLS version the host supports.
func analyzeSupportedCipherSuites(host model.Host, versions map[uint16]model.TlsResult) map[uint16]model.CipherSuiteAnalysis {
	analyzes := make(map[uint16]model.CipherSuiteAnalysis)

	for _, tlsVersion := range tlsVersions {
		analyzes[tlsVersion] = model.CipherSuiteAnalysis{Preference: model.Indeterminable}
		if versions[tlsVersion] != model.TlsSuccess {
			continue
		}

		cipherSuites, preference, err := analyzer.AnalyzeSupportedCipherSuites(host, tlsVersion)
		analyzes[tlsVersion] = model.CipherSuiteAnalysis{
			CipherSuites: cipherSuites,
			Preference:   preference,
			Err:          err,
		}
	}

	return analyzes
}

// analyzeSupportedGroups returns the group analysis of the host without offered key shares.
func analyzeSupportedGroups(host model.Host) model.GroupAnalysis {
	groups, preferences, err := analyzer.AnalyzeSupportedGroups(host, false)

	return model.GroupAnalysis{
		Groups:     groups,
		Preference: preferences,
		Err:        err,
	}
}

// analyzeUnsupportedTLSVersionBehavior probes the error behavior for the highest TLS version the host does not support.
func analyzeUnsupportedTLSVersionBehavior(host model.Host, versions map[uint16]model.TlsResult) model.ErrorBehavior {
	for _, tlsVersion := range tlsVersions {
		if slices.Contains([]model.TlsResult{model.TlsAbort, model.TlsDowngrade}, versions[tlsVersion]) {
			return analyzer.AnalyzeUnsupportedTLSVersion(host, tlsVersion)
		}
	}

	return model.IndeterminableErrorBehavior
}

// analyzeUnsupportedCipherSuiteBehavior probes the error behavior for unsupported cipher suites under the highest
// supported TLS version with a complete enumeration.
func analyzeUnsupportedCipherSuiteBehavior(
	host model.Host,
	tlsAnalysis map[uint16]model.TlsResult,
	csAnalysis map[uint16]model.CipherSuiteAnalysis,
) model.ErrorBehavior {
	for _, tlsVersion := range tlsVersions {
		unsupportedCipherSuites := extractUnsupportedCipherSuites(tlsVersion, csAnalysis)
		if tlsAnalysis[tlsVersion] == model.TlsSuccess &&
			csAnalysis[tlsVersion].Err == nil &&
			len(unsupportedCipherSuites) != 0 {
			return analyzer.AnalyzeUnsupportedCipherSuite(host, tlsVersion, unsupportedCipherSuites)
		}
	}

	return model.IndeterminableErrorBehavior
}

// analyzeUnsupportedGroupBehavior probes the error behavior for the groups the host does not support under TLS 1.3.
func analyzeUnsupportedGroupBehavior(host model.Host,
	analysis model.GroupAnalysis,
	tlsAnalysis map[uint16]model.TlsResult,
) model.ErrorBehavior {
	unsupportedGroups := utils.Difference(model.AllGroups, analysis.Groups)
	if analysis.Err != nil || len(analysis.Groups) == 0 || len(unsupportedGroups) == 0 {
		return model.IndeterminableErrorBehavior
	}

	return analyzer.AnalyzeUnsupportedGroup(host, unsupportedGroups)
}

// extractUnsupportedCipherSuites returns the cipher suites of the TLS version that were not found by the analysis.
func extractUnsupportedCipherSuites(tlsVersion uint16, analysis map[uint16]model.CipherSuiteAnalysis) []uint16 {
	return utils.Difference(model.CipherSuitesForTLSVersion(tlsVersion), analysis[tlsVersion].CipherSuites)
}
