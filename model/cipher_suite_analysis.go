package model

// CipherSuiteAnalysis contains the supported cipher suites and their preference for a TLS version.
// It also contains the error in case the analysis did not finish
type CipherSuiteAnalysis struct {
	CipherSuites []uint16
	Preference   Preference
	Err          error
}
