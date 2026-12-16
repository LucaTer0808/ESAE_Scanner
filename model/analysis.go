package model

// Analysis holds the scan results for one host.
type Analysis struct {
	Host                      Host
	SupportedTLSVersions      map[uint16]TlsResult
	SupportedCipherSuites     map[uint16]CipherSuiteAnalysis
	SupportedGroups           GroupAnalysis
	TlsErrorBehaviour         ErrorBehavior
	CipherSuiteErrorBehaviour ErrorBehavior
	GroupErrorBehavior        ErrorBehavior
	ClientHelloCount          uint16
	SCSVSupport               SCSVSupport
}
