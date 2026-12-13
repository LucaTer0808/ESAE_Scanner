package model

// Analysis holds the scan results for one host.
type Analysis struct {
	Count                     int
	TLSResults                map[TLSVersion]TlsResult
	SupportedCS               []uint16
	SupportedGroups           []uint16
	CipherSuitePref           Preference
	SupportedGroupsPrefNoKS   Preference
	SupportedGroupsPrefWithKS Preference
	CipherErrorBehaviour      ErrorBehaviour
	GroupErrorBehaviour       ErrorBehaviour
	VersionErrorBehaviour     ErrorBehaviour
	SCSVWorks                 bool
}
