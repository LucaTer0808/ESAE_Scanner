package model

type Analysis struct {
	count                 int
	TLSResults            map[TLSVersion]TlsResult
	SupportedCS           []uint16
	SupportedGroups       []uint16
	CSClientPref          bool
	SGClientPrefNoKS      bool
	SGClientPrefWithKS    bool
	CipherErrorBehaviour  ErrorBehaviour
	GroupErrorBehaviour   ErrorBehaviour
	VersionErrorBehaviour ErrorBehaviour
	SCSVWorks             bool
}
