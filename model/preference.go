package model

// CipherSuitePreference describes whose cipher suite order the server follows when selecting a cipher suite.
type CipherSuitePreference uint16

const (
	ClientPreference CipherSuitePreference = iota
	ServerPreference
	Indeterminable
)

// String returns the name of the preference.
func (r CipherSuitePreference) String() string {
	switch r {
	case ClientPreference:
		return "client preference"
	case ServerPreference:
		return "server preference"
	case Indeterminable:
		return "indeterminable"
	default:
		return "unknown"
	}
}
