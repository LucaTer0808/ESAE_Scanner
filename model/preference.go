package model

// Preference describes whose offer order the server follows when selecting a cipher suite or group.
type Preference uint16

const (
	ClientPreference Preference = iota
	ServerPreference
	Indeterminable
)

// String returns the name of the preference.
func (r Preference) String() string {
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
