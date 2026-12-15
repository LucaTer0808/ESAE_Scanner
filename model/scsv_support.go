package model

// SCSVSupport tracks the three possible states of SCSV support
type SCSVSupport uint16

const (
	Supported SCSVSupport = iota
	Unsupported
	Indeterminate
)

// String returns the name of the state.
func (r SCSVSupport) String() string {
	switch r {
	case Supported:
		return "Supported"
	case Unsupported:
		return "Unsupported"
	case Indeterminate:
		return "Indeterminate"
	default:
		return "unknown"
	}
}
