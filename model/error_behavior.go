package model

// ErrorBehavior describes the outcome of an error-behavior probe.
type ErrorBehavior uint16

const (
	TCPErrorBehavior ErrorBehavior = iota
	TLSErrorBehavior
	IgnoreErrorBehavior
	UnrelatedError // the probe outcome does not match the classified behaviors
	NoError        // no probe was run
)

// String returns the name of the error behavior.
func (r ErrorBehavior) String() string {
	switch r {
	case TCPErrorBehavior:
		return "tcp"
	case TLSErrorBehavior:
		return "tls"
	case IgnoreErrorBehavior:
		return "ignore"
	case UnrelatedError:
		return "unrelated"
	case NoError:
		return "no error"
	default:
		return "unknown"
	}
}
