package model

// TlsResult describes the outcome of probing a host for one TLS version.
type TlsResult int

const (
	TlsSuccess   TlsResult = iota // the server answered with a ServerHello of the requested version (or HelloRetryRequest)
	TlsDowngrade                  // the server answered with a ServerHello of a lower TLS version
	TlsAbort                      // no usable ServerHello was received (alert, reset, connection close, ...)
	TlsError                      // the probe failed because of a connection or handshake timeout error
)

// String returns the name of the result.
func (r TlsResult) String() string {
	switch r {
	case TlsSuccess:
		return "success"
	case TlsDowngrade:
		return "downgrade"
	case TlsAbort:
		return "abort"
	case TlsError:
		return "error"
	default:
		return "unknown"
	}
}
