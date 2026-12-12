package model

type TlsResult int

const (
	TlsSuccess     TlsResult = iota // the server answered with a ServerHello of the requested version (or HelloRetryRequest)
	TlsDowngrade                    // the server answered with a ServerHello of a lower TLS version
	TlsAbort                        // no ServerHello was received (alert, reset, timeout, ...)
	TlsUnreachable                  // the TCP connection could not be established
)

func (r TlsResult) String() string {
	switch r {
	case TlsSuccess:
		return "success"
	case TlsDowngrade:
		return "downgrade"
	case TlsAbort:
		return "abort"
	case TlsUnreachable:
		return "unreachable"
	default:
		return "unknown"
	}
}
