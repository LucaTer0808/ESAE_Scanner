package utils

import (
	utls "github.com/refraction-networking/utls"
)

// NegotiatedVersion returns the TLS version negotiated in the given ServerHello.
func NegotiatedVersion(serverHello utls.PubServerHelloMsg) uint16 {
	// TLS 1.3 fixes Vers to 0x0303 and puts the negotiated version in the supported_versions extension
	if serverHello.SupportedVersion == 0 {
		return serverHello.Vers
	}

	return serverHello.SupportedVersion
}
