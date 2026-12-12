package model

import utls "github.com/refraction-networking/utls"

type TLSVersion uint16

const (
	TLS10 TLSVersion = utls.VersionTLS10
	TLS11 TLSVersion = utls.VersionTLS11
	TLS12 TLSVersion = utls.VersionTLS12
	TLS13 TLSVersion = utls.VersionTLS13
)

func (v TLSVersion) String() string {
	return utls.VersionName(uint16(v))
}

var ValidTLSVersions = map[uint16]struct{}{
	utls.VersionTLS10: {},
	utls.VersionTLS11: {},
	utls.VersionTLS12: {},
	utls.VersionTLS13: {},
}
