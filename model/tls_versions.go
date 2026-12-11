package model

import utls "github.com/refraction-networking/utls"

var ValidTLSVersions = map[uint16]struct{}{
	utls.VersionTLS10: {},
	utls.VersionTLS11: {},
	utls.VersionTLS12: {},
	utls.VersionTLS13: {},
}
