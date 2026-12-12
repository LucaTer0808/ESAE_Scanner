package analyzer

import (
	"errors"
	"log"

	"github.com/LucaTer0808/ESAE_Scanner/builder"
	"github.com/LucaTer0808/ESAE_Scanner/connection"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

func SupportedTLSVersions(host model.Host) map[uint16]model.TlsResult {
	result := make(map[uint16]model.TlsResult, 4)

	result[utls.VersionTLS13] = supportsTLSVersion(host, utls.VersionTLS13)
	result[utls.VersionTLS12] = supportsTLSVersion(host, utls.VersionTLS12)
	result[utls.VersionTLS11] = supportsTLSVersion(host, utls.VersionTLS11)
	result[utls.VersionTLS10] = supportsTLSVersion(host, utls.VersionTLS10)

	return result
}

func supportsTLSVersion(host model.Host, tlsVersion uint16) model.TlsResult {
	if _, ok := model.ValidTLSVersions[tlsVersion]; !ok {
		log.Fatalf("Invalid TLS version  passed: %d. This is a programming error!", tlsVersion)
	}

	clientHello := builder.BuildClientHello(
		host.Domain,
		tlsVersion,
		model.AllCipherSuites,
		model.AllGroups,
		false,
	)

	serverHello, err := connection.SendClientHello(clientHello, host.IPv4)

	if _, ok := errors.AsType[*model.HostUnreachableError](err); ok {
		return model.TlsUnreachable
	}

	// Assumption: If the host was reached but an error occurred or no ServerHello was received, we count that as ABORT
	if err != nil || serverHello == nil {
		return model.TlsAbort
	}

	// Up to TLS 1.2, the negotiated version is in Vers (legacy_version/server_version). TLS 1.3 fixes Vers to 0x0303
	// and puts the negotiated version in the supported_versions extension, which utls stores in SupportedVersion.
	negotiated := serverHello.Vers
	if serverHello.SupportedVersion != 0 {
		negotiated = serverHello.SupportedVersion
	}

	if negotiated == tlsVersion {
		return model.TlsSuccess
	}

	return model.TlsDowngrade // should never happen for TLS1.0
}
