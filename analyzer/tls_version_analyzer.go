package analyzer

import (
	"errors"
	"log"

	"github.com/LucaTer0808/ESAE_Scanner/builder"
	"github.com/LucaTer0808/ESAE_Scanner/connection"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	"github.com/LucaTer0808/ESAE_Scanner/utils"
	utls "github.com/refraction-networking/utls"
)

// SupportedTLSVersions probes TLS 1.3, 1.2, 1.1 and 1.0 and returns the result per version.
func SupportedTLSVersions(host model.Host) map[uint16]model.TlsResult {
	result := make(map[uint16]model.TlsResult, 4)

	for _, tlsVersion := range []uint16{
		utls.VersionTLS13,
		utls.VersionTLS12,
		utls.VersionTLS11,
		utls.VersionTLS10,
	} {
		result[tlsVersion] = supportsTLSVersion(host, tlsVersion)
	}

	return result
}

// supportsTLSVersion sends a ClientHello for the given TLS version and classifies the server's answer.
func supportsTLSVersion(host model.Host, tlsVersion uint16) model.TlsResult {
	if _, ok := model.ValidTLSVersions[tlsVersion]; !ok {
		log.Fatalf("Invalid TLS version  passed: %d. This is a programming error!", tlsVersion)
	}

	clientHello := builder.BuildClientHello(
		host.Domain,
		tlsVersion,
		model.CipherSuitesForTLSVersion(tlsVersion),
		model.AllGroups,
		false,
	)

	serverHello, err := connection.SendClientHello(clientHello, host.IPv4)

	if _, ok := errors.AsType[*model.HostUnreachableError](err); ok {
		return model.TlsError
	}

	if _, ok := errors.AsType[*model.HandshakeTimeoutError](err); ok {
		return model.TlsError
	}

	// Assumption: If the host was reached but an error occurred or no ServerHello was received, we count that as ABORT
	if err != nil || serverHello == nil {
		return model.TlsAbort
	}

	if utils.NegotiatedVersion(*serverHello) == tlsVersion {
		return model.TlsSuccess
	}

	return model.TlsDowngrade // should never happen for TLS1.0
}
