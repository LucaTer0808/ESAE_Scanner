package analyzer

import (
	"errors"
	"fmt"
	"log"

	"github.com/LucaTer0808/ESAE_Scanner/builder"
	"github.com/LucaTer0808/ESAE_Scanner/connection"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	"github.com/LucaTer0808/ESAE_Scanner/utils"
	utls "github.com/refraction-networking/utls"
)

// SupportedTLSVersions probes TLS 1.3, 1.2, 1.1 and 1.0 and returns the result per version.
// Errors of the individual probes are joined and returned alongside the results.
func SupportedTLSVersions(host model.Host) (map[uint16]model.TlsResult, error) {
	result := make(map[uint16]model.TlsResult, 4)
	var probeErrors []error

	for _, tlsVersion := range []uint16{
		utls.VersionTLS13,
		utls.VersionTLS12,
		utls.VersionTLS11,
		utls.VersionTLS10,
	} {
		tlsResult, err := supportsTLSVersion(host, tlsVersion)
		result[tlsVersion] = tlsResult
		if err != nil {
			probeErrors = append(probeErrors, fmt.Errorf("TLS version 0x%04x: %w", tlsVersion, err))
		}
	}

	return result, errors.Join(probeErrors...)
}

// supportsTLSVersion sends a ClientHello for the given TLS version and classifies the server's answer.
func supportsTLSVersion(host model.Host, tlsVersion uint16) (model.TlsResult, error) {
	if _, ok := model.ValidTLSVersions[tlsVersion]; !ok {
		log.Fatalf("Invalid TLS version  passed: %d. This is a programming error!", tlsVersion)
	}

	cipherSuites := model.AllTLS12OrLowerCipherSuites
	if tlsVersion == utls.VersionTLS13 {
		cipherSuites = model.AllCipherSuites
	}

	clientHello := builder.BuildClientHello(
		host.Domain,
		tlsVersion,
		cipherSuites,
		model.AllGroups,
		false,
	)

	serverHello, err := connection.SendClientHello(clientHello, host.IPv4)

	if _, ok := errors.AsType[*model.HostUnreachableError](err); ok {
		return model.TlsError, err
	}

	if _, ok := errors.AsType[*model.HandshakeTimeoutError](err); ok {
		return model.TlsError, err
	}

	// Assumption: If the host was reached but an error occurred or no ServerHello was received, we count that as ABORT
	if err != nil || serverHello == nil {
		return model.TlsAbort, nil
	}

	if utils.NegotiatedVersion(*serverHello) == tlsVersion {
		return model.TlsSuccess, nil
	}

	return model.TlsDowngrade, nil // should never happen for TLS1.0
}
