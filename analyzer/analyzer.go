package analyzer

import (
	"errors"
	"log"

	"github.com/LucaTer0808/ESAE_Scanner/builder"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	"github.com/LucaTer0808/ESAE_Scanner/scanner"
)

func SupportsTLSVersion(host model.Host, tlsVersion uint16) model.TlsResult {
	if _, ok := model.ValidTLSVersions[tlsVersion]; !ok {
		log.Fatalf("Invalid TLS version  passed: %d. This is a programming error!", tlsVersion)
	}

	clientHello := builder.BuildClientHello(
		host.Domain,
		tlsVersion,
		scanner.AllCipherSuites,
		scanner.AllGroups,
		false,
	)

	serverHello, err := scanner.SendClientHello(clientHello, host.IPv4)

	if _, ok := errors.AsType[*model.HostUnreachableError](err); ok {
		return model.TlsUnreachable
	}

	// Assumption: If the host was reached but an error occurred or no ServerHello was received, we count that as ABORT
	if err != nil || serverHello == nil {
		return model.TlsAbort
	}

	// The negotiated version is first extracted from the Vers field which resembles the legacy_version/server_version field.
	// If additionally the supported_version extension is set, we prefer that since it is the go-to way for TLS1.3.
	negotiated := serverHello.Vers
	if serverHello.SupportedVersion != 0 {
		negotiated = serverHello.SupportedVersion
	}

	if negotiated == tlsVersion {
		return model.TlsSuccess
	}

	return model.TlsDowngrade // should never happen for TLS1.0
}
