package analyzer

import (
	"errors"
	"io"
	"net"
	"slices"
	"syscall"

	"github.com/LucaTer0808/ESAE_Scanner/builder"
	"github.com/LucaTer0808/ESAE_Scanner/connection"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

// TCPErrors lists errors indicating a TCP-level close or reset.
var TCPErrors = []error{
	syscall.ECONNABORTED,
	syscall.ECONNRESET,
	syscall.EPIPE,
	syscall.ENETRESET,
	syscall.ESHUTDOWN,
	io.EOF,
	io.ErrUnexpectedEOF,
}

// AnalyzeUnsupportedTLSVersion probes how the host reacts to an unsupported TLS version.
func AnalyzeUnsupportedTLSVersion(host model.Host, tlsVersion uint16) model.ErrorBehavior {
	clientHello := builder.BuildClientHello(host.Domain,
		tlsVersion,
		model.CipherSuitesForTLSVersion(tlsVersion),
		model.AllGroups,
		false,
	)

	preventDowngrade(clientHello, tlsVersion)

	return analyze(clientHello, host.IPv4)
}

// AnalyzeUnsupportedCipherSuite probes how the host reacts to the given cipher suites.
func AnalyzeUnsupportedCipherSuite(host model.Host, tlsVersion uint16, cipherSuites []uint16) model.ErrorBehavior {
	clientHello := builder.BuildClientHello(host.Domain,
		tlsVersion,
		cipherSuites,
		model.AllGroups,
		false,
	)

	preventDowngrade(clientHello, tlsVersion)

	return analyze(clientHello, host.IPv4)
}

// AnalyzeUnsupportedGroup probes how the host reacts to the given groups in a TLS 1.3 ClientHello.
func AnalyzeUnsupportedGroup(host model.Host, groups []utls.CurveID) model.ErrorBehavior {
	clientHello := builder.BuildClientHello(host.Domain,
		utls.VersionTLS13,
		model.CipherSuitesForTLSVersion(utls.VersionTLS13),
		groups,
		false,
	)

	// All cipher suites are offered, so a fallback to a lower version must be ruled out here
	preventDowngrade(clientHello, utls.VersionTLS13)

	return analyze(clientHello, host.IPv4)
}

// isTCPError reports whether err matches a listed TCP error.
func isTCPError(err error) bool {
	return slices.ContainsFunc(TCPErrors, func(target error) bool {
		return errors.Is(err, target)
	})
}

// analyze sends the ClientHello and classifies the server's response.
func analyze(clientHello *utls.ClientHelloSpec, ipv4 string) model.ErrorBehavior {
	serverHello, err := connection.SendClientHello(clientHello, ipv4)

	if err == nil || serverHello != nil {
		return model.IgnoreErrorBehavior
	}

	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Op == "remote error" {
		return model.TLSErrorBehavior
	}

	if isTCPError(err) {
		return model.TCPErrorBehavior
	}

	return model.UnrelatedError
}

// preventDowngrade restricts the ClientHello supported_versions extension to tlsVersion.
func preventDowngrade(clientHello *utls.ClientHelloSpec, tlsVersion uint16) {
	if tlsVersion != utls.VersionTLS13 {
		clientHello.Extensions = append(clientHello.Extensions, &utls.SupportedVersionsExtension{
			Versions: []uint16{tlsVersion},
		})

		return
	}

	// The builder already adds supported_versions for TLS 1.3, so it is altered instead of appended
	for _, extension := range clientHello.Extensions {
		if supportedVersions, ok := extension.(*utls.SupportedVersionsExtension); ok {
			supportedVersions.Versions = []uint16{tlsVersion}
		}
	}
}
