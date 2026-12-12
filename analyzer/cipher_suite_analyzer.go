package analyzer

import (
	"errors"
	"slices"

	"github.com/LucaTer0808/ESAE_Scanner/builder"
	"github.com/LucaTer0808/ESAE_Scanner/connection"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	"github.com/LucaTer0808/ESAE_Scanner/utils"
	utls "github.com/refraction-networking/utls"
)

// AnalyseSupportedCipherSuites returns the cipher suites the host supports for the given TLS version and whether the
// server follows its own or the client's preference.
func AnalyseSupportedCipherSuites(host model.Host, tlsVersion uint16) ([]uint16, model.Preference, error) {
	cipherSuites := cipherSuitesForTLSVersion(tlsVersion)
	supportedCipherSuites := make([]uint16, 0, len(cipherSuites))
	preference := model.Indeterminable

	cipherSuite1, err := analyseSelectedCipherSuite(host, tlsVersion, utils.Difference(cipherSuites, supportedCipherSuites))
	if err != nil || cipherSuite1 == nil {
		return supportedCipherSuites, preference, err
	}
	supportedCipherSuites = append(supportedCipherSuites, *cipherSuite1)

	cipherSuite2, err := analyseSelectedCipherSuite(host, tlsVersion, utils.Difference(cipherSuites, supportedCipherSuites))
	if err != nil || cipherSuite2 == nil {
		return supportedCipherSuites, preference, err
	}
	supportedCipherSuites = append(supportedCipherSuites, *cipherSuite2)

	cipherSuitesInvertedOrder := []uint16{*cipherSuite2, *cipherSuite1}

	preferredCipherSuite, err := analyseSelectedCipherSuite(host, tlsVersion, cipherSuitesInvertedOrder)
	if err != nil || preferredCipherSuite == nil {
		return supportedCipherSuites, preference, err
	}

	if *preferredCipherSuite == *cipherSuite1 {
		preference = model.ServerPreference
	} else {
		preference = model.ClientPreference
	}

	for {
		cipherSuite, err := analyseSelectedCipherSuite(host, tlsVersion, utils.Difference(cipherSuites, supportedCipherSuites))
		if err != nil {
			return supportedCipherSuites, preference, err
		}
		if cipherSuite == nil {
			break
		}
		supportedCipherSuites = append(supportedCipherSuites, *cipherSuite)
	}

	return supportedCipherSuites, preference, nil
}

// cipherSuitesForTLSVersion returns the suites used to probe the given TLS version.
func cipherSuitesForTLSVersion(tlsVersion uint16) []uint16 {
	if tlsVersion == utls.VersionTLS13 {
		return model.AllTLS13CipherSuites
	}
	return model.AllTLS12OrLowerCipherSuites
}

// analyseSelectedCipherSuite offers the given cipher suites for the given TLS version and returns the one the server
// selects, or nil if it selects none.
func analyseSelectedCipherSuite(host model.Host, tlsVersion uint16, cipherSuites []uint16) (*uint16, error) {
	clientHello := builder.BuildClientHello(
		host.Domain,
		tlsVersion,
		cipherSuites,
		model.AllGroups,
		false,
	)

	serverHello, err := connection.SendClientHello(clientHello, host.IPv4)

	if _, ok := errors.AsType[*model.HandshakeTimeoutError](err); ok {
		return nil, err
	}

	if _, ok := errors.AsType[*model.HostUnreachableError](err); ok {
		return nil, err
	}

	// No ServerHello or a different negotiated version means there is no further cipher suite for this version
	if serverHello == nil || utils.NegotiatedVersion(*serverHello) != tlsVersion {
		return nil, nil
	}

	if !slices.Contains(cipherSuites, serverHello.CipherSuite) {
		return nil, &model.UnofferedCipherSuiteError{CipherSuite: serverHello.CipherSuite}
	}

	return &serverHello.CipherSuite, nil
}
