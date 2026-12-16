package analyzer

import (
	"errors"
	"maps"
	"net"
	"slices"

	"github.com/LucaTer0808/ESAE_Scanner/builder"
	"github.com/LucaTer0808/ESAE_Scanner/connection"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	"github.com/LucaTer0808/ESAE_Scanner/utils"
	utls "github.com/refraction-networking/utls"
)

// AnalyzeSupportedCipherSuites returns the cipher suites the host supports for the given TLS version and whether the
// server follows its own or the client's preference.
func AnalyzeSupportedCipherSuites(host model.Host, tlsVersion uint16) ([]uint16, model.Preference, error) {
	cipherSuites := model.CipherSuitesForTLSVersion(tlsVersion)

	supportedCipherSuites := make([]uint16, 0, len(cipherSuites))
	preference := model.Indeterminable

	cipherSuite1, err := analyzeSelectedCipherSuite(host, tlsVersion, utils.Difference(cipherSuites, supportedCipherSuites))
	if err != nil || cipherSuite1 == nil {
		return supportedCipherSuites, preference, err
	}
	supportedCipherSuites = append(supportedCipherSuites, *cipherSuite1)

	cipherSuite2, err := analyzeSelectedCipherSuite(host, tlsVersion, utils.Difference(cipherSuites, supportedCipherSuites))
	if err != nil || cipherSuite2 == nil {
		return supportedCipherSuites, preference, err
	}
	supportedCipherSuites = append(supportedCipherSuites, *cipherSuite2)

	cipherSuitesInvertedOrder := []uint16{*cipherSuite2, *cipherSuite1}

	preferredCipherSuite, err := analyzeSelectedCipherSuite(host, tlsVersion, cipherSuitesInvertedOrder)
	if err != nil || preferredCipherSuite == nil {
		return supportedCipherSuites, preference, err
	}

	if *preferredCipherSuite == *cipherSuite1 {
		preference = model.ServerPreference
	} else {
		preference = model.ClientPreference
	}
	for {
		cipherSuite, err := analyzeSelectedCipherSuite(host, tlsVersion, utils.Difference(cipherSuites, supportedCipherSuites))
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

// analyzeSelectedCipherSuite offers the given cipher suites for the given TLS version and returns the one the server
// selects, or nil if it selects none.
func analyzeSelectedCipherSuite(host model.Host, tlsVersion uint16, cipherSuites []uint16) (*uint16, error) {
	clientHello := builder.BuildClientHello(
		host.Domain,
		tlsVersion,
		cipherSuites,
		model.AllGroups,
		false,
	)

	serverHello, err := connection.SendClientHello(clientHello, host)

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

// AnalyzeSCSVSupport checks if the server supports two different tls versions, if so, checks if SCSV downgrade protection is supported
func AnalyzeSCSVSupport(host model.Host, versions map[uint16]model.TlsResult) model.SCSVSupport {
	foundHighest := false
	for _, version := range slices.Backward(slices.Sorted(maps.Keys(versions))) {
		if versions[version] != model.TlsSuccess {
			continue
		}

		if !foundHighest {
			foundHighest = true
			continue
		}
		cs := model.CipherSuitesForTLSVersion(version)
		cs = append(cs, utls.TLS_FALLBACK_SCSV)
		clientHello := builder.BuildClientHello(
			host.Domain,
			version,
			cs,
			model.AllGroups,
			false,
		)

		_, err := connection.SendClientHello(clientHello, host)
		if err == nil {
			return model.SCSVSupport(model.Unsupported)
		}

		if opErr, ok := errors.AsType[*net.OpError](err); ok {
			if opErr.Op == "remote error" &&
				opErr.Err.Error() == "tls: inappropriate fallback" {
				return model.SCSVSupport(model.Supported)
			}
		}
		break
	}
	return model.SCSVSupport(model.Indeterminate)
}
