package builder

import (
	"fmt"
	"slices"

	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

// all key share groups utls can compute keys for
var utlsSupportedKeyShareGroups = map[utls.CurveID]struct{}{
	utls.X25519:         {},
	utls.CurveP256:      {},
	utls.CurveP384:      {},
	utls.CurveP521:      {},
	utls.X25519MLKEM768: {},
}

var validTLSVersions = map[uint16]struct{}{
	utls.VersionTLS10: {},
	utls.VersionTLS11: {},
	utls.VersionTLS12: {},
	utls.VersionTLS13: {},
}

func BuildClientHello(serverName string, maxVersion uint16, cipherSuites []uint16, groups []utls.CurveID, sendKeyShareGroups bool) (*utls.ClientHelloSpec, error) {
	if len(cipherSuites) == 0 {
		return nil, fmt.Errorf("cipher suites must not be empty")
	}

	if serverName == "" {
		return nil, fmt.Errorf("serverName must not be empty")
	}

	if _, ok := validTLSVersions[maxVersion]; !ok {
		return nil, fmt.Errorf("max version %d is invalid", maxVersion)
	}

	spec := &utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS10, // we don't care for SSL but also don't want to abort connections that could offer any TLS server
		TLSVersMax:         maxVersion,
		CipherSuites:       slices.Clone(cipherSuites),
		CompressionMethods: []uint8{0}, // only value that works for all TLS versions and since we don't care about it in our analysis, we just use that
	}

	spec.Extensions = append(spec.Extensions, &utls.SNIExtension{ServerName: serverName})

	if len(groups) > 0 {
		spec.Extensions = append(spec.Extensions, &utls.SupportedCurvesExtension{
			Curves: slices.Clone(groups),
		})
		spec.Extensions = append(spec.Extensions, &utls.SupportedPointsExtension{
			SupportedPoints: []uint8{0}, // only value that works with all TLS versions. Since we don't care about it in the analysis, we just use it
		})
	}

	spec.Extensions = append(spec.Extensions, &utls.SignatureAlgorithmsExtension{
		SupportedSignatureAlgorithms: slices.Clone(model.AllIANASignatureSchemeValues),
	})

	if maxVersion != utls.VersionTLS13 {
		return spec, nil
	}

	spec.Extensions = append(spec.Extensions, &utls.SupportedVersionsExtension{
		Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12, utls.VersionTLS11, utls.VersionTLS10},
	}) // to allow the server downgrading, RFC 8446 demands ordering according to preferences!

	// if we test error handling for missing groups, we don't want potential issues
	// with the key_share extension to get in the way and maybe be the secret cause of the error.
	// Hence, we then do not set that extension.
	if len(groups) == 0 {
		return spec, nil
	}

	var keyShares []utls.KeyShare

	// RFC 8446 demands for all key share groups to also appear in the supported_curves extension
	if sendKeyShareGroups {
		for _, group := range groups {
			if _, ok := utlsSupportedKeyShareGroups[group]; ok {
				keyShares = append(keyShares, utls.KeyShare{Group: group})
			}
		}
	}

	spec.Extensions = append(spec.Extensions, &utls.KeyShareExtension{KeyShares: keyShares})

	return spec, nil
}
