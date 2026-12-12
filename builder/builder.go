package builder

import (
	"slices"

	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

// BuildClientHello creates a ClientHello specification from the requested server name and TLS parameters.
// It optionally adds key shares for groups supported by utls.
func BuildClientHello(serverName string, maxVersion uint16, cipherSuites []uint16, groups []utls.CurveID, sendKeyShareGroups bool) *utls.ClientHelloSpec {
	spec := &utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS10, // SSL is out of scope; TLS 1.0 is the lowest version we want to accept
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
		return spec
	}

	spec.Extensions = append(spec.Extensions, &utls.SupportedVersionsExtension{
		Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12, utls.VersionTLS11, utls.VersionTLS10},
	}) // to allow the server downgrading, RFC 8446 demands ordering according to preferences!

	// if we test error handling for missing groups, we don't want potential issues
	// with the key_share extension to get in the way and maybe be the hidden cause of the error.
	// Hence, we then do not set that extension.
	if len(groups) == 0 {
		return spec
	}

	var keyShares []utls.KeyShare

	// RFC 8446 requires every key share group to also appear in the supported_groups extension.
	if sendKeyShareGroups {
		for _, group := range groups {
			if _, ok := model.UtlsSupportedKeyShareGroups[group]; ok {
				keyShares = append(keyShares, utls.KeyShare{Group: group})
			}
		}
	}

	spec.Extensions = append(spec.Extensions, &utls.KeyShareExtension{KeyShares: keyShares})

	return spec
}
