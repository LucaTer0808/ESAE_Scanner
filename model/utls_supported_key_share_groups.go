package model

import utls "github.com/refraction-networking/utls"

// UtlsSupportedKeyShareGroups lists groups for which utls can generate key shares.
var UtlsSupportedKeyShareGroups = map[utls.CurveID]struct{}{
	utls.X25519:         {},
	utls.CurveP256:      {},
	utls.CurveP384:      {},
	utls.CurveP521:      {},
	utls.X25519MLKEM768: {},
}
