package model

import utls "github.com/refraction-networking/utls"

// GroupAnalysis contains the supported groups and their preference for a host.
type GroupAnalysis struct {
	Groups     []utls.CurveID
	Preference Preference
	Err        error
}
