package scanner

import (
	"maps"
	"slices"

	"github.com/LucaTer0808/ESAE_Scanner/model"
)

var (
	AllCipherSuites = slices.Sorted(maps.Values(model.AllIANACipherSuites))
	AllGroups       = slices.Sorted(maps.Values(model.AllIANASupportedGroups))
)
