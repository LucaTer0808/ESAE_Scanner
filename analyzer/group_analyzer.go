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

// AnalyzeSupportedGroups returns the supported TLS 1.3 groups and the server's preference.
// It probes with or without key shares according to sendKeyShareGroups.
func AnalyzeSupportedGroups(host model.Host, sendKeyShareGroups bool) ([]utls.CurveID, model.Preference, error) {
	supportedGroups := make([]utls.CurveID, 0, len(model.AllGroups))
	preference := model.Indeterminable

	group1, err := analyzeSelectedGroup(host, sendKeyShareGroups, model.AllGroups)
	if err != nil || group1 == nil {
		return supportedGroups, preference, err
	}
	supportedGroups = append(supportedGroups, *group1)

	group2, err := analyzeSelectedGroup(host, sendKeyShareGroups, utils.Difference(model.AllGroups, supportedGroups))
	if err != nil || group2 == nil {
		return supportedGroups, preference, err
	}
	supportedGroups = append(supportedGroups, *group2)

	groupsInvertedOrder := []utls.CurveID{*group2, *group1}

	preferredGroup, err := analyzeSelectedGroup(host, sendKeyShareGroups, groupsInvertedOrder)
	if err != nil || preferredGroup == nil {
		return supportedGroups, preference, err
	}

	if *preferredGroup == *group1 {
		preference = model.ServerPreference
	} else {
		preference = model.ClientPreference
	}

	for {
		group, err := analyzeSelectedGroup(host, sendKeyShareGroups, utils.Difference(model.AllGroups, supportedGroups))
		if err != nil {
			return supportedGroups, preference, err
		}
		if group == nil {
			break
		}
		supportedGroups = append(supportedGroups, *group)
	}

	return supportedGroups, preference, nil

}

// analyzeSelectedGroup returns the offered group selected by the server, if any.
func analyzeSelectedGroup(host model.Host, sendKeyShareGroups bool, groups []utls.CurveID) (*utls.CurveID, error) {
	clientHello := builder.BuildClientHello(
		host.Domain,
		utls.VersionTLS13,
		model.CipherSuitesForTLSVersion(utls.VersionTLS13),
		groups,
		sendKeyShareGroups,
	)

	serverHello, err := connection.SendClientHello(clientHello, host.IPv4)

	if _, ok := errors.AsType[*model.HandshakeTimeoutError](err); ok {
		return nil, err
	}

	if _, ok := errors.AsType[*model.HostUnreachableError](err); ok {
		return nil, err
	}

	// No ServerHello or a different negotiated version means there are no further groups for this host
	if serverHello == nil || utils.NegotiatedVersion(*serverHello) != utls.VersionTLS13 {
		return nil, nil
	}

	// If the response is a HelloRetryRequest, the group is stored in SelectedGroup. A real ServerHello might
	// store it in ServerShare.Group, hence we fetch it from there if SelectedGroup is 0.
	group := serverHello.SelectedGroup
	if group == 0 {
		group = serverHello.ServerShare.Group
	}

	if !slices.Contains(groups, group) {
		return nil, &model.UnofferedGroupError{Group: group}
	}

	return &group, nil
}
