package model

import "net/netip"

type Blocklist struct {
	IPs      map[netip.Addr]struct{}
	Prefixes []netip.Prefix
}

// NewBlocklist returns an empty Blocklist with initialized IP map and prefix slice.
func NewBlocklist() Blocklist {
	return Blocklist{
		IPs:      make(map[netip.Addr]struct{}),
		Prefixes: make([]netip.Prefix, 0),
	}
}

// IsBlocked reports whether addr is listed as a single IP or contained in a blocked prefix.
func (b *Blocklist) IsBlocked(addr netip.Addr) bool {
	if _, ok := b.IPs[addr]; ok {
		return true
	}
	for _, p := range b.Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
