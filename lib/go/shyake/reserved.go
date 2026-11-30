package shyake

import (
	"net/netip"
	"slices"
)

var (
	reservedV4 = prefixes(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	)
	reservedV6 = prefixes(
		"2001::/23",
		"2001:db8::/32",
		"2002::/16",
		"3fff::/20",
	)
	globalV6 = netip.MustParsePrefix("2000::/3")
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// ReservedAddr reports whether ip is a reserved address that an instance
// refuses to connect to (SPEC.md §10.5). An invalid address is reserved, and
// an IPv6 zone does not change the answer.
func ReservedAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.WithZone("").Unmap()
	blocks := reservedV4
	if ip.Is6() {
		if !globalV6.Contains(ip) {
			return true
		}
		blocks = reservedV6
	}
	return slices.ContainsFunc(blocks, func(p netip.Prefix) bool { return p.Contains(ip) })
}
