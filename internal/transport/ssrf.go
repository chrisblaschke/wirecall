package transport

import (
	"errors"
	"net/netip"
	"strings"
)

// IANA IPv4 and IPv6 Special-Purpose Address Registries, plus multicast and
// deprecated site-local/IPv4-compatible space. Whole special allocations are
// off limits, including their globally routed exceptions.
var specialNetworks = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, cidr := range strings.Fields(`
		0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
		192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24
		192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24
		224.0.0.0/4 240.0.0.0/4
		::/96 100::/64 100:0:0:1::/64 2001::/23 2001:db8::/32
		2620:4f:8000::/48 3fff::/20 5f00::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8
	`) {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	return prefixes
}()

var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour  = netip.MustParsePrefix("2002::/16")
)

// permitted reports whether ip is a public unicast address. Translated
// addresses (IPv4-mapped, NAT64, 6to4) are judged by the IPv4 they carry.
func permitted(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	switch {
	case nat64.Contains(ip):
		ip = netip.AddrFrom4([4]byte(ip.AsSlice()[12:]))
	case localNAT64.Contains(ip):
		// RFC 6052 /48 splits the IPv4 around the reserved u octet; reject
		// non-canonical suffixes and unknown layouts.
		b := ip.As16()
		if b[8] != 0 || [5]byte(b[11:]) != [5]byte{} {
			return false
		}
		ip = netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]})
	case sixToFour.Contains(ip):
		ip = netip.AddrFrom4([4]byte(ip.AsSlice()[2:6]))
	}
	for _, network := range specialNetworks {
		if network.Contains(ip) {
			return false
		}
	}
	return ip.IsGlobalUnicast()
}

var errNumericHost = errors.New("non-canonical numeric host")

// normalizeHost returns the lower-case ASCII form of a host name or the
// canonical form of an IP literal. Hosts that end in a number but are not a
// canonical dotted quad (0x7f.1, 2130706433, 017.0.0.1, 127.1) are rejected
// before any DNS lookup, because resolvers and browsers read them as IPs.
func normalizeHost(host string) (string, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", errors.New("empty host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("zoned IP literal")
		}
		return ip.String(), nil
	}
	ascii, err := toASCII(host)
	if err != nil {
		return "", err
	}
	if endsInNumber(ascii) {
		return "", errNumericHost
	}
	return ascii, nil
}

// endsInNumber is the WHATWG URL "ends in a number" test.
func endsInNumber(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	if hex, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") == ""
	}
	return last != "" && strings.Trim(last, "0123456789") == ""
}
