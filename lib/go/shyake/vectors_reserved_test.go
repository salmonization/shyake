package shyake

import (
	"bytes"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"testing"
)

type reservedVector struct {
	Address     string `json:"address"`
	Reserved    bool   `json:"reserved"`
	Block       string `json:"block"`
	Description string `json:"description"`
}

type reservedFile struct {
	fileHeader
	Addresses []reservedVector `json:"addresses"`
}

const outsideGlobalV6 = "outside 2000::/3"

func (g *gen) genReserved() reservedFile {
	f := reservedFile{fileHeader: header(
		"reserved_addresses", "SPEC.md §10.5",
		"Reserved addresses, which an instance refuses to connect to. address: an "+
			"IPv4 or IPv6 address in its canonical text form (RFC 5952 for IPv6). "+
			"reserved: whether it is reserved. block: the block of the §10.5 table "+
			"that holds it, or \""+outsideGlobalV6+"\" for an IPv6 address outside "+
			"2000::/3, or \"\" for an address that is not reserved. An IPv4-mapped "+
			"IPv6 address gets the block of the IPv4 address it holds. Each block has "+
			"its first, middle, and last address, and the addresses just before and "+
			"just after it.",
		"Expected values written by hand from the table of SPEC.md §10.5.",
	)}
	out := outsideGlobalV6
	f.Addresses = []reservedVector{
		{"0.0.0.0", true, "0.0.0.0/8", "First."},
		{"0.128.0.0", true, "0.0.0.0/8", "Middle."},
		{"0.255.255.255", true, "0.0.0.0/8", "Last."},
		{"1.0.0.0", false, "", "Just after 0.0.0.0/8."},

		{"9.255.255.255", false, "", "Just before 10.0.0.0/8."},
		{"10.0.0.0", true, "10.0.0.0/8", "First."},
		{"10.128.0.0", true, "10.0.0.0/8", "Middle."},
		{"10.255.255.255", true, "10.0.0.0/8", "Last."},
		{"11.0.0.0", false, "", "Just after 10.0.0.0/8."},

		{"100.63.255.255", false, "", "Just before 100.64.0.0/10."},
		{"100.64.0.0", true, "100.64.0.0/10", "First."},
		{"100.96.0.0", true, "100.64.0.0/10", "Middle."},
		{"100.127.255.255", true, "100.64.0.0/10", "Last."},
		{"100.128.0.0", false, "", "Just after 100.64.0.0/10."},

		{"126.255.255.255", false, "", "Just before 127.0.0.0/8."},
		{"127.0.0.0", true, "127.0.0.0/8", "First."},
		{"127.0.0.1", true, "127.0.0.0/8", "Loopback."},
		{"127.128.0.0", true, "127.0.0.0/8", "Middle."},
		{"127.255.255.255", true, "127.0.0.0/8", "Last."},
		{"128.0.0.0", false, "", "Just after 127.0.0.0/8."},

		{"169.253.255.255", false, "", "Just before 169.254.0.0/16."},
		{"169.254.0.0", true, "169.254.0.0/16", "First."},
		{"169.254.128.0", true, "169.254.0.0/16", "Middle."},
		{"169.254.169.254", true, "169.254.0.0/16", "A cloud metadata address."},
		{"169.254.255.255", true, "169.254.0.0/16", "Last."},
		{"169.255.0.0", false, "", "Just after 169.254.0.0/16."},

		{"172.15.255.255", false, "", "Just before 172.16.0.0/12."},
		{"172.16.0.0", true, "172.16.0.0/12", "First."},
		{"172.24.0.0", true, "172.16.0.0/12", "Middle."},
		{"172.31.255.255", true, "172.16.0.0/12", "Last."},
		{"172.32.0.0", false, "", "Just after 172.16.0.0/12."},

		{"191.255.255.255", false, "", "Just before 192.0.0.0/24."},
		{"192.0.0.0", true, "192.0.0.0/24", "First."},
		{"192.0.0.128", true, "192.0.0.0/24", "Middle."},
		{"192.0.0.255", true, "192.0.0.0/24", "Last."},
		{"192.0.1.0", false, "", "Just after 192.0.0.0/24."},

		{"192.0.1.255", false, "", "Just before 192.0.2.0/24."},
		{"192.0.2.0", true, "192.0.2.0/24", "First."},
		{"192.0.2.128", true, "192.0.2.0/24", "Middle."},
		{"192.0.2.255", true, "192.0.2.0/24", "Last."},
		{"192.0.3.0", false, "", "Just after 192.0.2.0/24."},

		{"192.88.98.255", false, "", "Just before 192.88.99.0/24."},
		{"192.88.99.0", true, "192.88.99.0/24", "First."},
		{"192.88.99.128", true, "192.88.99.0/24", "Middle."},
		{"192.88.99.255", true, "192.88.99.0/24", "Last."},
		{"192.88.100.0", false, "", "Just after 192.88.99.0/24."},

		{"192.167.255.255", false, "", "Just before 192.168.0.0/16."},
		{"192.168.0.0", true, "192.168.0.0/16", "First."},
		{"192.168.128.0", true, "192.168.0.0/16", "Middle."},
		{"192.168.255.255", true, "192.168.0.0/16", "Last."},
		{"192.169.0.0", false, "", "Just after 192.168.0.0/16."},

		{"198.17.255.255", false, "", "Just before 198.18.0.0/15."},
		{"198.18.0.0", true, "198.18.0.0/15", "First."},
		{"198.19.0.0", true, "198.18.0.0/15", "Middle."},
		{"198.19.255.255", true, "198.18.0.0/15", "Last."},
		{"198.20.0.0", false, "", "Just after 198.18.0.0/15."},

		{"198.51.99.255", false, "", "Just before 198.51.100.0/24."},
		{"198.51.100.0", true, "198.51.100.0/24", "First."},
		{"198.51.100.128", true, "198.51.100.0/24", "Middle."},
		{"198.51.100.255", true, "198.51.100.0/24", "Last."},
		{"198.51.101.0", false, "", "Just after 198.51.100.0/24."},

		{"203.0.112.255", false, "", "Just before 203.0.113.0/24."},
		{"203.0.113.0", true, "203.0.113.0/24", "First."},
		{"203.0.113.128", true, "203.0.113.0/24", "Middle."},
		{"203.0.113.255", true, "203.0.113.0/24", "Last."},
		{"203.0.114.0", false, "", "Just after 203.0.113.0/24."},

		{"223.255.255.255", false, "", "Just before 224.0.0.0/4."},
		{"224.0.0.0", true, "224.0.0.0/4", "First."},
		{"232.0.0.0", true, "224.0.0.0/4", "Middle."},
		{"239.255.255.255", true, "224.0.0.0/4", "Last, just before 240.0.0.0/4."},

		{"240.0.0.0", true, "240.0.0.0/4", "First, just after 224.0.0.0/4."},
		{"248.0.0.0", true, "240.0.0.0/4", "Middle."},
		{"255.255.255.255", true, "240.0.0.0/4", "Last: limited broadcast."},

		{"1.1.1.1", false, "", "A public address."},
		{"8.8.8.8", false, "", "A public address."},
		{"9.9.9.9", false, "", "A public address."},

		{"::", true, out, "Unspecified."},
		{"::1", true, out, "Loopback."},
		{"::7f00:1", true, out, "Deprecated IPv4-compatible 127.0.0.1."},
		{"::fffe:ffff:ffff", true, out, "Just before ::ffff:0:0/96."},
		{"::ffff:0.0.0.0", true, "0.0.0.0/8", "First IPv4-mapped address."},
		{"::ffff:1.1.1.1", false, "", "IPv4-mapped 1.1.1.1."},
		{"::ffff:10.0.0.1", true, "10.0.0.0/8", "IPv4-mapped private address."},
		{"::ffff:127.0.0.1", true, "127.0.0.0/8", "IPv4-mapped loopback."},
		{"::ffff:169.254.169.254", true, "169.254.0.0/16", "IPv4-mapped link-local."},
		{"::ffff:255.255.255.255", true, "240.0.0.0/4", "Last IPv4-mapped address."},
		{"::1:0:0:0", true, out, "Just after ::ffff:0:0/96."},
		{"64:ff9b::101:101", true, out, "NAT64 for 1.1.1.1."},
		{"64:ff9b::7f00:1", true, out, "NAT64 for 127.0.0.1."},
		{"64:ff9b:1::1", true, out, "Local-use NAT64."},
		{"100::1", true, out, "Discard-only."},
		{"1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, out, "Just before 2000::/3."},
		{"2000::", false, "", "First."},
		{"3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, "", "Last."},
		{"4000::", true, out, "Just after 2000::/3."},
		{"5f00::1", true, out, "Segment routing (5f00::/16)."},
		{"fc00::1", true, out, "Unique local."},
		{"fd12:3456:789a::1", true, out, "Unique local."},
		{"fe80::1", true, out, "Link-local."},
		{"ff02::1", true, out, "Multicast."},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, out, "Last IPv6 address."},

		{"2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, "", "Just before 2001::/23."},
		{"2001::", true, "2001::/23", "First."},
		{"2001:0:4136:e378:8000:63bf:3fff:fdd2", true, "2001::/23", "Teredo."},
		{"2001:100::", true, "2001::/23", "Middle."},
		{"2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", true, "2001::/23", "Last."},
		{"2001:200::", false, "", "Just after 2001::/23."},

		{"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", false, "", "Just before 2001:db8::/32."},
		{"2001:db8::", true, "2001:db8::/32", "First."},
		{"2001:db8:8000::", true, "2001:db8::/32", "Middle."},
		{"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true, "2001:db8::/32", "Last."},
		{"2001:db9::", false, "", "Just after 2001:db8::/32."},

		{"2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, "", "Just before 2002::/16."},
		{"2002::", true, "2002::/16", "First."},
		{"2002:8000::", true, "2002::/16", "Middle."},
		{"2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, "2002::/16", "Last."},
		{"2003::", false, "", "Just after 2002::/16."},

		{"3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, "", "Just before 3fff::/20."},
		{"3fff::", true, "3fff::/20", "First."},
		{"3fff:800::", true, "3fff::/20", "Middle."},
		{"3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", true, "3fff::/20", "Last."},
		{"3fff:1000::", false, "", "Just after 3fff::/20."},

		{"2606:4700:4700::1111", false, "", "A public address."},
		{"2001:4860:4860::8888", false, "", "A public address."},
	}
	seen := map[string]bool{}
	for _, v := range f.Addresses {
		ip, err := netip.ParseAddr(v.Address)
		canonical := err == nil && ip.String() == v.Address
		if !canonical || seen[v.Address] || v.Reserved != (v.Block != "") {
			panic("reserved_addresses: bad entry " + v.Address)
		}
		seen[v.Address] = true
	}
	return f
}

func checkReserved(t *testing.T) {
	var f reservedFile
	load(t, "reserved_addresses.json", &f)
	if len(f.Addresses) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.Addresses {
		ip, err := netip.ParseAddr(v.Address)
		if err != nil {
			t.Errorf("%s: %v", v.Address, err)
			continue
		}
		if got := ReservedAddr(ip); got != v.Reserved {
			t.Errorf("%s: ReservedAddr = %v, want %v", v.Address, got, v.Reserved)
		}
		if got := refReservedBlock(ip.AsSlice()); got != v.Block {
			t.Errorf("%s: reference block %q, want %q", v.Address, got, v.Block)
		}
	}
}

type refBlock struct {
	name   string
	prefix []byte
	bits   int
}

var (
	refV4 = []refBlock{
		{"0.0.0.0/8", []byte{0}, 8},
		{"10.0.0.0/8", []byte{10}, 8},
		{"100.64.0.0/10", []byte{100, 64}, 10},
		{"127.0.0.0/8", []byte{127}, 8},
		{"169.254.0.0/16", []byte{169, 254}, 16},
		{"172.16.0.0/12", []byte{172, 16}, 12},
		{"192.0.0.0/24", []byte{192, 0, 0}, 24},
		{"192.0.2.0/24", []byte{192, 0, 2}, 24},
		{"192.88.99.0/24", []byte{192, 88, 99}, 24},
		{"192.168.0.0/16", []byte{192, 168}, 16},
		{"198.18.0.0/15", []byte{198, 18}, 15},
		{"198.51.100.0/24", []byte{198, 51, 100}, 24},
		{"203.0.113.0/24", []byte{203, 0, 113}, 24},
		{"224.0.0.0/4", []byte{224}, 4},
		{"240.0.0.0/4", []byte{240}, 4},
	}
	refV6 = []refBlock{
		{"2001::/23", []byte{0x20, 0x01, 0x00}, 23},
		{"2001:db8::/32", []byte{0x20, 0x01, 0x0d, 0xb8}, 32},
		{"2002::/16", []byte{0x20, 0x02}, 16},
		{"3fff::/20", []byte{0x3f, 0xff, 0x00}, 20},
	}
)

func (r refBlock) holds(b []byte) bool {
	for i := 0; i < r.bits; i++ {
		bit := byte(0x80) >> (i % 8)
		if b[i/8]&bit != r.prefix[i/8]&bit {
			return false
		}
	}
	return true
}

// refReservedBlock is SPEC.md §10.5 read off the table, bit by bit, for raw
// address bytes. Any length but 4 and 16 is invalid and reserved.
func refReservedBlock(b []byte) string {
	mapped := append(make([]byte, 10), 0xff, 0xff)
	if len(b) == 16 && bytes.Equal(b[:12], mapped) {
		b = b[12:]
	}
	blocks := refV4
	switch len(b) {
	case 4:
	case 16:
		if b[0]>>5 != 0b001 {
			return outsideGlobalV6
		}
		blocks = refV6
	default:
		return "invalid"
	}
	for _, r := range blocks {
		if r.holds(b) {
			return r.name
		}
	}
	return ""
}

func TestReservedReferenceMatchesSpec(t *testing.T) {
	spec, err := os.ReadFile("../../../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(spec, []byte("### 10.5 Outbound Requests"))
	end := bytes.Index(spec, []byte("## 11. Burn"))
	if start < 0 || end < start {
		t.Fatal("SPEC.md: no §10.5")
	}
	row := regexp.MustCompile("(?m)^\\| `([0-9a-f.:/]+)` \\|")
	rows := row.FindAllSubmatch(spec[start:end], -1)
	var want []string
	for _, r := range rows {
		want = append(want, string(r[1]))
	}
	var got []string
	for _, r := range slices.Concat(refV4, refV6) {
		got = append(got, r.name)
		p := netip.MustParsePrefix(r.name)
		head := p.Addr().AsSlice()[:len(r.prefix)]
		if p.Bits() != r.bits || !bytes.Equal(head, r.prefix) {
			t.Errorf("reference block %s: prefix %x/%d", r.name, r.prefix, r.bits)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("reference blocks %v, SPEC.md §10.5 has %v", got, want)
	}
}

func TestReservedAddrSpecialForms(t *testing.T) {
	cases := []struct {
		ip   netip.Addr
		want bool
	}{
		{netip.Addr{}, true},
		{netip.MustParseAddr("fe80::1%eth0"), true},
		{netip.MustParseAddr("2606:4700:4700::1111%eth0"), false},
		{netip.MustParseAddr("2001:db8::1%1"), true},
		{netip.MustParseAddr("::ffff:1.1.1.1%eth0"), false},
		{netip.MustParseAddr("::ffff:127.0.0.1%eth0"), true},
	}
	for _, c := range cases {
		if got := ReservedAddr(c.ip); got != c.want {
			t.Errorf("ReservedAddr(%v) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func FuzzReservedAddr(f *testing.F) {
	seeds := []string{"1.1.1.1", "127.0.0.1", "::ffff:10.0.0.1", "2001:db8::1", "fe80::1"}
	for _, s := range seeds {
		f.Add(netip.MustParseAddr(s).AsSlice(), "")
	}
	f.Add([]byte{0x20, 0x01, 0x01, 0xff}, "")
	f.Add(make([]byte, 16), "eth0")
	f.Fuzz(func(t *testing.T, b []byte, zone string) {
		var ip netip.Addr
		switch len(b) {
		case 4:
			ip = netip.AddrFrom4([4]byte(b))
		case 16:
			ip = netip.AddrFrom16([16]byte(b)).WithZone(zone)
		}
		want := refReservedBlock(b) != ""
		if got := ReservedAddr(ip); got != want {
			t.Errorf("ReservedAddr(%v) = %v, reference says %v", ip, got, want)
		}
	})
}
