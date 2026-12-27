package nat64

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

var (
	testEthDst = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	testEthSrc = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
)

func mustAddr4(t *testing.T, s string) [4]byte {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		t.Fatalf("invalid IPv4 address %q: %v", s, err)
	}
	return addr.As4()
}

func mustAddr6(t *testing.T, s string) [16]byte {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		t.Fatalf("invalid IPv6 address %q: %v", s, err)
	}
	return addr.As16()
}

func testMakeEthernet(dst, src [6]byte, etherType uint16, payload []byte) []byte {
	frame := make([]byte, ethHeaderLen+len(payload))
	copy(frame[0:6], dst[:])
	copy(frame[6:12], src[:])
	binary.BigEndian.PutUint16(frame[12:14], etherType)
	copy(frame[14:], payload)
	return frame
}

func testMakeFrame(etherType uint16, payload []byte) []byte {
	return testMakeEthernet(testEthDst, testEthSrc, etherType, payload)
}

func testSum16(b []byte) uint32 {
	var sum uint32
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func testFoldSum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

func testChecksum(b []byte) uint16 {
	return ^testFoldSum(testSum16(b))
}

func testPseudoHeaderV4(src, dst [4]byte, proto uint8, length int) [12]byte {
	var ph [12]byte
	copy(ph[0:4], src[:])
	copy(ph[4:8], dst[:])
	ph[9] = proto
	binary.BigEndian.PutUint16(ph[10:12], uint16(length))
	return ph
}

func testPseudoHeaderV6(src, dst [16]byte, next uint8, length int) [40]byte {
	var ph [40]byte
	copy(ph[0:16], src[:])
	copy(ph[16:32], dst[:])
	binary.BigEndian.PutUint32(ph[32:36], uint32(length))
	ph[39] = next
	return ph
}

func testTransportChecksumV4(src, dst [4]byte, proto uint8, data []byte) uint16 {
	ph := testPseudoHeaderV4(src, dst, proto, len(data))
	return ^testFoldSum(testSum16(ph[:]) + testSum16(data))
}

func testTransportChecksumV6(src, dst [16]byte, next uint8, data []byte) uint16 {
	ph := testPseudoHeaderV6(src, dst, next, len(data))
	return ^testFoldSum(testSum16(ph[:]) + testSum16(data))
}

func testChecksumValid(data []byte) bool {
	return testFoldSum(testSum16(data)) == 0xffff
}

func testChecksumValidV4Pseudo(src, dst [4]byte, proto uint8, data []byte) bool {
	ph := testPseudoHeaderV4(src, dst, proto, len(data))
	return testFoldSum(testSum16(ph[:])+testSum16(data)) == 0xffff
}

func testChecksumValidV6Pseudo(src, dst [16]byte, next uint8, data []byte) bool {
	ph := testPseudoHeaderV6(src, dst, next, len(data))
	return testFoldSum(testSum16(ph[:])+testSum16(data)) == 0xffff
}

func testBuildIPv4(src, dst [4]byte, proto, ttl uint8, flagsAndFrag uint16, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	binary.BigEndian.PutUint16(pkt[6:8], flagsAndFrag)
	pkt[8] = ttl
	pkt[9] = proto
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], testChecksum(pkt[:20]))
	copy(pkt[20:], payload)
	return pkt
}

func testBuildIPv6(src, dst [16]byte, next, hop uint8, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	binary.BigEndian.PutUint32(pkt[0:4], 0x60000000)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = next
	pkt[7] = hop
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	copy(pkt[40:], payload)
	return pkt
}

func testBuildUDP4(src, dst [4]byte, sport, dport uint16, payload []byte, withChecksum bool) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	if withChecksum {
		csum := testTransportChecksumV4(src, dst, ipProtoUDP, udp)
		if csum == 0 {
			csum = 0xffff
		}
		binary.BigEndian.PutUint16(udp[6:8], csum)
	}
	return udp
}

func testBuildUDP6(src, dst [16]byte, sport, dport uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	csum := testTransportChecksumV6(src, dst, ipProtoUDP, udp)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return udp
}

func testBuildTCP4(src, dst [4]byte, sport, dport uint16, flags byte, seq, ack uint32, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 0xffff)
	copy(tcp[20:], payload)
	csum := testTransportChecksumV4(src, dst, ipProtoTCP, tcp)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(tcp[16:18], csum)
	return tcp
}

func testBuildTCP6(src, dst [16]byte, sport, dport uint16, flags byte, seq, ack uint32, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 0xffff)
	copy(tcp[20:], payload)
	csum := testTransportChecksumV6(src, dst, ipProtoTCP, tcp)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(tcp[16:18], csum)
	return tcp
}

func testBuildICMPv4(typeCode uint8, id, seq uint16, payload []byte) []byte {
	msg := make([]byte, 8+len(payload))
	msg[0] = typeCode
	msg[1] = 0
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], seq)
	copy(msg[8:], payload)
	binary.BigEndian.PutUint16(msg[2:4], testChecksum(msg))
	return msg
}

func testBuildICMPv6(src, dst [16]byte, typeCode uint8, id, seq uint16, payload []byte) []byte {
	msg := make([]byte, 8+len(payload))
	msg[0] = typeCode
	msg[1] = 0
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], seq)
	copy(msg[8:], payload)
	csum := testTransportChecksumV6(src, dst, ipProtoICMPv6, msg)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(msg[2:4], csum)
	return msg
}

func testParsePrefix(t *testing.T, s string) ([16]byte, uint8) {
	t.Helper()
	prefix, plen, err := parsePrefix(s)
	if err != nil {
		t.Fatalf("parsePrefix(%q): %v", s, err)
	}
	return prefix, plen
}

func testEmbed(t *testing.T, prefix [16]byte, plen uint8, addr4 [4]byte) [16]byte {
	t.Helper()
	out, err := EmbedIPv4(prefix, plen, addr4)
	if err != nil {
		t.Fatalf("EmbedIPv4: %v", err)
	}
	return out
}

func TestRFC6052ExtractAndEmbed(t *testing.T) {
	addr4 := [4]byte{192, 0, 2, 33}
	cases := []struct {
		name    string
		prefix  string
		plen    uint8
		offsets [4]int
	}{
		{"/32", "2001:db8::/32", 32, [4]int{4, 5, 6, 7}},
		{"/40", "2001:db8:100::/40", 40, [4]int{5, 6, 7, 9}},
		{"/48", "2001:db8:1::/48", 48, [4]int{6, 7, 9, 10}},
		{"/56", "2001:db8:1:100::/56", 56, [4]int{7, 9, 10, 11}},
		{"/64", "2001:db8:1:2::/64", 64, [4]int{9, 10, 11, 12}},
		{"/96 WKP", "64:ff9b::/96", 96, [4]int{12, 13, 14, 15}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prefix, plen := testParsePrefix(t, tc.prefix)
			if plen != tc.plen {
				t.Fatalf("prefix length = %d, want %d", plen, tc.plen)
			}

			embedded, err := EmbedIPv4(prefix, plen, addr4)
			if err != nil {
				t.Fatalf("EmbedIPv4: %v", err)
			}

			var want [16]byte
			copy(want[:int(plen)/8], prefix[:int(plen)/8])
			for i, off := range tc.offsets {
				want[off] = addr4[i]
			}
			if embedded != want {
				t.Fatalf("embedded = %x, want %x", embedded, want)
			}
			if plen != 96 && embedded[8] != 0 {
				t.Fatalf("u-octet byte 8 = 0x%02x, want 0", embedded[8])
			}
			if tc.name == "/96 WKP" {
				if got := netip.AddrFrom16(embedded).String(); got != "64:ff9b::c000:221" {
					t.Fatalf("WKP embedded address = %q, want 64:ff9b::c000:221", got)
				}
			}

			extracted, err := ExtractIPv4(embedded, plen)
			if err != nil {
				t.Fatalf("ExtractIPv4: %v", err)
			}
			if extracted != addr4 {
				t.Fatalf("extracted = %v, want %v", extracted, addr4)
			}

			// The u-octet must be zeroed on embedding for every non-/96
			// prefix even if the caller supplies dirty bits outside prefix.
			dirtyPrefix := prefix
			dirtyPrefix[8] = 0xaa
			dirty, err := EmbedIPv4(dirtyPrefix, plen, addr4)
			if err != nil {
				t.Fatalf("EmbedIPv4 with dirty prefix: %v", err)
			}
			if plen == 96 {
				if dirty[8] != 0xaa {
					t.Fatalf("u-octet byte 8 = 0x%02x, want prefix byte 0xaa", dirty[8])
				}
			} else if dirty[8] != 0 {
				t.Fatalf("u-octet byte 8 = 0x%02x, want 0", dirty[8])
			}
			extractedDirty, err := ExtractIPv4(dirty, plen)
			if err != nil {
				t.Fatalf("ExtractIPv4 dirty: %v", err)
			}
			if extractedDirty != addr4 {
				t.Fatalf("dirty extracted = %v, want %v", extractedDirty, addr4)
			}
		})
	}

	for _, plen := range []uint8{0, 1, 16, 24, 31, 33, 39, 41, 47, 49, 55, 57, 63, 65, 80, 95, 97, 128} {
		if _, err := ExtractIPv4([16]byte{}, plen); err == nil {
			t.Errorf("ExtractIPv4 accepted invalid prefix length /%d", plen)
		}
		if _, err := EmbedIPv4([16]byte{}, plen, addr4); err == nil {
			t.Errorf("EmbedIPv4 accepted invalid prefix length /%d", plen)
		}
	}
}

func TestConfigValidateAndToBPF(t *testing.T) {
	t.Run("valid config and ToBPF conversion", func(t *testing.T) {
		cfg := Config{
			Prefix:    "64:ff9b::/96",
			PoolAddrs: []string{"192.0.2.1", "198.51.100.1"},
			PortMin:   2048,
			PortMax:   4096,
			IPv4MTU:   1400,
			IPv6MTU:   1420,
			Hairpin:   true,
			CopyDSCP:  true,
			EIF:       true,
			UseFIB:    true,
			TestTX:    true,
			V4SrcMAC:  "02:00:00:00:00:01",
			V4DstMAC:  "02:00:00:00:00:02",
			V6SrcMAC:  "02:00:00:00:00:03",
			V6DstMAC:  "02:00:00:00:00:04",
			StaticBIB: []StaticBIBConfig{
				{Proto: "tcp", Addr6: "2001:db8::10", Port6: 8080, Addr4: "192.0.2.1", Port4: 8080},
				{Proto: "udp", Addr6: "2001:db8::11", Port6: 5353, Addr4: "192.0.2.1", Port4: 5353},
				{Proto: "icmp", Addr6: "2001:db8::12", Addr4: "192.0.2.1"},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}

		bpfCfg, err := cfg.ToBPF()
		if err != nil {
			t.Fatalf("ToBPF: %v", err)
		}
		prefix, plen := testParsePrefix(t, cfg.Prefix)
		if bpfCfg.Prefix != prefix || bpfCfg.PrefixLen != plen {
			t.Fatalf("prefix = %x/%d, want %x/%d", bpfCfg.Prefix, bpfCfg.PrefixLen, prefix, plen)
		}
		if bpfCfg.PoolCount != 2 {
			t.Fatalf("PoolCount = %d, want 2", bpfCfg.PoolCount)
		}
		if bpfCfg.PoolAddrs[0] != addr4ToBPF(mustAddr4(t, "192.0.2.1")) ||
			bpfCfg.PoolAddrs[1] != addr4ToBPF(mustAddr4(t, "198.51.100.1")) {
			t.Fatalf("PoolAddrs = %v", bpfCfg.PoolAddrs[:2])
		}
		if bpfCfg.PortMin != 2048 || bpfCfg.PortMax != 4096 {
			t.Fatalf("ports = %d-%d, want 2048-4096", bpfCfg.PortMin, bpfCfg.PortMax)
		}
		if bpfCfg.Ipv4Mtu != 1400 || bpfCfg.Ipv6Mtu != 1420 {
			t.Fatalf("MTUs = %d/%d, want 1400/1420", bpfCfg.Ipv4Mtu, bpfCfg.Ipv6Mtu)
		}
		wantFlags := flagHairpin | flagCopyDSCP | flagEIF | flagUseFIB | flagTestTX
		if bpfCfg.Flags != wantFlags {
			t.Fatalf("Flags = 0x%x, want 0x%x", bpfCfg.Flags, wantFlags)
		}
		if bpfCfg.V4Smac != [6]byte{2, 0, 0, 0, 0, 1} ||
			bpfCfg.V4Dmac != [6]byte{2, 0, 0, 0, 0, 2} ||
			bpfCfg.V6Smac != [6]byte{2, 0, 0, 0, 0, 3} ||
			bpfCfg.V6Dmac != [6]byte{2, 0, 0, 0, 0, 4} {
			t.Fatalf("unexpected MAC conversion: %x %x %x %x",
				bpfCfg.V4Smac, bpfCfg.V4Dmac, bpfCfg.V6Smac, bpfCfg.V6Dmac)
		}
	})

	t.Run("defaults", func(t *testing.T) {
		cfg := Config{
			Prefix:    "64:ff9b::/96",
			PoolAddrs: []string{"192.0.2.1"},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if cfg.PortMin != 0 {
			t.Fatalf("Validate mutated PortMin to %d", cfg.PortMin)
		}
		normalized := cfg.normalized()
		if normalized.PortMin != DefaultPortMin || normalized.PortMax != DefaultPortMax ||
			normalized.IPv4MTU != DefaultIPv4MTU || normalized.IPv6MTU != DefaultIPv6MTU ||
			normalized.GCIntervalSec != DefaultGCIntervalSec {
			t.Fatalf("defaults not applied: %+v", normalized)
		}
		bpfCfg, err := cfg.ToBPF()
		if err != nil {
			t.Fatalf("ToBPF: %v", err)
		}
		if bpfCfg.PortMin != DefaultPortMin || bpfCfg.PortMax != DefaultPortMax ||
			bpfCfg.Ipv4Mtu != DefaultIPv4MTU || bpfCfg.Ipv6Mtu != DefaultIPv6MTU {
			t.Fatalf("BPF defaults = ports %d-%d MTU %d/%d",
				bpfCfg.PortMin, bpfCfg.PortMax, bpfCfg.Ipv4Mtu, bpfCfg.Ipv6Mtu)
		}
		if bpfCfg.Flags != 0 {
			t.Fatalf("default flags = 0x%x, want 0", bpfCfg.Flags)
		}
	})

	t.Run("invalid prefix length", func(t *testing.T) {
		for _, prefix := range []string{"2001:db8::/80", "2001:db8::/33", "192.0.2.0/24", "not-a-prefix"} {
			cfg := Config{
				Prefix:    prefix,
				PoolAddrs: []string{"192.0.2.1"},
			}
			if err := cfg.Validate(); err == nil {
				t.Errorf("Validate accepted invalid prefix %q", prefix)
			}
			if _, err := cfg.ToBPF(); err == nil {
				t.Errorf("ToBPF accepted invalid prefix %q", prefix)
			}
		}
	})

	t.Run("empty pool", func(t *testing.T) {
		cfg := Config{Prefix: "64:ff9b::/96"}
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate accepted empty pool")
		}
	})

	t.Run("port_min greater than port_max", func(t *testing.T) {
		cfg := Config{
			Prefix:    "64:ff9b::/96",
			PoolAddrs: []string{"192.0.2.1"},
			PortMin:   5000,
			PortMax:   4000,
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate accepted port_min > port_max")
		}
	})

	t.Run("invalid MAC", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mut  func(*Config)
		}{
			{"v4_src_mac", func(c *Config) { c.V4SrcMAC = "not-a-mac" }},
			{"v4_dst_mac", func(c *Config) { c.V4DstMAC = "02:00:00:00:00" }},
			{"v6_src_mac", func(c *Config) { c.V6SrcMAC = "zz:zz:zz:zz:zz:zz" }},
			{"v6_dst_mac", func(c *Config) { c.V6DstMAC = "02:00:00:00:00:00:01" }},
		} {
			cfg := Config{
				Prefix:    "64:ff9b::/96",
				PoolAddrs: []string{"192.0.2.1"},
			}
			tc.mut(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Errorf("Validate accepted invalid %s", tc.name)
			}
		}
	})

	t.Run("static BIB conversion and validation", func(t *testing.T) {
		protoCases := []struct {
			in   string
			want uint8
		}{
			{"tcp", 6},
			{"TCP", 6},
			{" udp ", 17},
			{"icmp", 58},
		}
		for _, pc := range protoCases {
			got, err := parseStaticProto(pc.in)
			if err != nil {
				t.Fatalf("parseStaticProto(%q): %v", pc.in, err)
			}
			if got != pc.want {
				t.Fatalf("parseStaticProto(%q) = %d, want %d", pc.in, got, pc.want)
			}
		}
		if _, err := parseStaticProto("sctp"); err == nil {
			t.Fatal("parseStaticProto accepted unsupported proto")
		}

		cfg := Config{
			Prefix:    "64:ff9b::/96",
			PoolAddrs: []string{"192.0.2.1"},
			StaticBIB: []StaticBIBConfig{
				{Proto: "tcp", Addr6: "2001:db8::10", Port6: 8080, Addr4: "192.0.2.1", Port4: 40000},
				{Proto: "udp", Addr6: "2001:db8::11", Port6: 5353, Addr4: "192.0.2.1", Port4: 5353},
				{Proto: "icmp", Addr6: "2001:db8::12", Addr4: "192.0.2.1"},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate static BIB: %v", err)
		}

		for i, sb := range cfg.StaticBIB {
			proto, err := parseStaticProto(sb.Proto)
			if err != nil {
				t.Fatalf("static_bib[%d] proto: %v", i, err)
			}
			addr6, err := parseIPv6Addr(sb.Addr6)
			if err != nil {
				t.Fatalf("static_bib[%d] addr6: %v", i, err)
			}
			addr4, err := parseIPv4Addr(sb.Addr4)
			if err != nil {
				t.Fatalf("static_bib[%d] addr4: %v", i, err)
			}
			entry := nat64Nat64BibEntry{
				Addr6:    addr6,
				Addr4:    addr4ToBPF(addr4),
				Port6:    wire16ToBPF(sb.Port6),
				Port4:    wire16ToBPF(sb.Port4),
				Proto:    proto,
				IsStatic: 1,
			}
			if entry.Addr6 != mustAddr6(t, sb.Addr6) {
				t.Fatalf("static_bib[%d] Addr6 conversion mismatch", i)
			}
			if addr4FromBPF(entry.Addr4) != mustAddr4(t, sb.Addr4) {
				t.Fatalf("static_bib[%d] Addr4 conversion mismatch", i)
			}
			if wire16FromBPF(entry.Port6) != sb.Port6 || wire16FromBPF(entry.Port4) != sb.Port4 {
				t.Fatalf("static_bib[%d] port conversion mismatch", i)
			}
		}

		invalid := []StaticBIBConfig{
			{Proto: "sctp", Addr6: "2001:db8::1", Port6: 1, Addr4: "192.0.2.1", Port4: 1},
			{Proto: "tcp", Addr6: "192.0.2.1", Port6: 1, Addr4: "192.0.2.1", Port4: 1},
			{Proto: "tcp", Addr6: "2001:db8::1", Port6: 1, Addr4: "2001:db8::2", Port4: 1},
			{Proto: "tcp", Addr6: "2001:db8::1", Port6: 0, Addr4: "192.0.2.1", Port4: 1},
			{Proto: "udp", Addr6: "2001:db8::1", Port6: 1, Addr4: "192.0.2.1", Port4: 0},
		}
		for i, sb := range invalid {
			bad := Config{
				Prefix:    "64:ff9b::/96",
				PoolAddrs: []string{"192.0.2.1"},
				StaticBIB: []StaticBIBConfig{sb},
			}
			if err := bad.Validate(); err == nil {
				t.Errorf("invalid static_bib[%d] accepted: %+v", i, sb)
			}
		}
	})
}

func TestSlowPathICMPv4ErrorToICMPv6(t *testing.T) {
	cfg := Config{Prefix: "64:ff9b::/96"}
	prefix, prefixLen := testParsePrefix(t, cfg.Prefix)

	outerSrc4 := [4]byte{203, 0, 113, 1}
	pool4 := [4]byte{192, 0, 2, 1}
	innerDst4 := [4]byte{198, 51, 100, 1}
	bibAddr6 := mustAddr6(t, "2001:db8::1")

	makeRest := func(mtu uint16) [4]byte {
		var rest [4]byte
		binary.BigEndian.PutUint16(rest[2:4], mtu)
		return rest
	}
	makeBE32 := func(v uint32) [4]byte {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		return b
	}

	cases := []struct {
		name         string
		icmpType     uint8
		icmpCode     uint8
		rest         [4]byte
		wantType     uint8
		wantCode     uint8
		wantRest     [4]byte
		innerProto   uint8
		innerDstPort uint16
	}{
		{
			name: "dest unreach code 0", icmpType: 3, icmpCode: 0,
			wantType: 1, wantCode: 0, innerProto: ipProtoTCP, innerDstPort: 443,
		},
		{
			name: "dest unreach code 2", icmpType: 3, icmpCode: 2,
			wantType: 4, wantCode: 1, wantRest: makeBE32(6), innerProto: ipProtoTCP, innerDstPort: 443,
		},
		{
			name: "dest unreach code 3", icmpType: 3, icmpCode: 3,
			wantType: 1, wantCode: 4, innerProto: ipProtoUDP, innerDstPort: 53,
		},
		{
			name: "dest unreach frag needed mtu 1400", icmpType: 3, icmpCode: 4,
			rest: makeRest(1400), wantType: 2, wantCode: 0,
			wantRest: makeBE32(1420), innerProto: ipProtoTCP, innerDstPort: 443,
		},
		{
			name: "dest unreach frag needed mtu clamped to 1280", icmpType: 3, icmpCode: 4,
			rest: makeRest(1000), wantType: 2, wantCode: 0,
			wantRest: makeBE32(1280), innerProto: ipProtoTCP, innerDstPort: 443,
		},
		{
			name: "time exceeded code 0", icmpType: 11, icmpCode: 0,
			wantType: 3, wantCode: 0, innerProto: ipProtoTCP, innerDstPort: 443,
		},
		{
			name: "time exceeded code 1", icmpType: 11, icmpCode: 1,
			wantType: 3, wantCode: 1, innerProto: ipProtoUDP, innerDstPort: 53,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bib := nat64Nat64BibEntry{
				Addr6: bibAddr6,
				Addr4: addr4ToBPF(pool4),
				Port6: wire16ToBPF(12345),
				Port4: wire16ToBPF(40000),
				Proto: tc.innerProto,
			}

			var innerL4 []byte
			if tc.innerProto == ipProtoTCP {
				innerL4 = testBuildTCP4(pool4, innerDst4, 40000, tc.innerDstPort, 0x02, 100, 0, []byte("inner-tcp"))
			} else {
				innerL4 = testBuildUDP4(pool4, innerDst4, 40000, tc.innerDstPort, []byte("inner-udp"), true)
			}
			inner4 := testBuildIPv4(pool4, innerDst4, tc.innerProto, 50, 0, innerL4)

			icmp := make([]byte, 8+len(inner4))
			icmp[0] = tc.icmpType
			icmp[1] = tc.icmpCode
			copy(icmp[4:8], tc.rest[:])
			copy(icmp[8:], inner4)
			binary.BigEndian.PutUint16(icmp[2:4], testChecksum(icmp))

			outer4 := testBuildIPv4(outerSrc4, pool4, ipProtoICMP, 64, 0, icmp)
			frame := testMakeFrame(etherTypeIPv4, outer4)

			lookupCalls := 0
			lookup := func(addr4 [4]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
				lookupCalls++
				if addr4 == pool4 && port == 40000 && proto == tc.innerProto {
					return bib, true
				}
				return nat64Nat64BibEntry{}, false
			}

			out, err := TranslateSlowPathPacket(frame, SlowpathReasonICMPError, false, cfg, lookup, nil)
			if err != nil {
				t.Fatalf("TranslateSlowPathPacket: %v", err)
			}
			if lookupCalls != 1 {
				t.Fatalf("BIB lookup calls = %d, want 1", lookupCalls)
			}
			if len(out) < 14+40+8+40 {
				t.Fatalf("output frame too short: %d", len(out))
			}
			if got := binary.BigEndian.Uint16(out[12:14]); got != etherTypeIPv6 {
				t.Fatalf("ethertype = 0x%04x, want IPv6", got)
			}
			if !bytes.Equal(out[0:6], testEthSrc[:]) || !bytes.Equal(out[6:12], testEthDst[:]) {
				t.Fatalf("Ethernet MACs were not swapped: %x", out[:12])
			}

			outerSrc6 := testEmbed(t, prefix, prefixLen, outerSrc4)
			ip6 := out[14:]
			if ip6[0]>>4 != 6 {
				t.Fatalf("IP version = %d, want 6", ip6[0]>>4)
			}
			if got := int(binary.BigEndian.Uint16(ip6[4:6])); got != len(ip6)-40 {
				t.Fatalf("IPv6 payload_len = %d, want %d", got, len(ip6)-40)
			}
			if ip6[6] != ipProtoICMPv6 {
				t.Fatalf("IPv6 next header = %d, want ICMPv6", ip6[6])
			}
			if ip6[7] != 63 {
				t.Fatalf("IPv6 hop limit = %d, want 63", ip6[7])
			}
			if !bytes.Equal(ip6[8:24], outerSrc6[:]) {
				t.Fatalf("IPv6 src = %x, want %x", ip6[8:24], outerSrc6)
			}
			if !bytes.Equal(ip6[24:40], bibAddr6[:]) {
				t.Fatalf("IPv6 dst = %x, want %x", ip6[24:40], bibAddr6)
			}

			msg := ip6[40:]
			if msg[0] != tc.wantType || msg[1] != tc.wantCode {
				t.Fatalf("ICMPv6 type/code = %d/%d, want %d/%d", msg[0], msg[1], tc.wantType, tc.wantCode)
			}
			if !bytes.Equal(msg[4:8], tc.wantRest[:]) {
				t.Fatalf("ICMPv6 rest = %x, want %x", msg[4:8], tc.wantRest)
			}
			if !testChecksumValidV6Pseudo(outerSrc6, bibAddr6, ipProtoICMPv6, msg) {
				t.Fatalf("invalid ICMPv6 checksum")
			}

			inner6 := msg[8:]
			if inner6[0]>>4 != 6 {
				t.Fatalf("embedded IPv6 version = %d, want 6", inner6[0]>>4)
			}
			innerPayloadLen := int(binary.BigEndian.Uint16(inner6[4:6]))
			if innerPayloadLen != len(innerL4) {
				t.Fatalf("embedded IPv6 payload_len = %d, want %d", innerPayloadLen, len(innerL4))
			}
			if inner6[6] != tc.innerProto {
				t.Fatalf("embedded next header = %d, want %d", inner6[6], tc.innerProto)
			}
			if inner6[7] != 50 {
				t.Fatalf("embedded hop limit = %d, want 50 (not decremented)", inner6[7])
			}
			if !bytes.Equal(inner6[8:24], bibAddr6[:]) {
				t.Fatalf("embedded IPv6 src = %x, want %x", inner6[8:24], bibAddr6)
			}
			wantInnerDst6 := testEmbed(t, prefix, prefixLen, innerDst4)
			if !bytes.Equal(inner6[24:40], wantInnerDst6[:]) {
				t.Fatalf("embedded IPv6 dst = %x, want %x", inner6[24:40], wantInnerDst6)
			}
			innerOutL4 := inner6[40 : 40+innerPayloadLen]
			if got := binary.BigEndian.Uint16(innerOutL4[0:2]); got != 12345 {
				t.Fatalf("embedded src port = %d, want 12345", got)
			}
			if got := binary.BigEndian.Uint16(innerOutL4[2:4]); got != tc.innerDstPort {
				t.Fatalf("embedded dst port = %d, want %d", got, tc.innerDstPort)
			}
			if !bytes.Equal(innerOutL4[2:], innerL4[2:]) {
				t.Fatalf("embedded L4 payload after ports altered")
			}
		})
	}
}

func TestSlowPathICMPv6ErrorToICMPv4(t *testing.T) {
	cfg := Config{Prefix: "64:ff9b::/96"}
	prefix, prefixLen := testParsePrefix(t, cfg.Prefix)

	outerSrc6 := mustAddr6(t, "2001:db8:ffff::1")
	remote4 := [4]byte{198, 51, 100, 7}
	pool4 := [4]byte{192, 0, 2, 1}
	bibAddr6 := mustAddr6(t, "2001:db8::1")

	makeBE32 := func(v uint32) [4]byte {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		return b
	}

	cases := []struct {
		name       string
		icmpType   uint8
		icmpCode   uint8
		rest       [4]byte
		wantType   uint8
		wantCode   uint8
		wantRest   [4]byte
		innerProto uint8
		inbound    bool
	}{
		{
			name: "dest unreach code 0", icmpType: 1, icmpCode: 0,
			wantType: 3, wantCode: 1, innerProto: ipProtoTCP, inbound: true,
		},
		{
			name: "dest unreach code 4", icmpType: 1, icmpCode: 4,
			wantType: 3, wantCode: 3, innerProto: ipProtoUDP, inbound: true,
		},
		{
			name: "packet too big mtu 1500", icmpType: 2, icmpCode: 0,
			rest: makeBE32(1500), wantType: 3, wantCode: 4,
			wantRest: [4]byte{0, 0, 0x05, 0xc8}, innerProto: ipProtoTCP, inbound: true,
		},
		{
			name: "packet too big mtu 1280", icmpType: 2, icmpCode: 0,
			rest: makeBE32(1280), wantType: 3, wantCode: 4,
			wantRest: [4]byte{0, 0, 0x04, 0xec}, innerProto: ipProtoUDP, inbound: false,
		},
		{
			name: "time exceeded code 0", icmpType: 3, icmpCode: 0,
			wantType: 11, wantCode: 0, innerProto: ipProtoTCP, inbound: false,
		},
		{
			name: "time exceeded code 1", icmpType: 3, icmpCode: 1,
			wantType: 11, wantCode: 1, innerProto: ipProtoUDP, inbound: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bib := nat64Nat64BibEntry{
				Addr6: bibAddr6,
				Addr4: addr4ToBPF(pool4),
				Port6: wire16ToBPF(12345),
				Port4: wire16ToBPF(40000),
				Proto: tc.innerProto,
			}
			remote6 := testEmbed(t, prefix, prefixLen, remote4)

			var innerL4 []byte
			var innerSrc6, innerDst6 [16]byte
			if tc.inbound {
				innerSrc6 = remote6
				innerDst6 = bibAddr6
				if tc.innerProto == ipProtoTCP {
					innerL4 = testBuildTCP6(innerSrc6, innerDst6, 50000, 12345, 0x18, 10, 20, []byte("inner-tcp"))
				} else {
					innerL4 = testBuildUDP6(innerSrc6, innerDst6, 50000, 12345, []byte("inner-udp"))
				}
			} else {
				innerSrc6 = bibAddr6
				innerDst6 = remote6
				if tc.innerProto == ipProtoTCP {
					innerL4 = testBuildTCP6(innerSrc6, innerDst6, 12345, 50000, 0x18, 10, 20, []byte("inner-tcp"))
				} else {
					innerL4 = testBuildUDP6(innerSrc6, innerDst6, 12345, 50000, []byte("inner-udp"))
				}
			}
			inner6 := testBuildIPv6(innerSrc6, innerDst6, tc.innerProto, 50, innerL4)

			msg := make([]byte, 8+len(inner6))
			msg[0] = tc.icmpType
			msg[1] = tc.icmpCode
			copy(msg[4:8], tc.rest[:])
			copy(msg[8:], inner6)
			csum := testTransportChecksumV6(outerSrc6, bibAddr6, ipProtoICMPv6, msg)
			if csum == 0 {
				csum = 0xffff
			}
			binary.BigEndian.PutUint16(msg[2:4], csum)

			outer6 := testBuildIPv6(outerSrc6, bibAddr6, ipProtoICMPv6, 64, msg)
			frame := testMakeFrame(etherTypeIPv6, outer6)

			lookupCalls := 0
			lookup := func(addr6 [16]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
				lookupCalls++
				if addr6 == bibAddr6 && port == 12345 && proto == tc.innerProto {
					return bib, true
				}
				return nat64Nat64BibEntry{}, false
			}

			out, err := TranslateSlowPathPacket(frame, SlowpathReasonICMPError, true, cfg, nil, lookup)
			if err != nil {
				t.Fatalf("TranslateSlowPathPacket: %v", err)
			}
			if tc.inbound && lookupCalls != 1 {
				t.Fatalf("BIB lookup calls = %d, want 1", lookupCalls)
			}
			if !tc.inbound && lookupCalls != 2 {
				t.Fatalf("BIB lookup calls = %d, want 2", lookupCalls)
			}
			if len(out) < 14+20+8+20 {
				t.Fatalf("output frame too short: %d", len(out))
			}
			if got := binary.BigEndian.Uint16(out[12:14]); got != etherTypeIPv4 {
				t.Fatalf("ethertype = 0x%04x, want IPv4", got)
			}
			if !bytes.Equal(out[0:6], testEthSrc[:]) || !bytes.Equal(out[6:12], testEthDst[:]) {
				t.Fatalf("Ethernet MACs were not swapped: %x", out[:12])
			}

			l3 := out[14:]
			if l3[0] != 0x45 {
				t.Fatalf("IPv4 version/IHL = 0x%02x, want 0x45", l3[0])
			}
			totalLen := int(binary.BigEndian.Uint16(l3[2:4]))
			if totalLen != len(l3) {
				t.Fatalf("IPv4 total_len = %d, frame L3 length = %d", totalLen, len(l3))
			}
			if l3[8] != 63 {
				t.Fatalf("IPv4 TTL = %d, want 63", l3[8])
			}
			if l3[9] != ipProtoICMP {
				t.Fatalf("IPv4 protocol = %d, want ICMP", l3[9])
			}
			if !bytes.Equal(l3[12:16], pool4[:]) {
				t.Fatalf("outer IPv4 src = %x, want %x", l3[12:16], pool4)
			}
			if !bytes.Equal(l3[16:20], remote4[:]) {
				t.Fatalf("outer IPv4 dst = %x, want %x", l3[16:20], remote4)
			}
			if !testChecksumValid(l3[:20]) {
				t.Fatalf("invalid outer IPv4 header checksum")
			}

			icmp4 := l3[20:totalLen]
			if icmp4[0] != tc.wantType || icmp4[1] != tc.wantCode {
				t.Fatalf("ICMPv4 type/code = %d/%d, want %d/%d", icmp4[0], icmp4[1], tc.wantType, tc.wantCode)
			}
			if !bytes.Equal(icmp4[4:8], tc.wantRest[:]) {
				t.Fatalf("ICMPv4 rest = %x, want %x", icmp4[4:8], tc.wantRest)
			}
			if !testChecksumValid(icmp4) {
				t.Fatalf("invalid ICMPv4 checksum")
			}

			inner4 := icmp4[8:]
			if inner4[0] != 0x45 {
				t.Fatalf("embedded IPv4 version/IHL = 0x%02x, want 0x45", inner4[0])
			}
			innerTotalLen := int(binary.BigEndian.Uint16(inner4[2:4]))
			if innerTotalLen != 20+len(innerL4) || innerTotalLen != len(inner4) {
				t.Fatalf("embedded IPv4 total_len = %d, want %d", innerTotalLen, 20+len(innerL4))
			}
			if inner4[8] != 50 {
				t.Fatalf("embedded IPv4 TTL = %d, want 50 (not decremented)", inner4[8])
			}
			if inner4[9] != tc.innerProto {
				t.Fatalf("embedded IPv4 proto = %d, want %d", inner4[9], tc.innerProto)
			}
			wantInnerSrc4, wantInnerDst4 := pool4, remote4
			if tc.inbound {
				wantInnerSrc4, wantInnerDst4 = remote4, pool4
			}
			if !bytes.Equal(inner4[12:16], wantInnerSrc4[:]) {
				t.Fatalf("embedded IPv4 src = %x, want %x", inner4[12:16], wantInnerSrc4)
			}
			if !bytes.Equal(inner4[16:20], wantInnerDst4[:]) {
				t.Fatalf("embedded IPv4 dst = %x, want %x", inner4[16:20], wantInnerDst4)
			}
			if !testChecksumValid(inner4[:20]) {
				t.Fatalf("invalid embedded IPv4 header checksum")
			}

			innerOutL4 := inner4[20:innerTotalLen]
			wantSrcPort, wantDstPort := uint16(40000), uint16(50000)
			if tc.inbound {
				wantSrcPort, wantDstPort = 50000, 40000
			}
			if got := binary.BigEndian.Uint16(innerOutL4[0:2]); got != wantSrcPort {
				t.Fatalf("embedded src port = %d, want %d", got, wantSrcPort)
			}
			if got := binary.BigEndian.Uint16(innerOutL4[2:4]); got != wantDstPort {
				t.Fatalf("embedded dst port = %d, want %d", got, wantDstPort)
			}
			if !bytes.Equal(innerOutL4[4:], innerL4[4:]) {
				t.Fatalf("embedded L4 payload after ports altered")
			}
		})
	}
}

func TestSlowPathUDPZeroChecksum(t *testing.T) {
	cfg := Config{Prefix: "64:ff9b::/96"}
	prefix, prefixLen := testParsePrefix(t, cfg.Prefix)

	src4 := [4]byte{198, 51, 100, 9}
	pool4 := [4]byte{192, 0, 2, 1}
	bibAddr6 := mustAddr6(t, "2001:db8::2")
	expectedSrc6 := testEmbed(t, prefix, prefixLen, src4)
	payload := []byte("zero-checksum-payload")

	bib := nat64Nat64BibEntry{
		Addr6: bibAddr6,
		Addr4: addr4ToBPF(pool4),
		Port6: wire16ToBPF(12345),
		Port4: wire16ToBPF(40000),
		Proto: ipProtoUDP,
	}

	run := func(t *testing.T, payload []byte) []byte {
		t.Helper()
		udp := testBuildUDP4(src4, pool4, 5353, 40000, payload, false)
		if got := binary.BigEndian.Uint16(udp[6:8]); got != 0 {
			t.Fatalf("input UDP checksum = 0x%04x, want 0", got)
		}
		ip4 := testBuildIPv4(src4, pool4, ipProtoUDP, 64, 0x4000, udp)
		frame := testMakeFrame(etherTypeIPv4, ip4)

		lookup := func(addr4 [4]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
			if addr4 == pool4 && port == 40000 && proto == ipProtoUDP {
				return bib, true
			}
			return nat64Nat64BibEntry{}, false
		}
		out, err := TranslateSlowPathPacket(frame, SlowpathReasonUDPZeroChecksum, false, cfg, lookup, nil)
		if err != nil {
			t.Fatalf("TranslateSlowPathPacket: %v", err)
		}
		if len(out) != 14+40+len(udp) {
			t.Fatalf("output length = %d, want %d", len(out), 14+40+len(udp))
		}
		if got := binary.BigEndian.Uint16(out[12:14]); got != etherTypeIPv6 {
			t.Fatalf("ethertype = 0x%04x, want IPv6", got)
		}
		if !bytes.Equal(out[0:6], testEthSrc[:]) || !bytes.Equal(out[6:12], testEthDst[:]) {
			t.Fatalf("Ethernet MACs were not swapped: %x", out[:12])
		}

		ip6 := out[14:]
		if ip6[0]>>4 != 6 {
			t.Fatalf("IP version = %d, want 6", ip6[0]>>4)
		}
		if got := int(binary.BigEndian.Uint16(ip6[4:6])); got != len(udp) {
			t.Fatalf("IPv6 payload_len = %d, want %d", got, len(udp))
		}
		if ip6[6] != ipProtoUDP {
			t.Fatalf("IPv6 next header = %d, want UDP", ip6[6])
		}
		if ip6[7] != 63 {
			t.Fatalf("IPv6 hop limit = %d, want 63", ip6[7])
		}
		if !bytes.Equal(ip6[8:24], expectedSrc6[:]) {
			t.Fatalf("IPv6 src = %x, want %x", ip6[8:24], expectedSrc6)
		}
		if !bytes.Equal(ip6[24:40], bibAddr6[:]) {
			t.Fatalf("IPv6 dst = %x, want %x", ip6[24:40], bibAddr6)
		}

		outUDP := ip6[40:]
		if got := binary.BigEndian.Uint16(outUDP[0:2]); got != 5353 {
			t.Fatalf("UDP src port = %d, want 5353", got)
		}
		if got := binary.BigEndian.Uint16(outUDP[2:4]); got != 12345 {
			t.Fatalf("UDP dst port = %d, want 12345", got)
		}
		if got := binary.BigEndian.Uint16(outUDP[4:6]); got != uint16(len(udp)) {
			t.Fatalf("UDP length = %d, want %d", got, len(udp))
		}
		if !bytes.Equal(outUDP[8:], payload) {
			t.Fatalf("UDP payload mismatch")
		}
		if got := binary.BigEndian.Uint16(outUDP[6:8]); got == 0 {
			t.Fatalf("UDP checksum = 0, want non-zero per RFC 7915 section 4.5")
		}
		if !testChecksumValidV6Pseudo(expectedSrc6, bibAddr6, ipProtoUDP, outUDP) {
			t.Fatalf("invalid translated IPv6 UDP checksum")
		}
		return out
	}

	t.Run("non-zero transformed checksum", func(t *testing.T) {
		run(t, payload)
	})

	t.Run("zero checksum maps to 0xffff", func(t *testing.T) {
		// Find a payload whose translated checksum computes to zero.
		trial := make([]byte, 8)
		for i := 0; i < 6; i++ {
			trial[i] = byte(i + 1)
		}
		var chosen []byte
		for w := 0; w <= 0xffff; w++ {
			binary.BigEndian.PutUint16(trial[6:8], uint16(w))
			target := make([]byte, 8+len(trial))
			binary.BigEndian.PutUint16(target[0:2], 5353)
			binary.BigEndian.PutUint16(target[2:4], 12345)
			binary.BigEndian.PutUint16(target[4:6], uint16(len(target)))
			copy(target[8:], trial)
			if testTransportChecksumV6(expectedSrc6, bibAddr6, ipProtoUDP, target) == 0 {
				chosen = append([]byte(nil), trial...)
				break
			}
		}
		if chosen == nil {
			t.Fatal("failed to find payload producing zero checksum")
		}
		out := run(t, chosen)
		udp := out[14+40:]
		if got := binary.BigEndian.Uint16(udp[6:8]); got != 0xffff {
			t.Fatalf("UDP checksum = 0x%04x, want 0xffff", got)
		}
	})
}
