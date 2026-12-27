//go:build integration

package nat64

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const (
	testXDPTX = 3

	testTCPV6Init         uint8 = 1
	testTCPEstablished    uint8 = 3
	testTCPV6FinRcv       uint8 = 5
	testTCPV6FinV4FinRcv  uint8 = 6
	testUDPTimeoutNs            = uint64(300 * time.Second)
	testTCPInitTimeoutNs        = uint64(6 * time.Second)
	testTCPEstTimeoutNs         = uint64(7200 * time.Second)
	testTCPTransTimeoutNs       = uint64(240 * time.Second)
)

func integrationConfig() Config {
	return Config{
		Prefix:    "64:ff9b::/96",
		PoolAddrs: []string{"192.0.2.1"},
		PortMin:   DefaultPortMin,
		PortMax:   DefaultPortMax,
		IPv4MTU:   DefaultIPv4MTU,
		IPv6MTU:   DefaultIPv6MTU,
		TestTX:    true,
		V4SrcMAC:  "02:00:00:00:00:01",
		V4DstMAC:  "02:00:00:00:00:02",
		V6SrcMAC:  "02:00:00:00:00:11",
		V6DstMAC:  "02:00:00:00:00:12",
	}
}

func integrationLoad(t *testing.T, cfg Config) *Objects {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	objs, err := Load(cfg)
	if err != nil {
		t.Fatalf("load NAT64 objects: %v", err)
	}
	t.Cleanup(func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close NAT64 objects: %v", err)
		}
	})
	return objs
}

func integrationMAC(t *testing.T, s string) [6]byte {
	t.Helper()
	m, err := parseMAC(s)
	if err != nil {
		t.Fatalf("parse MAC %q: %v", s, err)
	}
	return m
}

func integrationCheckEth(t *testing.T, frame []byte, wantSrc, wantDst [6]byte, wantType uint16) []byte {
	t.Helper()
	if len(frame) < ethHeaderLen {
		t.Fatalf("frame too short for Ethernet header: %d", len(frame))
	}
	if !bytes.Equal(frame[0:6], wantDst[:]) {
		t.Fatalf("Ethernet dst = %x, want %x", frame[0:6], wantDst)
	}
	if !bytes.Equal(frame[6:12], wantSrc[:]) {
		t.Fatalf("Ethernet src = %x, want %x", frame[6:12], wantSrc)
	}
	if got := binary.BigEndian.Uint16(frame[12:14]); got != wantType {
		t.Fatalf("Ethernet ethertype = 0x%04x, want 0x%04x", got, wantType)
	}
	return frame[14:]
}

func integrationCheckIPv4(t *testing.T, b []byte, wantSrc, wantDst [4]byte, wantProto, wantTTL uint8, wantTotalLen int, wantDF bool) []byte {
	t.Helper()
	if len(b) < 20 {
		t.Fatalf("IPv4 packet too short: %d", len(b))
	}
	if b[0] != 0x45 {
		t.Fatalf("IPv4 version/IHL = 0x%02x, want 0x45", b[0])
	}
	if got := int(binary.BigEndian.Uint16(b[2:4])); got != wantTotalLen {
		t.Fatalf("IPv4 total_len = %d, want %d", got, wantTotalLen)
	}
	frag := binary.BigEndian.Uint16(b[6:8])
	if wantDF && frag&0x4000 == 0 {
		t.Fatalf("IPv4 DF flag not set: frag field = 0x%04x", frag)
	}
	if b[8] != wantTTL {
		t.Fatalf("IPv4 TTL = %d, want %d", b[8], wantTTL)
	}
	if b[9] != wantProto {
		t.Fatalf("IPv4 protocol = %d, want %d", b[9], wantProto)
	}
	if !bytes.Equal(b[12:16], wantSrc[:]) {
		t.Fatalf("IPv4 src = %x, want %x", b[12:16], wantSrc)
	}
	if !bytes.Equal(b[16:20], wantDst[:]) {
		t.Fatalf("IPv4 dst = %x, want %x", b[16:20], wantDst)
	}
	if !testChecksumValid(b[:20]) {
		t.Fatalf("invalid IPv4 header checksum")
	}
	if len(b) < wantTotalLen {
		t.Fatalf("IPv4 packet truncated: have %d, want %d", len(b), wantTotalLen)
	}
	return b[20:wantTotalLen]
}

func integrationCheckIPv6(t *testing.T, b []byte, wantSrc, wantDst [16]byte, wantNext, wantHop uint8, wantPayloadLen int) []byte {
	t.Helper()
	if len(b) < 40 {
		t.Fatalf("IPv6 packet too short: %d", len(b))
	}
	if b[0]>>4 != 6 {
		t.Fatalf("IPv6 version = %d, want 6", b[0]>>4)
	}
	if got := int(binary.BigEndian.Uint16(b[4:6])); got != wantPayloadLen {
		t.Fatalf("IPv6 payload_len = %d, want %d", got, wantPayloadLen)
	}
	if b[6] != wantNext {
		t.Fatalf("IPv6 next header = %d, want %d", b[6], wantNext)
	}
	if b[7] != wantHop {
		t.Fatalf("IPv6 hop limit = %d, want %d", b[7], wantHop)
	}
	if !bytes.Equal(b[8:24], wantSrc[:]) {
		t.Fatalf("IPv6 src = %x, want %x", b[8:24], wantSrc)
	}
	if !bytes.Equal(b[24:40], wantDst[:]) {
		t.Fatalf("IPv6 dst = %x, want %x", b[24:40], wantDst)
	}
	if len(b) < 40+wantPayloadLen {
		t.Fatalf("IPv6 packet truncated: have %d, want at least %d", len(b), 40+wantPayloadLen)
	}
	return b[40 : 40+wantPayloadLen]
}

func integrationLookup(t *testing.T, m *ebpf.Map, key, out any) {
	t.Helper()
	if err := m.Lookup(key, out); err != nil {
		t.Fatalf("map lookup %T %+v: %v", key, key, err)
	}
}

func integrationLookupExists(t *testing.T, m *ebpf.Map, key, out any) bool {
	t.Helper()
	err := m.Lookup(key, out)
	if err == nil {
		return true
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) || errors.Is(err, unix.ENOENT) {
		return false
	}
	t.Fatalf("map lookup %T %+v: %v", key, key, err)
	return false
}

func integrationCheckSessionState(t *testing.T, objs *Objects, key nat64Nat64SessV6Key, wantState uint8, wantTimeoutNs uint64) nat64Nat64SessEntry {
	t.Helper()
	var sess nat64Nat64SessEntry
	integrationLookup(t, objs.Nat64SessV6, key, &sess)
	if sess.TcpState != wantState {
		t.Fatalf("session tcp_state = %d, want %d", sess.TcpState, wantState)
	}
	if sess.TimeoutNs != wantTimeoutNs {
		t.Fatalf("session timeout_ns = %d, want %d", sess.TimeoutNs, wantTimeoutNs)
	}
	if sess.LastSeenNs == 0 {
		t.Fatalf("session last_seen_ns is zero")
	}

	key4 := nat64Nat64SessV4Key{
		Src4:    sess.Dst4,
		Dst4:    sess.Src4,
		SrcPort: sess.DstPort4,
		DstPort: sess.SrcPort4,
		Proto:   sess.Proto,
	}
	var sess4 nat64Nat64SessEntry
	integrationLookup(t, objs.Nat64SessV4, key4, &sess4)
	if sess4.TcpState != wantState {
		t.Fatalf("mirrored v4 session tcp_state = %d, want %d", sess4.TcpState, wantState)
	}
	if sess4.TimeoutNs != wantTimeoutNs {
		t.Fatalf("mirrored v4 session timeout_ns = %d, want %d", sess4.TimeoutNs, wantTimeoutNs)
	}
	return sess
}

func integrationMakeVLANFrame(dst, src [6]byte, tci, innerType uint16, payload []byte) []byte {
	frame := make([]byte, ethHeaderLen+vlanHeaderLen+len(payload))
	copy(frame[0:6], dst[:])
	copy(frame[6:12], src[:])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeVLAN)
	binary.BigEndian.PutUint16(frame[14:16], tci)
	binary.BigEndian.PutUint16(frame[16:18], innerType)
	copy(frame[18:], payload)
	return frame
}

func TestXDPNAT64_UDP_Bidirectional(t *testing.T) {
	cfg := integrationConfig()
	objs := integrationLoad(t, cfg)
	prefix, plen := testParsePrefix(t, cfg.Prefix)

	client6 := mustAddr6(t, "2001:db8::100")
	pool4 := [4]byte{192, 0, 2, 1}
	remote4 := [4]byte{198, 51, 100, 10}
	dst6 := testEmbed(t, prefix, plen, remote4)
	payload := []byte("hello-nat64-udp")
	const clientPort uint16 = 40000
	const remotePort uint16 = 53

	udp6 := testBuildUDP6(client6, dst6, clientPort, remotePort, payload)
	ip6 := testBuildIPv6(client6, dst6, ipProtoUDP, 64, udp6)
	ret, out, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ip6))
	if err != nil {
		t.Fatalf("XdpNat64.Test IPv6->IPv4: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("IPv6->IPv4 verdict = %d, want XDP_TX(%d)", ret, testXDPTX)
	}

	l3 := integrationCheckEth(t, out,
		integrationMAC(t, cfg.V4SrcMAC), integrationMAC(t, cfg.V4DstMAC), etherTypeIPv4)
	l4 := integrationCheckIPv4(t, l3, pool4, remote4, ipProtoUDP, 63, 20+len(udp6), true)
	if got := binary.BigEndian.Uint16(l4[0:2]); got != clientPort {
		t.Fatalf("translated UDP src port = %d, want %d", got, clientPort)
	}
	if got := binary.BigEndian.Uint16(l4[2:4]); got != remotePort {
		t.Fatalf("translated UDP dst port = %d, want %d", got, remotePort)
	}
	if got := binary.BigEndian.Uint16(l4[4:6]); got != uint16(len(udp6)) {
		t.Fatalf("translated UDP length = %d, want %d", got, len(udp6))
	}
	if got := binary.BigEndian.Uint16(l4[6:8]); got == 0 {
		t.Fatalf("translated UDP checksum is zero")
	}
	if !testChecksumValidV4Pseudo(pool4, remote4, ipProtoUDP, l4) {
		t.Fatalf("invalid translated IPv4 UDP checksum")
	}
	if !bytes.Equal(l4[8:], payload) {
		t.Fatalf("translated UDP payload mismatch")
	}

	var bib6 nat64Nat64BibEntry
	bib6Key := nat64Nat64BibV6Key{
		Addr6: client6,
		Port:  wire16ToBPF(clientPort),
		Proto: ipProtoUDP,
	}
	integrationLookup(t, objs.Nat64BibV6, bib6Key, &bib6)
	if bib6.Addr6 != client6 {
		t.Fatalf("BIB v6 Addr6 = %x, want %x", bib6.Addr6, client6)
	}
	if bib6.Addr4 != addr4ToBPF(pool4) {
		t.Fatalf("BIB v6 Addr4 = %x, want %x", addr4FromBPF(bib6.Addr4), pool4)
	}
	if bib6.Port6 != wire16ToBPF(clientPort) {
		t.Fatalf("BIB v6 Port6 = 0x%04x, want 0x%04x", bib6.Port6, wire16ToBPF(clientPort))
	}
	if wire16FromBPF(bib6.Port4) != clientPort {
		t.Fatalf("BIB v6 Port4 = %d, want %d", wire16FromBPF(bib6.Port4), clientPort)
	}
	if bib6.Proto != ipProtoUDP || bib6.IsStatic != 0 {
		t.Fatalf("BIB v6 proto/static = %d/%d, want %d/0", bib6.Proto, bib6.IsStatic, ipProtoUDP)
	}
	if bib6.CreatedNs == 0 {
		t.Fatalf("BIB v6 created_ns is zero")
	}

	var bib4 nat64Nat64BibEntry
	bib4Key := nat64Nat64BibV4Key{
		Addr4: bib6.Addr4,
		Port:  bib6.Port4,
		Proto: ipProtoUDP,
	}
	integrationLookup(t, objs.Nat64BibV4, bib4Key, &bib4)
	if bib4.Addr6 != client6 || bib4.Addr4 != bib6.Addr4 ||
		bib4.Port6 != bib6.Port6 || bib4.Port4 != bib6.Port4 {
		t.Fatalf("BIB v4 entry does not match v6 entry: %+v vs %+v", bib4, bib6)
	}

	sess6Key := nat64Nat64SessV6Key{
		Src6:    client6,
		Dst6:    dst6,
		SrcPort: wire16ToBPF(clientPort),
		DstPort: wire16ToBPF(remotePort),
		Proto:   ipProtoUDP,
	}
	var sess nat64Nat64SessEntry
	integrationLookup(t, objs.Nat64SessV6, sess6Key, &sess)
	if sess.Src6 != client6 || sess.Dst6 != dst6 {
		t.Fatalf("session IPv6 addresses mismatch")
	}
	if sess.Src4 != addr4ToBPF(pool4) || sess.Dst4 != addr4ToBPF(remote4) {
		t.Fatalf("session IPv4 addresses mismatch")
	}
	if sess.SrcPort6 != wire16ToBPF(clientPort) || sess.DstPort6 != wire16ToBPF(remotePort) {
		t.Fatalf("session v6 ports mismatch: %d/%d", sess.SrcPort6, sess.DstPort6)
	}
	if sess.SrcPort4 != bib6.Port4 || sess.DstPort4 != wire16ToBPF(remotePort) {
		t.Fatalf("session v4 ports mismatch: %d/%d", sess.SrcPort4, sess.DstPort4)
	}
	if sess.Proto != ipProtoUDP {
		t.Fatalf("session proto = %d, want UDP", sess.Proto)
	}
	if sess.TimeoutNs != testUDPTimeoutNs {
		t.Fatalf("session timeout_ns = %d, want %d", sess.TimeoutNs, testUDPTimeoutNs)
	}
	sess4Key := nat64Nat64SessV4Key{
		Src4:    sess.Dst4,
		Dst4:    sess.Src4,
		SrcPort: sess.DstPort4,
		DstPort: sess.SrcPort4,
		Proto:   sess.Proto,
	}
	var sess4 nat64Nat64SessEntry
	integrationLookup(t, objs.Nat64SessV4, sess4Key, &sess4)
	if sess4.TimeoutNs != sess.TimeoutNs || sess4.Src6 != sess.Src6 {
		t.Fatalf("mirrored v4 session mismatch")
	}

	// Reverse direction: IPv4 UDP -> IPv6 UDP.
	revUDP := testBuildUDP4(remote4, pool4, remotePort, wire16FromBPF(bib6.Port4), payload, true)
	revIP := testBuildIPv4(remote4, pool4, ipProtoUDP, 58, 0x4000, revUDP)
	ret, out, err = objs.XdpNat64.Test(testMakeFrame(etherTypeIPv4, revIP))
	if err != nil {
		t.Fatalf("XdpNat64.Test IPv4->IPv6: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("IPv4->IPv6 verdict = %d, want XDP_TX(%d)", ret, testXDPTX)
	}
	revSrc6 := testEmbed(t, prefix, plen, remote4)
	l3 = integrationCheckEth(t, out,
		integrationMAC(t, cfg.V6SrcMAC), integrationMAC(t, cfg.V6DstMAC), etherTypeIPv6)
	revL4 := integrationCheckIPv6(t, l3, revSrc6, client6, ipProtoUDP, 57, len(revUDP))
	if got := binary.BigEndian.Uint16(revL4[0:2]); got != remotePort {
		t.Fatalf("reverse UDP src port = %d, want %d", got, remotePort)
	}
	if got := binary.BigEndian.Uint16(revL4[2:4]); got != clientPort {
		t.Fatalf("reverse UDP dst port = %d, want %d", got, clientPort)
	}
	if got := binary.BigEndian.Uint16(revL4[4:6]); got != uint16(len(revUDP)) {
		t.Fatalf("reverse UDP length = %d, want %d", got, len(revUDP))
	}
	if got := binary.BigEndian.Uint16(revL4[6:8]); got == 0 {
		t.Fatalf("reverse UDP checksum is zero")
	}
	if !testChecksumValidV6Pseudo(revSrc6, client6, ipProtoUDP, revL4) {
		t.Fatalf("invalid reverse IPv6 UDP checksum")
	}
	if !bytes.Equal(revL4[8:], payload) {
		t.Fatalf("reverse UDP payload mismatch")
	}
}

func TestXDPNAT64_TCP_StateMachine(t *testing.T) {
	cfg := integrationConfig()
	objs := integrationLoad(t, cfg)
	prefix, plen := testParsePrefix(t, cfg.Prefix)

	client6 := mustAddr6(t, "2001:db8::200")
	pool4 := [4]byte{192, 0, 2, 1}
	remote4 := [4]byte{198, 51, 100, 20}
	remote6 := testEmbed(t, prefix, plen, remote4)
	const clientPort uint16 = 41000
	const remotePort uint16 = 80

	sess6Key := nat64Nat64SessV6Key{
		Src6:    client6,
		Dst6:    remote6,
		SrcPort: wire16ToBPF(clientPort),
		DstPort: wire16ToBPF(remotePort),
		Proto:   ipProtoTCP,
	}

	// 1. IPv6 SYN -> V6_INIT, timeout 6s.
	syn6 := testBuildTCP6(client6, remote6, clientPort, remotePort, 0x02, 1000, 0, nil)
	ip6 := testBuildIPv6(client6, remote6, ipProtoTCP, 64, syn6)
	ret, out, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ip6))
	if err != nil {
		t.Fatalf("XdpNat64.Test IPv6 SYN: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("IPv6 SYN verdict = %d, want XDP_TX", ret)
	}
	l3 := integrationCheckEth(t, out,
		integrationMAC(t, cfg.V4SrcMAC), integrationMAC(t, cfg.V4DstMAC), etherTypeIPv4)
	l4 := integrationCheckIPv4(t, l3, pool4, remote4, ipProtoTCP, 63, 40, true)
	if got := binary.BigEndian.Uint16(l4[0:2]); got != clientPort {
		t.Fatalf("SYN IPv4 src port = %d, want %d", got, clientPort)
	}
	if got := binary.BigEndian.Uint16(l4[2:4]); got != remotePort {
		t.Fatalf("SYN IPv4 dst port = %d, want %d", got, remotePort)
	}
	if l4[13]&0x02 == 0 {
		t.Fatalf("SYN flag not preserved in IPv4 output: flags=0x%02x", l4[13])
	}
	if !testChecksumValidV4Pseudo(pool4, remote4, ipProtoTCP, l4) {
		t.Fatalf("invalid SYN IPv4 TCP checksum")
	}

	var bib nat64Nat64BibEntry
	bib6Key := nat64Nat64BibV6Key{
		Addr6: client6,
		Port:  wire16ToBPF(clientPort),
		Proto: ipProtoTCP,
	}
	integrationLookup(t, objs.Nat64BibV6, bib6Key, &bib)
	if wire16FromBPF(bib.Port4) != clientPort {
		t.Fatalf("TCP BIB Port4 = %d, want %d", wire16FromBPF(bib.Port4), clientPort)
	}
	integrationCheckSessionState(t, objs, sess6Key, testTCPV6Init, testTCPInitTimeoutNs)

	// 2. IPv4 SYN-ACK -> ESTABLISHED, timeout 7200s.
	synack4 := testBuildTCP4(remote4, pool4, remotePort, wire16FromBPF(bib.Port4), 0x12, 2000, 1001, nil)
	ip4 := testBuildIPv4(remote4, pool4, ipProtoTCP, 64, 0x4000, synack4)
	ret, out, err = objs.XdpNat64.Test(testMakeFrame(etherTypeIPv4, ip4))
	if err != nil {
		t.Fatalf("XdpNat64.Test IPv4 SYN-ACK: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("IPv4 SYN-ACK verdict = %d, want XDP_TX", ret)
	}
	l3 = integrationCheckEth(t, out,
		integrationMAC(t, cfg.V6SrcMAC), integrationMAC(t, cfg.V6DstMAC), etherTypeIPv6)
	l4 = integrationCheckIPv6(t, l3, remote6, client6, ipProtoTCP, 63, 20)
	if got := binary.BigEndian.Uint16(l4[0:2]); got != remotePort {
		t.Fatalf("SYN-ACK IPv6 src port = %d, want %d", got, remotePort)
	}
	if got := binary.BigEndian.Uint16(l4[2:4]); got != clientPort {
		t.Fatalf("SYN-ACK IPv6 dst port = %d, want %d", got, clientPort)
	}
	if l4[13]&0x12 != 0x12 {
		t.Fatalf("SYN-ACK flags not preserved: flags=0x%02x", l4[13])
	}
	if !testChecksumValidV6Pseudo(remote6, client6, ipProtoTCP, l4) {
		t.Fatalf("invalid SYN-ACK IPv6 TCP checksum")
	}
	integrationCheckSessionState(t, objs, sess6Key, testTCPEstablished, testTCPEstTimeoutNs)

	// 3. IPv6 FIN -> V6_FIN_RCV, timeout 240s.
	fin6 := testBuildTCP6(client6, remote6, clientPort, remotePort, 0x11, 1001, 2001, nil)
	ip6 = testBuildIPv6(client6, remote6, ipProtoTCP, 64, fin6)
	ret, out, err = objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ip6))
	if err != nil {
		t.Fatalf("XdpNat64.Test IPv6 FIN: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("IPv6 FIN verdict = %d, want XDP_TX", ret)
	}
	l3 = integrationCheckEth(t, out,
		integrationMAC(t, cfg.V4SrcMAC), integrationMAC(t, cfg.V4DstMAC), etherTypeIPv4)
	l4 = integrationCheckIPv4(t, l3, pool4, remote4, ipProtoTCP, 63, 40, true)
	if l4[13]&0x01 == 0 {
		t.Fatalf("FIN flag not preserved in IPv4 output: flags=0x%02x", l4[13])
	}
	integrationCheckSessionState(t, objs, sess6Key, testTCPV6FinRcv, testTCPTransTimeoutNs)

	// 4. IPv4 FIN -> V6_FIN_V4_FIN_RCV, timeout 240s.
	fin4 := testBuildTCP4(remote4, pool4, remotePort, wire16FromBPF(bib.Port4), 0x11, 2001, 1002, nil)
	ip4 = testBuildIPv4(remote4, pool4, ipProtoTCP, 64, 0x4000, fin4)
	ret, out, err = objs.XdpNat64.Test(testMakeFrame(etherTypeIPv4, ip4))
	if err != nil {
		t.Fatalf("XdpNat64.Test IPv4 FIN: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("IPv4 FIN verdict = %d, want XDP_TX", ret)
	}
	l3 = integrationCheckEth(t, out,
		integrationMAC(t, cfg.V6SrcMAC), integrationMAC(t, cfg.V6DstMAC), etherTypeIPv6)
	l4 = integrationCheckIPv6(t, l3, remote6, client6, ipProtoTCP, 63, 20)
	if l4[13]&0x01 == 0 {
		t.Fatalf("FIN flag not preserved in IPv6 output: flags=0x%02x", l4[13])
	}
	integrationCheckSessionState(t, objs, sess6Key, testTCPV6FinV4FinRcv, testTCPTransTimeoutNs)
}

func TestXDPNAT64_ICMP_Echo(t *testing.T) {
	cfg := integrationConfig()
	objs := integrationLoad(t, cfg)
	prefix, plen := testParsePrefix(t, cfg.Prefix)

	client6 := mustAddr6(t, "2001:db8::300")
	pool4 := [4]byte{192, 0, 2, 1}
	remote4 := [4]byte{198, 51, 100, 30}
	remote6 := testEmbed(t, prefix, plen, remote4)
	payload := []byte("ping")
	const origID uint16 = 0x0001
	const seq uint16 = 7

	icmp6 := testBuildICMPv6(client6, remote6, 128, origID, seq, payload)
	ip6 := testBuildIPv6(client6, remote6, ipProtoICMPv6, 64, icmp6)
	ret, out, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ip6))
	if err != nil {
		t.Fatalf("XdpNat64.Test ICMPv6 Echo Request: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("ICMPv6 Echo Request verdict = %d, want XDP_TX", ret)
	}
	l3 := integrationCheckEth(t, out,
		integrationMAC(t, cfg.V4SrcMAC), integrationMAC(t, cfg.V4DstMAC), etherTypeIPv4)
	l4 := integrationCheckIPv4(t, l3, pool4, remote4, ipProtoICMP, 63, 20+len(icmp6), true)
	if l4[0] != 8 || l4[1] != 0 {
		t.Fatalf("ICMPv4 Echo Request type/code = %d/%d, want 8/0", l4[0], l4[1])
	}
	if !testChecksumValid(l4) {
		t.Fatalf("invalid ICMPv4 Echo Request checksum")
	}
	if got := binary.BigEndian.Uint16(l4[6:8]); got != seq {
		t.Fatalf("ICMPv4 Echo Request seq = %d, want %d", got, seq)
	}
	if !bytes.Equal(l4[8:], payload) {
		t.Fatalf("ICMPv4 Echo Request payload mismatch")
	}

	var bib nat64Nat64BibEntry
	bib6Key := nat64Nat64BibV6Key{
		Addr6: client6,
		Port:  wire16ToBPF(origID),
		Proto: ipProtoICMPv6,
	}
	integrationLookup(t, objs.Nat64BibV6, bib6Key, &bib)
	if bib.Port6 != wire16ToBPF(origID) {
		t.Fatalf("ICMP BIB Port6 = 0x%04x, want 0x%04x", bib.Port6, wire16ToBPF(origID))
	}
	if bib.Addr4 != addr4ToBPF(pool4) || bib.Proto != ipProtoICMPv6 {
		t.Fatalf("ICMP BIB entry mismatch: %+v", bib)
	}
	mappedID := wire16FromBPF(bib.Port4)
	if mappedID == origID {
		t.Fatalf("ICMP identifier was not translated: %d", mappedID)
	}
	if mappedID < cfg.PortMin {
		t.Fatalf("translated ICMP identifier %d < port_min %d", mappedID, cfg.PortMin)
	}
	if got := binary.BigEndian.Uint16(l4[4:6]); got != mappedID {
		t.Fatalf("ICMPv4 identifier = %d, want mapped ID %d", got, mappedID)
	}

	// ICMPv4 Echo Reply -> ICMPv6 Echo Reply with original identifier.
	reply4 := testBuildICMPv4(0, mappedID, seq, payload)
	ip4 := testBuildIPv4(remote4, pool4, ipProtoICMP, 64, 0x4000, reply4)
	ret, out, err = objs.XdpNat64.Test(testMakeFrame(etherTypeIPv4, ip4))
	if err != nil {
		t.Fatalf("XdpNat64.Test ICMPv4 Echo Reply: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("ICMPv4 Echo Reply verdict = %d, want XDP_TX", ret)
	}
	l3 = integrationCheckEth(t, out,
		integrationMAC(t, cfg.V6SrcMAC), integrationMAC(t, cfg.V6DstMAC), etherTypeIPv6)
	l4 = integrationCheckIPv6(t, l3, remote6, client6, ipProtoICMPv6, 63, len(icmp6))
	if l4[0] != 129 || l4[1] != 0 {
		t.Fatalf("ICMPv6 Echo Reply type/code = %d/%d, want 129/0", l4[0], l4[1])
	}
	if got := binary.BigEndian.Uint16(l4[4:6]); got != origID {
		t.Fatalf("ICMPv6 Echo Reply identifier = %d, want original %d", got, origID)
	}
	if got := binary.BigEndian.Uint16(l4[6:8]); got != seq {
		t.Fatalf("ICMPv6 Echo Reply seq = %d, want %d", got, seq)
	}
	if !bytes.Equal(l4[8:], payload) {
		t.Fatalf("ICMPv6 Echo Reply payload mismatch")
	}
	if got := binary.BigEndian.Uint16(l4[2:4]); got == 0 {
		t.Fatalf("ICMPv6 Echo Reply checksum is zero")
	}
	if !testChecksumValidV6Pseudo(remote6, client6, ipProtoICMPv6, l4) {
		t.Fatalf("invalid ICMPv6 Echo Reply checksum")
	}
}

func TestXDPNAT64_VLAN_Preservation(t *testing.T) {
	cfg := integrationConfig()
	objs := integrationLoad(t, cfg)
	prefix, plen := testParsePrefix(t, cfg.Prefix)

	client6 := mustAddr6(t, "2001:db8::400")
	pool4 := [4]byte{192, 0, 2, 1}
	remote4 := [4]byte{198, 51, 100, 40}
	remote6 := testEmbed(t, prefix, plen, remote4)
	payload := []byte("vlan-preserved")
	const clientPort uint16 = 42000
	const remotePort uint16 = 53
	const tci uint16 = 0x2064 // PCP=1, VID=100

	udp6 := testBuildUDP6(client6, remote6, clientPort, remotePort, payload)
	ip6 := testBuildIPv6(client6, remote6, ipProtoUDP, 64, udp6)
	inFrame := integrationMakeVLANFrame(testEthDst, testEthSrc, tci, etherTypeIPv6, ip6)
	ret, out, err := objs.XdpNat64.Test(inFrame)
	if err != nil {
		t.Fatalf("XdpNat64.Test VLAN IPv6->IPv4: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("VLAN IPv6->IPv4 verdict = %d, want XDP_TX", ret)
	}
	if len(out) < 18+20+len(udp6) {
		t.Fatalf("VLAN output frame too short: %d", len(out))
	}
	v4Dst := integrationMAC(t, cfg.V4DstMAC)
	v4Src := integrationMAC(t, cfg.V4SrcMAC)
	if !bytes.Equal(out[0:6], v4Dst[:]) || !bytes.Equal(out[6:12], v4Src[:]) {
		t.Fatalf("VLAN output MACs = %x/%x, want %x/%x", out[0:6], out[6:12], v4Dst, v4Src)
	}
	if got := binary.BigEndian.Uint16(out[12:14]); got != etherTypeVLAN {
		t.Fatalf("VLAN output outer ethertype = 0x%04x, want 0x8100", got)
	}
	if got := binary.BigEndian.Uint16(out[14:16]); got != tci {
		t.Fatalf("VLAN TCI = 0x%04x, want 0x%04x", got, tci)
	}
	if got := binary.BigEndian.Uint16(out[16:18]); got != etherTypeIPv4 {
		t.Fatalf("VLAN encapsulated ethertype = 0x%04x, want IPv4", got)
	}
	l4 := integrationCheckIPv4(t, out[18:], pool4, remote4, ipProtoUDP, 63, 20+len(udp6), true)
	if got := binary.BigEndian.Uint16(l4[0:2]); got != clientPort {
		t.Fatalf("VLAN forward UDP src port = %d, want %d", got, clientPort)
	}
	if got := binary.BigEndian.Uint16(l4[2:4]); got != remotePort {
		t.Fatalf("VLAN forward UDP dst port = %d, want %d", got, remotePort)
	}
	if !testChecksumValidV4Pseudo(pool4, remote4, ipProtoUDP, l4) {
		t.Fatalf("invalid VLAN forward IPv4 UDP checksum")
	}
	if !bytes.Equal(l4[8:], payload) {
		t.Fatalf("VLAN forward payload mismatch")
	}

	revUDP := testBuildUDP4(remote4, pool4, remotePort, clientPort, payload, true)
	revIP := testBuildIPv4(remote4, pool4, ipProtoUDP, 58, 0x4000, revUDP)
	inFrame = integrationMakeVLANFrame(testEthDst, testEthSrc, tci, etherTypeIPv4, revIP)
	ret, out, err = objs.XdpNat64.Test(inFrame)
	if err != nil {
		t.Fatalf("XdpNat64.Test VLAN IPv4->IPv6: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("VLAN IPv4->IPv6 verdict = %d, want XDP_TX", ret)
	}
	if len(out) < 18+40+len(revUDP) {
		t.Fatalf("VLAN reverse output frame too short: %d", len(out))
	}
	v6Dst := integrationMAC(t, cfg.V6DstMAC)
	v6Src := integrationMAC(t, cfg.V6SrcMAC)
	if !bytes.Equal(out[0:6], v6Dst[:]) || !bytes.Equal(out[6:12], v6Src[:]) {
		t.Fatalf("VLAN reverse MACs = %x/%x, want %x/%x", out[0:6], out[6:12], v6Dst, v6Src)
	}
	if got := binary.BigEndian.Uint16(out[12:14]); got != etherTypeVLAN {
		t.Fatalf("VLAN reverse outer ethertype = 0x%04x, want 0x8100", got)
	}
	if got := binary.BigEndian.Uint16(out[14:16]); got != tci {
		t.Fatalf("VLAN reverse TCI = 0x%04x, want 0x%04x", got, tci)
	}
	if got := binary.BigEndian.Uint16(out[16:18]); got != etherTypeIPv6 {
		t.Fatalf("VLAN reverse encapsulated ethertype = 0x%04x, want IPv6", got)
	}
	revL4 := integrationCheckIPv6(t, out[18:], remote6, client6, ipProtoUDP, 57, len(revUDP))
	if got := binary.BigEndian.Uint16(revL4[0:2]); got != remotePort {
		t.Fatalf("VLAN reverse UDP src port = %d, want %d", got, remotePort)
	}
	if got := binary.BigEndian.Uint16(revL4[2:4]); got != clientPort {
		t.Fatalf("VLAN reverse UDP dst port = %d, want %d", got, clientPort)
	}
	if !testChecksumValidV6Pseudo(remote6, client6, ipProtoUDP, revL4) {
		t.Fatalf("invalid VLAN reverse IPv6 UDP checksum")
	}
	if !bytes.Equal(revL4[8:], payload) {
		t.Fatalf("VLAN reverse payload mismatch")
	}
}

func TestXDPNAT64_TTL_And_MTU_Errors(t *testing.T) {
	cfg := integrationConfig()
	cfg.IPv4MTU = 1400
	cfg.IPv6MTU = 1500
	objs := integrationLoad(t, cfg)
	prefix, plen := testParsePrefix(t, cfg.Prefix)

	client6 := mustAddr6(t, "2001:db8::600")
	remote4 := [4]byte{198, 51, 100, 60}
	remote6 := testEmbed(t, prefix, plen, remote4)

	t.Run("hop limit 1 emits ICMPv6 Time Exceeded", func(t *testing.T) {
		udp6 := testBuildUDP6(client6, remote6, 44000, 53, []byte("ttl"))
		ip6 := testBuildIPv6(client6, remote6, ipProtoUDP, 1, udp6)
		ret, out, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ip6))
		if err != nil {
			t.Fatalf("XdpNat64.Test TTL: %v", err)
		}
		if ret != testXDPTX {
			t.Fatalf("TTL error verdict = %d, want XDP_TX", ret)
		}
		if wantLen := 14 + 40 + 8; len(out) != wantLen {
			t.Fatalf("TTL error frame length = %d, want %d", len(out), wantLen)
		}
		if !bytes.Equal(out[0:6], testEthSrc[:]) || !bytes.Equal(out[6:12], testEthDst[:]) {
			t.Fatalf("TTL error Ethernet MACs = %x/%x, want swapped input MACs", out[0:6], out[6:12])
		}
		if got := binary.BigEndian.Uint16(out[12:14]); got != etherTypeIPv6 {
			t.Fatalf("TTL error ethertype = 0x%04x, want IPv6", got)
		}
		msg := integrationCheckIPv6(t, out[14:], remote6, client6, ipProtoICMPv6, 64, 8)
		if msg[0] != 3 || msg[1] != 0 {
			t.Fatalf("ICMPv6 Time Exceeded type/code = %d/%d, want 3/0", msg[0], msg[1])
		}
		if !testChecksumValidV6Pseudo(remote6, client6, ipProtoICMPv6, msg) {
			t.Fatalf("invalid ICMPv6 Time Exceeded checksum")
		}
	})

	t.Run("oversized packet emits ICMPv6 Packet Too Big", func(t *testing.T) {
		payload := make([]byte, cfg.IPv4MTU-8) // UDP len = IPv4MTU; IPv4 total = MTU+20.
		for i := range payload {
			payload[i] = byte(i)
		}
		udp6 := testBuildUDP6(client6, remote6, 44001, 53, payload)
		ip6 := testBuildIPv6(client6, remote6, ipProtoUDP, 64, udp6)
		ret, out, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ip6))
		if err != nil {
			t.Fatalf("XdpNat64.Test MTU: %v", err)
		}
		if ret != testXDPTX {
			t.Fatalf("MTU error verdict = %d, want XDP_TX", ret)
		}
		if wantLen := 14 + 40 + 8; len(out) != wantLen {
			t.Fatalf("MTU error frame length = %d, want %d", len(out), wantLen)
		}
		if got := binary.BigEndian.Uint16(out[12:14]); got != etherTypeIPv6 {
			t.Fatalf("MTU error ethertype = 0x%04x, want IPv6", got)
		}
		msg := integrationCheckIPv6(t, out[14:], remote6, client6, ipProtoICMPv6, 64, 8)
		if msg[0] != 2 || msg[1] != 0 {
			t.Fatalf("ICMPv6 Packet Too Big type/code = %d/%d, want 2/0", msg[0], msg[1])
		}
		wantMTU := uint32(cfg.IPv4MTU) + 20
		if got := binary.BigEndian.Uint32(msg[4:8]); got != wantMTU {
			t.Fatalf("Packet Too Big MTU = %d, want %d", got, wantMTU)
		}
		if !testChecksumValidV6Pseudo(remote6, client6, ipProtoICMPv6, msg) {
			t.Fatalf("invalid ICMPv6 Packet Too Big checksum")
		}
	})
}

func TestXDPNAT64_Hairpinning(t *testing.T) {
	cfg := integrationConfig()
	cfg.Hairpin = true
	objs := integrationLoad(t, cfg)
	prefix, plen := testParsePrefix(t, cfg.Prefix)

	clientA := mustAddr6(t, "2001:db8::a")
	clientB := mustAddr6(t, "2001:db8::b")
	pool4 := [4]byte{192, 0, 2, 1}
	remote4 := [4]byte{198, 51, 100, 2}
	remote6 := testEmbed(t, prefix, plen, remote4)
	pool6 := testEmbed(t, prefix, plen, pool4)

	// Register client B with a source port below port_min so the external
	// port differs from B's original source port.
	const portB6 uint16 = 500
	udpB := testBuildUDP6(clientB, remote6, portB6, 53, []byte("from-b"))
	ipB := testBuildIPv6(clientB, remote6, ipProtoUDP, 64, udpB)
	ret, _, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ipB))
	if err != nil {
		t.Fatalf("XdpNat64.Test B registration: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("B registration verdict = %d, want XDP_TX", ret)
	}
	var bibB nat64Nat64BibEntry
	bibBKey := nat64Nat64BibV6Key{
		Addr6: clientB,
		Port:  wire16ToBPF(portB6),
		Proto: ipProtoUDP,
	}
	integrationLookup(t, objs.Nat64BibV6, bibBKey, &bibB)
	if bibB.Addr4 != addr4ToBPF(pool4) {
		t.Fatalf("B BIB Addr4 = %x, want pool %x", addr4FromBPF(bibB.Addr4), pool4)
	}
	portB4 := wire16FromBPF(bibB.Port4)
	if portB4 == portB6 || portB4 < cfg.PortMin {
		t.Fatalf("B external port = %d, want translated port >= %d", portB4, cfg.PortMin)
	}

	// Client A sends to prefix::poolAddr at B's external port.
	const portA uint16 = 40000
	hairpinPayload := []byte("hairpin")
	udpA := testBuildUDP6(clientA, pool6, portA, portB4, hairpinPayload)
	ipA := testBuildIPv6(clientA, pool6, ipProtoUDP, 64, udpA)
	ret, out, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ipA))
	if err != nil {
		t.Fatalf("XdpNat64.Test hairpin: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("hairpin verdict = %d, want XDP_TX", ret)
	}
	l3 := integrationCheckEth(t, out,
		integrationMAC(t, cfg.V6SrcMAC), integrationMAC(t, cfg.V6DstMAC), etherTypeIPv6)
	l4 := integrationCheckIPv6(t, l3, pool6, clientB, ipProtoUDP, 63, len(udpA))
	if got := binary.BigEndian.Uint16(l4[0:2]); got != portA {
		t.Fatalf("hairpin UDP src port = %d, want %d", got, portA)
	}
	if got := binary.BigEndian.Uint16(l4[2:4]); got != portB6 {
		t.Fatalf("hairpin UDP dst port = %d, want B original port %d", got, portB6)
	}
	if got := binary.BigEndian.Uint16(l4[6:8]); got == 0 {
		t.Fatalf("hairpin UDP checksum is zero")
	}
	if !testChecksumValidV6Pseudo(pool6, clientB, ipProtoUDP, l4) {
		t.Fatalf("invalid hairpin IPv6 UDP checksum")
	}
	if !bytes.Equal(l4[8:], hairpinPayload) {
		t.Fatalf("hairpin payload mismatch")
	}

	var bibA nat64Nat64BibEntry
	bibAKey := nat64Nat64BibV6Key{
		Addr6: clientA,
		Port:  wire16ToBPF(portA),
		Proto: ipProtoUDP,
	}
	integrationLookup(t, objs.Nat64BibV6, bibAKey, &bibA)
	if bibA.Addr4 != addr4ToBPF(pool4) || wire16FromBPF(bibA.Port4) != portA {
		t.Fatalf("A BIB mismatch: %+v", bibA)
	}
}

func TestXDPNAT64_GC(t *testing.T) {
	cfg := integrationConfig()
	cfg.StaticBIB = []StaticBIBConfig{{
		Proto: "tcp",
		Addr6: "2001:db8:1::10",
		Port6: 8080,
		Addr4: "192.0.2.1",
		Port4: 8080,
	}}
	objs := integrationLoad(t, cfg)
	prefix, plen := testParsePrefix(t, cfg.Prefix)

	staticAddr6 := mustAddr6(t, "2001:db8:1::10")
	pool4 := [4]byte{192, 0, 2, 1}
	staticBibKey6 := nat64Nat64BibV6Key{
		Addr6: staticAddr6,
		Port:  wire16ToBPF(8080),
		Proto: ipProtoTCP,
	}
	staticBibKey4 := nat64Nat64BibV4Key{
		Addr4: addr4ToBPF(pool4),
		Port:  wire16ToBPF(8080),
		Proto: ipProtoTCP,
	}
	var staticEntry nat64Nat64BibEntry
	integrationLookup(t, objs.Nat64BibV6, staticBibKey6, &staticEntry)
	if staticEntry.IsStatic != 1 {
		t.Fatalf("static BIB v6 IsStatic = %d, want 1", staticEntry.IsStatic)
	}
	var staticEntry4 nat64Nat64BibEntry
	integrationLookup(t, objs.Nat64BibV4, staticBibKey4, &staticEntry4)
	if staticEntry4.IsStatic != 1 {
		t.Fatalf("static BIB v4 IsStatic = %d, want 1", staticEntry4.IsStatic)
	}

	// Create a dynamic BIB and session via an IPv6 UDP packet.
	client6 := mustAddr6(t, "2001:db8::500")
	remote4 := [4]byte{198, 51, 100, 50}
	remote6 := testEmbed(t, prefix, plen, remote4)
	const clientPort uint16 = 43000
	const remotePort uint16 = 53
	udp6 := testBuildUDP6(client6, remote6, clientPort, remotePort, []byte("gc-me"))
	ip6 := testBuildIPv6(client6, remote6, ipProtoUDP, 64, udp6)
	ret, _, err := objs.XdpNat64.Test(testMakeFrame(etherTypeIPv6, ip6))
	if err != nil {
		t.Fatalf("XdpNat64.Test GC setup packet: %v", err)
	}
	if ret != testXDPTX {
		t.Fatalf("GC setup verdict = %d, want XDP_TX", ret)
	}

	dynBibKey6 := nat64Nat64BibV6Key{
		Addr6: client6,
		Port:  wire16ToBPF(clientPort),
		Proto: ipProtoUDP,
	}
	var dynBib nat64Nat64BibEntry
	integrationLookup(t, objs.Nat64BibV6, dynBibKey6, &dynBib)
	if dynBib.IsStatic != 0 {
		t.Fatalf("dynamic BIB IsStatic = %d, want 0", dynBib.IsStatic)
	}
	dynBibKey4 := nat64Nat64BibV4Key{
		Addr4: dynBib.Addr4,
		Port:  dynBib.Port4,
		Proto: ipProtoUDP,
	}
	var dynBib4 nat64Nat64BibEntry
	integrationLookup(t, objs.Nat64BibV4, dynBibKey4, &dynBib4)

	dynSessKey6 := nat64Nat64SessV6Key{
		Src6:    client6,
		Dst6:    remote6,
		SrcPort: wire16ToBPF(clientPort),
		DstPort: wire16ToBPF(remotePort),
		Proto:   ipProtoUDP,
	}
	var dynSess nat64Nat64SessEntry
	integrationLookup(t, objs.Nat64SessV6, dynSessKey6, &dynSess)
	dynSessKey4 := nat64Nat64SessV4Key{
		Src4:    dynSess.Dst4,
		Dst4:    dynSess.Src4,
		SrcPort: dynSess.DstPort4,
		DstPort: dynSess.SrcPort4,
		Proto:   dynSess.Proto,
	}
	var dynSess4 nat64Nat64SessEntry
	integrationLookup(t, objs.Nat64SessV4, dynSessKey4, &dynSess4)

	nowNs, err := monotonicNowNs()
	if err != nil {
		t.Fatalf("monotonicNowNs: %v", err)
	}
	futureNs := nowNs + uint64(2*time.Hour)
	gc := NewGC(objs)
	expiredSessions, expiredBIBs, err := gc.RunOnce(futureNs)
	if err != nil {
		t.Fatalf("GC.RunOnce: %v", err)
	}
	if expiredSessions != 1 {
		t.Fatalf("expired sessions = %d, want 1", expiredSessions)
	}
	if expiredBIBs != 1 {
		t.Fatalf("expired BIB entries = %d, want 1", expiredBIBs)
	}

	var tmpSess nat64Nat64SessEntry
	if integrationLookupExists(t, objs.Nat64SessV6, dynSessKey6, &tmpSess) {
		t.Fatalf("expired session still present in nat64_sess_v6")
	}
	if integrationLookupExists(t, objs.Nat64SessV4, dynSessKey4, &tmpSess) {
		t.Fatalf("expired session still present in nat64_sess_v4")
	}
	var tmpBib nat64Nat64BibEntry
	if integrationLookupExists(t, objs.Nat64BibV6, dynBibKey6, &tmpBib) {
		t.Fatalf("expired dynamic BIB still present in nat64_bib_v6")
	}
	if integrationLookupExists(t, objs.Nat64BibV4, dynBibKey4, &tmpBib) {
		t.Fatalf("expired dynamic BIB still present in nat64_bib_v4")
	}

	var staticAfter nat64Nat64BibEntry
	integrationLookup(t, objs.Nat64BibV6, staticBibKey6, &staticAfter)
	if staticAfter.IsStatic != 1 {
		t.Fatalf("static BIB v6 after GC IsStatic = %d, want 1", staticAfter.IsStatic)
	}
	var staticAfter4 nat64Nat64BibEntry
	integrationLookup(t, objs.Nat64BibV4, staticBibKey4, &staticAfter4)
	if staticAfter4.IsStatic != 1 {
		t.Fatalf("static BIB v4 after GC IsStatic = %d, want 1", staticAfter4.IsStatic)
	}
}
