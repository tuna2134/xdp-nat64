package nat64

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// Slow-path reasons emitted by the xdp_nat64 BPF program.
const (
	SlowpathReasonICMPError       uint32 = 1
	SlowpathReasonIPFragment      uint32 = 2
	SlowpathReasonUDPZeroChecksum uint32 = 3
	SlowpathReasonIPv6ExtHeader   uint32 = 4
)

// Aliases for callers that use the shorter naming.
const (
	SlowpathICMPError       = SlowpathReasonICMPError
	SlowpathIPFragment      = SlowpathReasonIPFragment
	SlowpathUDPZeroChecksum = SlowpathReasonUDPZeroChecksum
	SlowpathIPv6ExtHeader   = SlowpathReasonIPv6ExtHeader

	ReasonICMPError       = SlowpathReasonICMPError
	ReasonIPFragment      = SlowpathReasonIPFragment
	ReasonUDPZeroChecksum = SlowpathReasonUDPZeroChecksum
	ReasonUDPZeroCsum     = SlowpathReasonUDPZeroChecksum
	ReasonIPv6ExtHeader   = SlowpathReasonIPv6ExtHeader
	SlowpathUDPZeroCsum   = SlowpathReasonUDPZeroChecksum
)

var (
	ErrUnsupportedFragment      = errors.New("nat64 slow path: unsupported IP fragment")
	ErrUnsupportedIPv6ExtHeader = errors.New("nat64 slow path: unsupported IPv6 extension header")
)

const (
	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86dd
	etherTypeVLAN = 0x8100
	ethHeaderLen  = 14
	vlanHeaderLen = 4

	ipProtoICMP   = 1
	ipProtoTCP    = 6
	ipProtoUDP    = 17
	ipProtoICMPv6 = 58
	ethPAll       = 0x0003
)

// SlowPath reads punted packets from nat64_slowpath_rb, translates them in
// userspace and injects the resulting Ethernet frames on the egress interface.
type SlowPath struct {
	BibV6   *ebpf.Map
	BibV4   *ebpf.Map
	RingBuf *ebpf.Map
	Cfg     Config

	EgressV4 int
	EgressV6 int

	mu sync.Mutex
	fd int
}

// NewSlowPath creates a userspace slow-path translator for objs.
func NewSlowPath(objs *Objects, cfg Config) (*SlowPath, error) {
	s := &SlowPath{
		Cfg: cfg,
		fd:  -1,
	}
	if objs != nil && objs.nat64Objects != nil {
		s.BibV6 = objs.Nat64BibV6
		s.BibV4 = objs.Nat64BibV4
		s.RingBuf = objs.Nat64SlowpathRb
	}
	if cfg.V4Interface != "" {
		iface, err := net.InterfaceByName(cfg.V4Interface)
		if err != nil {
			return nil, fmt.Errorf("find v4 interface %q: %w", cfg.V4Interface, err)
		}
		s.EgressV4 = iface.Index
	}
	if cfg.V6Interface != "" {
		iface, err := net.InterfaceByName(cfg.V6Interface)
		if err != nil {
			return nil, fmt.Errorf("find v6 interface %q: %w", cfg.V6Interface, err)
		}
		s.EgressV6 = iface.Index
	}
	return s, nil
}

// Close releases any packet socket held by the translator.
func (s *SlowPath) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd >= 0 {
		err := unix.Close(s.fd)
		s.fd = -1
		return err
	}
	return nil
}

// Run consumes slow-path events until ctx is cancelled.
func (s *SlowPath) Run(ctx context.Context) error {
	if s.RingBuf == nil {
		return errors.New("nat64 slow-path ring buffer map is nil")
	}
	reader, err := ringbuf.NewReader(s.RingBuf)
	if err != nil {
		return fmt.Errorf("open nat64_slowpath_rb: %w", err)
	}
	defer reader.Close()
	defer s.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = reader.Close()
		case <-done:
		}
	}()

	for {
		rec, err := reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read nat64_slowpath_rb: %w", err)
		}
		s.handleRecord(rec.RawSample)
	}
}

func (s *SlowPath) handleRecord(sample []byte) {
	if len(sample) < 16 {
		log.Printf("nat64 slowpath: short ring buffer record (%d bytes)", len(sample))
		return
	}
	reason := binary.NativeEndian.Uint32(sample[0:4])
	pktLen := int(binary.NativeEndian.Uint32(sample[8:12]))
	isV6 := sample[12] != 0
	payload := sample[16:]
	if pktLen <= 0 {
		pktLen = len(payload)
	}
	if pktLen > len(payload) {
		pktLen = len(payload)
	}
	if pktLen == 0 {
		return
	}
	frame := payload[:pktLen]
	translated, err := TranslateSlowPathPacket(frame, reason, isV6, s.Cfg, s.lookupBIBv4, s.lookupBIBv6)
	if err != nil {
		log.Printf("nat64 slowpath: drop reason=%d is_v6=%t: %v", reason, isV6, err)
		return
	}
	egress := s.EgressV4
	if !isV6 {
		egress = s.EgressV6
	}
	if egress <= 0 {
		return
	}
	if err := s.sendFrame(egress, translated); err != nil {
		log.Printf("nat64 slowpath: inject on ifindex %d: %v", egress, err)
	}
}

func (s *SlowPath) sendFrame(ifindex int, frame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd < 0 {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(wire16ToBPF(ethPAll)))
		if err != nil {
			return err
		}
		s.fd = fd
	}
	proto := uint16(etherTypeIPv4)
	if len(frame) >= ethHeaderLen {
		proto = binary.BigEndian.Uint16(frame[12:14])
		if proto == etherTypeVLAN && len(frame) >= ethHeaderLen+vlanHeaderLen {
			proto = binary.BigEndian.Uint16(frame[16:18])
		}
	}
	return unix.Sendto(s.fd, frame, 0, &unix.SockaddrLinklayer{
		Ifindex:  ifindex,
		Protocol: wire16ToBPF(proto),
	})
}

func (s *SlowPath) lookupBIBv4(addr4 [4]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
	return lookupBIBv4Map(s.BibV4, addr4, port, proto)
}

func (s *SlowPath) lookupBIBv6(addr6 [16]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
	return lookupBIBv6Map(s.BibV6, addr6, port, proto)
}

func lookupBIBv4Map(m *ebpf.Map, addr4 [4]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
	var entry nat64Nat64BibEntry
	if m == nil {
		return entry, false
	}
	protos := []uint8{proto}
	if proto == 1 {
		protos = append(protos, 58)
	} else if proto == 58 {
		protos = append(protos, 1)
	}
	for _, p := range protos {
		key := nat64Nat64BibV4Key{Addr4: addr4ToBPF(addr4), Port: wire16ToBPF(port), Proto: p}
		if err := m.Lookup(key, &entry); err == nil {
			return entry, true
		}
	}
	return entry, false
}

func lookupBIBv6Map(m *ebpf.Map, addr6 [16]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
	var entry nat64Nat64BibEntry
	if m == nil {
		return entry, false
	}
	protos := []uint8{proto}
	if proto == 1 {
		protos = append(protos, 58)
	} else if proto == 58 {
		protos = append(protos, 1)
	}
	for _, p := range protos {
		key := nat64Nat64BibV6Key{Addr6: addr6, Port: wire16ToBPF(port), Proto: p}
		if err := m.Lookup(key, &entry); err == nil {
			return entry, true
		}
	}
	return entry, false
}

func lookupBibV4Auto(fn func([4]byte, uint16, uint8) (nat64Nat64BibEntry, bool), addr4 [4]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
	if fn == nil {
		return nat64Nat64BibEntry{}, false
	}
	if e, ok := fn(addr4, port, proto); ok {
		return e, true
	}
	if proto == 1 {
		return fn(addr4, port, 58)
	}
	if proto == 58 {
		return fn(addr4, port, 1)
	}
	return nat64Nat64BibEntry{}, false
}

func lookupBibV6Auto(fn func([16]byte, uint16, uint8) (nat64Nat64BibEntry, bool), addr6 [16]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool) {
	if fn == nil {
		return nat64Nat64BibEntry{}, false
	}
	if e, ok := fn(addr6, port, proto); ok {
		return e, true
	}
	if proto == 1 {
		return fn(addr6, port, 58)
	}
	if proto == 58 {
		return fn(addr6, port, 1)
	}
	return nat64Nat64BibEntry{}, false
}

type ethFrameInfo struct {
	dst       [6]byte
	src       [6]byte
	hasVLAN   bool
	vlanTCI   uint16
	etherType uint16
	l3Offset  int
}

func parseEthernetFrame(frame []byte) (ethFrameInfo, error) {
	var info ethFrameInfo
	if len(frame) < ethHeaderLen {
		return info, fmt.Errorf("short Ethernet frame (%d bytes)", len(frame))
	}
	copy(info.dst[:], frame[0:6])
	copy(info.src[:], frame[6:12])
	info.etherType = binary.BigEndian.Uint16(frame[12:14])
	info.l3Offset = ethHeaderLen
	if info.etherType == etherTypeVLAN {
		if len(frame) < ethHeaderLen+vlanHeaderLen {
			return info, errors.New("short VLAN-tagged Ethernet frame")
		}
		info.hasVLAN = true
		info.vlanTCI = binary.BigEndian.Uint16(frame[14:16])
		info.etherType = binary.BigEndian.Uint16(frame[16:18])
		info.l3Offset = ethHeaderLen + vlanHeaderLen
	}
	return info, nil
}

func configuredMAC(s string, fallback [6]byte) [6]byte {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	m, err := parseMAC(s)
	if err != nil {
		return fallback
	}
	return m
}

func prependEthernet(info ethFrameInfo, etherType uint16, cfg Config, outV6 bool, payload []byte) []byte {
	var src, dst [6]byte
	if outV6 {
		src = configuredMAC(cfg.V6SrcMAC, info.dst)
		dst = configuredMAC(cfg.V6DstMAC, info.src)
	} else {
		src = configuredMAC(cfg.V4SrcMAC, info.dst)
		dst = configuredMAC(cfg.V4DstMAC, info.src)
	}
	hdrLen := ethHeaderLen
	if info.hasVLAN {
		hdrLen += vlanHeaderLen
	}
	out := make([]byte, hdrLen+len(payload))
	copy(out[0:6], dst[:])
	copy(out[6:12], src[:])
	off := 12
	if info.hasVLAN {
		binary.BigEndian.PutUint16(out[off:off+2], etherTypeVLAN)
		off += 2
		binary.BigEndian.PutUint16(out[off:off+2], info.vlanTCI)
		off += 2
	}
	binary.BigEndian.PutUint16(out[off:off+2], etherType)
	copy(out[hdrLen:], payload)
	return out
}

type ipv4Header struct {
	ihl      int
	totalLen int
	tos      uint8
	ttl      uint8
	proto    uint8
	src      [4]byte
	dst      [4]byte
}

func parseIPv4Header(b []byte) (ipv4Header, error) {
	var h ipv4Header
	if len(b) < 20 {
		return h, fmt.Errorf("short IPv4 header (%d bytes)", len(b))
	}
	if b[0]>>4 != 4 {
		return h, fmt.Errorf("unexpected IP version %d", b[0]>>4)
	}
	h.ihl = int(b[0]&0x0f) * 4
	if h.ihl < 20 {
		return h, fmt.Errorf("invalid IPv4 IHL %d", h.ihl)
	}
	if len(b) < h.ihl {
		return h, fmt.Errorf("truncated IPv4 header (%d < %d)", len(b), h.ihl)
	}
	h.totalLen = int(binary.BigEndian.Uint16(b[2:4]))
	if h.totalLen < h.ihl {
		return h, fmt.Errorf("invalid IPv4 total length %d", h.totalLen)
	}
	h.tos = b[1]
	h.ttl = b[8]
	h.proto = b[9]
	copy(h.src[:], b[12:16])
	copy(h.dst[:], b[16:20])
	return h, nil
}

type ipv6Header struct {
	payloadLen int
	hop        uint8
	next       uint8
	tc         uint8
	src        [16]byte
	dst        [16]byte
}

func parseIPv6Header(b []byte) (ipv6Header, error) {
	var h ipv6Header
	if len(b) < 40 {
		return h, fmt.Errorf("short IPv6 header (%d bytes)", len(b))
	}
	if b[0]>>4 != 6 {
		return h, fmt.Errorf("unexpected IP version %d", b[0]>>4)
	}
	h.payloadLen = int(binary.BigEndian.Uint16(b[4:6]))
	h.next = b[6]
	h.hop = b[7]
	h.tc = ((b[0] & 0x0f) << 4) | (b[1] >> 4)
	copy(h.src[:], b[8:24])
	copy(h.dst[:], b[24:40])
	return h, nil
}

func writeIPv6Header(dst []byte, tc uint8, payloadLen int, next uint8, hop uint8, src, dstAddr [16]byte) {
	binary.BigEndian.PutUint32(dst[0:4], 0x60000000|uint32(tc)<<20)
	binary.BigEndian.PutUint16(dst[4:6], uint16(payloadLen))
	dst[6] = next
	dst[7] = hop
	copy(dst[8:24], src[:])
	copy(dst[24:40], dstAddr[:])
}

func ipv4DFFlags(totalLen int) uint16 {
	if totalLen > 1260 {
		return 0x4000
	}
	return 0
}

func writeIPv4Header(dst []byte, tos uint8, totalLen int, id uint16, flagsFrag uint16, ttl uint8, proto uint8, src, dstAddr [4]byte) {
	dst[0] = 0x45
	dst[1] = tos
	binary.BigEndian.PutUint16(dst[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(dst[4:6], id)
	binary.BigEndian.PutUint16(dst[6:8], flagsFrag)
	dst[8] = ttl
	dst[9] = proto
	binary.BigEndian.PutUint16(dst[10:12], 0)
	copy(dst[12:16], src[:])
	copy(dst[16:20], dstAddr[:])
	binary.BigEndian.PutUint16(dst[10:12], internetChecksum(dst[:20]))
}

func sumBytes(sum uint32, b []byte) uint32 {
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func foldChecksum(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func internetChecksum(b []byte) uint16 {
	return foldChecksum(sumBytes(0, b))
}

func checksumIPv6Pseudo(src, dst [16]byte, next uint8, data []byte) uint16 {
	var ph [40]byte
	copy(ph[0:16], src[:])
	copy(ph[16:32], dst[:])
	binary.BigEndian.PutUint32(ph[32:36], uint32(len(data)))
	// ph[36:39] are zero
	ph[39] = next
	sum := sumBytes(0, ph[:])
	sum = sumBytes(sum, data)
	return foldChecksum(sum)
}

func icmpv4Checksum(data []byte) uint16 {
	return internetChecksum(data)
}

func addrMatchesPrefix(addr6, prefix [16]byte, plen uint8) bool {
	n := int(plen) / 8
	if n > len(addr6) {
		return false
	}
	for i := 0; i < n; i++ {
		if addr6[i] != prefix[i] {
			return false
		}
	}
	if plen != 96 && addr6[8] != 0 {
		return false
	}
	return true
}

func extractIfPrefix(addr6, prefix [16]byte, plen uint8) ([4]byte, bool) {
	var out [4]byte
	if !addrMatchesPrefix(addr6, prefix, plen) {
		return out, false
	}
	v4, err := ExtractIPv4(addr6, plen)
	if err != nil {
		return out, false
	}
	return v4, true
}

func embedV4(prefix [16]byte, plen uint8, v4 [4]byte) ([16]byte, error) {
	return EmbedIPv4(prefix, plen, v4)
}

func mapPtr4to6(p uint8) (uint8, bool) {
	switch {
	case p == 0:
		return 0, true
	case p == 1:
		return 1, true
	case p == 2 || p == 3:
		return 4, true
	case p >= 8 && p <= 9:
		if p == 8 {
			return 7, true
		}
		return 6, true
	case p >= 12 && p <= 15:
		return 8 + (p - 12), true
	case p >= 16 && p <= 19:
		return 24 + (p - 16), true
	default:
		return 0, false
	}
}

func mapPtr6to4(p uint32) (uint8, bool) {
	if p > 255 {
		return 0, false
	}
	q := uint8(p)
	switch {
	case q == 0:
		return 0, true
	case q == 1:
		return 1, true
	case q >= 4 && q <= 5:
		return 2 + (q - 4), true
	case q == 6:
		return 9, true
	case q == 7:
		return 8, true
	case q >= 8 && q <= 23:
		return 12 + (q - 8), true
	case q >= 24 && q <= 39:
		return 16 + (q - 24), true
	default:
		return 0, false
	}
}

func translateICMPv4ErrorTypeCode(icmpType, code uint8, rest [4]byte) (uint8, uint8, [4]byte, error) {
	var newRest [4]byte
	switch icmpType {
	case 3:
		switch code {
		case 0, 1, 5, 6, 7, 8, 11, 12:
			return 1, 0, newRest, nil
		case 2:
			newRest[0], newRest[1], newRest[2] = 0, 0, 0
			newRest[3] = 6
			return 4, 1, newRest, nil
		case 3:
			return 1, 4, newRest, nil
		case 4:
			mtu4 := binary.BigEndian.Uint16(rest[2:4])
			mtu6 := int(mtu4) + 20
			if mtu6 < 1280 {
				mtu6 = 1280
			}
			binary.BigEndian.PutUint32(newRest[:], uint32(mtu6))
			return 2, 0, newRest, nil
		case 9, 10, 13, 15:
			return 1, 1, newRest, nil
		default:
			return 0, 0, newRest, fmt.Errorf("unsupported ICMPv4 destination unreachable code %d", code)
		}
	case 11:
		return 3, code, newRest, nil
	case 12:
		if code != 0 && code != 2 {
			return 0, 0, newRest, fmt.Errorf("unsupported ICMPv4 parameter problem code %d", code)
		}
		ptr, ok := mapPtr4to6(rest[0])
		if !ok {
			return 0, 0, newRest, fmt.Errorf("unmappable ICMPv4 parameter problem pointer %d", rest[0])
		}
		binary.BigEndian.PutUint32(newRest[:], uint32(ptr))
		return 4, 0, newRest, nil
	default:
		return 0, 0, newRest, fmt.Errorf("unsupported ICMPv4 error type %d", icmpType)
	}
}

func translateICMPv6ErrorTypeCode(icmpType, code uint8, rest [4]byte) (uint8, uint8, [4]byte, error) {
	var newRest [4]byte
	switch icmpType {
	case 1:
		switch code {
		case 0, 2, 3:
			return 3, 1, newRest, nil
		case 1:
			return 3, 10, newRest, nil
		case 4:
			return 3, 3, newRest, nil
		default:
			return 0, 0, newRest, fmt.Errorf("unsupported ICMPv6 destination unreachable code %d", code)
		}
	case 2:
		mtu6 := binary.BigEndian.Uint32(rest[:])
		var mtu4 uint32
		if mtu6 > 20 {
			mtu4 = mtu6 - 20
		}
		if mtu4 > 0xffff {
			mtu4 = 0xffff
		}
		binary.BigEndian.PutUint16(newRest[2:4], uint16(mtu4))
		return 3, 4, newRest, nil
	case 3:
		return 11, code, newRest, nil
	case 4:
		switch code {
		case 0:
			ptr6 := binary.BigEndian.Uint32(rest[:])
			ptr4, ok := mapPtr6to4(ptr6)
			if !ok {
				return 0, 0, newRest, fmt.Errorf("unmappable ICMPv6 parameter problem pointer %d", ptr6)
			}
			newRest[0] = ptr4
			return 12, 0, newRest, nil
		case 1:
			return 3, 2, newRest, nil
		default:
			return 0, 0, newRest, fmt.Errorf("unsupported ICMPv6 parameter problem code %d", code)
		}
	default:
		return 0, 0, newRest, fmt.Errorf("unsupported ICMPv6 error type %d", icmpType)
	}
}

// TranslateSlowPathPacket translates one raw Ethernet frame punted to the
// userspace slow path. reason is one of the SlowpathReason constants and isV6
// indicates whether the packet arrived on the IPv6 side. lookupBIBv4 and
// lookupBIBv6 resolve reverse BIB bindings; they may be nil for tests that do
// not exercise stateful lookup.
func TranslateSlowPathPacket(
	raw []byte,
	reason uint32,
	isV6 bool,
	cfg Config,
	lookupBIBv4 func(addr4 [4]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool),
	lookupBIBv6 func(addr6 [16]byte, port uint16, proto uint8) (nat64Nat64BibEntry, bool),
) ([]byte, error) {
	prefix, prefixLen, err := parsePrefix(cfg.Prefix)
	if err != nil {
		return nil, err
	}
	raw = maybeStripSlowPathHeader(raw, reason, isV6)

	switch reason {
	case SlowpathReasonICMPError:
		eth, err := parseEthernetFrame(raw)
		if err != nil {
			return nil, err
		}
		if isV6 {
			if eth.etherType != etherTypeIPv6 {
				return nil, fmt.Errorf("expected IPv6 frame for ICMPv6 error, got ethertype 0x%04x", eth.etherType)
			}
			return translateICMPv6ErrorToV4(eth, raw, cfg, prefix, prefixLen, lookupBIBv6)
		}
		if eth.etherType != etherTypeIPv4 {
			return nil, fmt.Errorf("expected IPv4 frame for ICMPv4 error, got ethertype 0x%04x", eth.etherType)
		}
		return translateICMPv4ErrorToV6(eth, raw, cfg, prefix, prefixLen, lookupBIBv4)
	case SlowpathReasonUDPZeroChecksum:
		if isV6 {
			return nil, errors.New("nat64 slow path: UDP zero checksum reason on IPv6 input")
		}
		eth, err := parseEthernetFrame(raw)
		if err != nil {
			return nil, err
		}
		if eth.etherType != etherTypeIPv4 {
			return nil, fmt.Errorf("expected IPv4 frame for UDP zero checksum, got ethertype 0x%04x", eth.etherType)
		}
		return translateUDPZeroChecksumV4(eth, raw, cfg, prefix, prefixLen, lookupBIBv4)
	case SlowpathReasonIPFragment:
		return nil, ErrUnsupportedFragment
	case SlowpathReasonIPv6ExtHeader:
		return nil, ErrUnsupportedIPv6ExtHeader
	default:
		return nil, fmt.Errorf("nat64 slow path: unknown reason %d", reason)
	}
}

func maybeStripSlowPathHeader(raw []byte, reason uint32, isV6 bool) []byte {
	if len(raw) < 16+ethHeaderLen {
		return raw
	}
	hdrReason := binary.NativeEndian.Uint32(raw[0:4])
	pktLen := int(binary.NativeEndian.Uint32(raw[8:12]))
	wantV6 := uint8(0)
	if isV6 {
		wantV6 = 1
	}
	if hdrReason != reason || raw[12] != wantV6 || raw[13] != 0 || raw[14] != 0 || raw[15] != 0 {
		return raw
	}
	available := len(raw) - 16
	if pktLen <= 0 {
		return raw
	}
	if pktLen > available {
		pktLen = available
	}
	return raw[16 : 16+pktLen]
}

func translateUDPZeroChecksumV4(
	eth ethFrameInfo,
	raw []byte,
	cfg Config,
	prefix [16]byte,
	prefixLen uint8,
	lookupBIBv4 func([4]byte, uint16, uint8) (nat64Nat64BibEntry, bool),
) ([]byte, error) {
	ipBytes := raw[eth.l3Offset:]
	hdr, err := parseIPv4Header(ipBytes)
	if err != nil {
		return nil, err
	}
	if len(ipBytes) < hdr.totalLen {
		return nil, fmt.Errorf("truncated IPv4 packet (%d < %d)", len(ipBytes), hdr.totalLen)
	}
	if hdr.proto != ipProtoUDP {
		return nil, fmt.Errorf("UDP zero checksum slow path received protocol %d", hdr.proto)
	}
	if hdr.ttl <= 1 {
		return nil, fmt.Errorf("IPv4 TTL %d expired", hdr.ttl)
	}
	udp := ipBytes[hdr.ihl:hdr.totalLen]
	if len(udp) < 8 {
		return nil, errors.New("short UDP header")
	}
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLen < 8 || udpLen > len(udp) {
		return nil, fmt.Errorf("invalid UDP length %d (available %d)", udpLen, len(udp))
	}
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	if lookupBIBv4 == nil {
		return nil, errors.New("UDP zero checksum translation requires BIB lookup")
	}
	bib, ok := lookupBibV4Auto(lookupBIBv4, hdr.dst, dstPort, ipProtoUDP)
	if !ok {
		return nil, fmt.Errorf("no BIB entry for %v:%d", hdr.dst, dstPort)
	}
	src6, err := embedV4(prefix, prefixLen, hdr.src)
	if err != nil {
		return nil, err
	}
	dst6 := bib.Addr6
	dstPort6 := wire16FromBPF(bib.Port6)

	udpOut := make([]byte, udpLen)
	copy(udpOut, udp[:udpLen])
	binary.BigEndian.PutUint16(udpOut[0:2], srcPort)
	binary.BigEndian.PutUint16(udpOut[2:4], dstPort6)
	binary.BigEndian.PutUint16(udpOut[6:8], 0)
	csum := checksumIPv6Pseudo(src6, dst6, ipProtoUDP, udpOut)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udpOut[6:8], csum)

	tc := uint8(0)
	if cfg.CopyDSCP {
		tc = hdr.tos
	}
	outer := make([]byte, 40+len(udpOut))
	writeIPv6Header(outer, tc, len(udpOut), ipProtoUDP, hdr.ttl-1, src6, dst6)
	copy(outer[40:], udpOut)
	return prependEthernet(eth, etherTypeIPv6, cfg, true, outer), nil
}

func translateICMPv4ErrorToV6(
	eth ethFrameInfo,
	raw []byte,
	cfg Config,
	prefix [16]byte,
	prefixLen uint8,
	lookupBIBv4 func([4]byte, uint16, uint8) (nat64Nat64BibEntry, bool),
) ([]byte, error) {
	ipBytes := raw[eth.l3Offset:]
	hdr, err := parseIPv4Header(ipBytes)
	if err != nil {
		return nil, err
	}
	if len(ipBytes) < hdr.totalLen {
		return nil, fmt.Errorf("truncated IPv4 packet (%d < %d)", len(ipBytes), hdr.totalLen)
	}
	if hdr.proto != ipProtoICMP {
		return nil, fmt.Errorf("ICMPv4 error slow path received protocol %d", hdr.proto)
	}
	if hdr.ttl <= 1 {
		return nil, fmt.Errorf("IPv4 TTL %d expired", hdr.ttl)
	}
	icmp := ipBytes[hdr.ihl:hdr.totalLen]
	if len(icmp) < 8+20 {
		return nil, fmt.Errorf("short ICMPv4 error message (%d bytes)", len(icmp))
	}
	var rest [4]byte
	copy(rest[:], icmp[4:8])
	v6Type, v6Code, v6Rest, err := translateICMPv4ErrorTypeCode(icmp[0], icmp[1], rest)
	if err != nil {
		return nil, err
	}
	inner := icmp[8:]
	innerHdr, err := parseIPv4Header(inner)
	if err != nil {
		return nil, fmt.Errorf("parse embedded IPv4 header: %w", err)
	}
	if len(inner) < innerHdr.ihl+8 {
		return nil, fmt.Errorf("truncated embedded IPv4 packet (%d < %d)", len(inner), innerHdr.ihl+8)
	}
	innerPayloadLen := innerHdr.totalLen - innerHdr.ihl
	if innerPayloadLen < 8 {
		return nil, fmt.Errorf("invalid embedded IPv4 payload length %d", innerPayloadLen)
	}
	innerL4 := inner[innerHdr.ihl:]
	if lookupBIBv4 == nil {
		return nil, errors.New("ICMPv4 error translation requires BIB lookup")
	}
	var bib nat64Nat64BibEntry
	var ok bool
	innerL4Out := append([]byte(nil), innerL4...)

	switch innerHdr.proto {
	case ipProtoTCP, ipProtoUDP:
		srcPort := binary.BigEndian.Uint16(innerL4[0:2])
		bib, ok = lookupBibV4Auto(lookupBIBv4, innerHdr.src, srcPort, innerHdr.proto)
		if !ok {
			return nil, fmt.Errorf("no BIB entry for embedded %s %v:%d", protoName(innerHdr.proto), innerHdr.src, srcPort)
		}
		binary.BigEndian.PutUint16(innerL4Out[0:2], wire16FromBPF(bib.Port6))
		// Destination port is unchanged when translating back to IPv6.
	case ipProtoICMP:
		id := binary.BigEndian.Uint16(innerL4[4:6])
		bib, ok = lookupBibV4Auto(lookupBIBv4, innerHdr.src, id, ipProtoICMP)
		if !ok {
			return nil, fmt.Errorf("no BIB entry for embedded ICMP %v:%d", innerHdr.src, id)
		}
		innerType := innerL4[0]
		switch innerType {
		case 8:
			innerL4Out[0] = 128
		case 0:
			innerL4Out[0] = 129
		default:
			return nil, fmt.Errorf("unsupported ICMPv4 type %d inside ICMPv4 error", innerType)
		}
		innerL4Out[1] = 0
		binary.BigEndian.PutUint16(innerL4Out[4:6], wire16FromBPF(bib.Port6))
	default:
		return nil, fmt.Errorf("unsupported embedded IPv4 protocol %d", innerHdr.proto)
	}

	innerDst6, err := embedV4(prefix, prefixLen, innerHdr.dst)
	if err != nil {
		return nil, err
	}
	innerV6 := make([]byte, 40+len(innerL4Out))
	innerNext := innerHdr.proto
	if innerNext == ipProtoICMP {
		innerNext = ipProtoICMPv6
	}
	innerTC := uint8(0)
	if cfg.CopyDSCP {
		innerTC = innerHdr.tos
	}
	// RFC 7915 section 4.3: the inner TTL/Hop Limit is not decremented.
	writeIPv6Header(innerV6, innerTC, innerPayloadLen, innerNext, innerHdr.ttl, bib.Addr6, innerDst6)
	copy(innerV6[40:], innerL4Out)

	msg := make([]byte, 8+len(innerV6))
	msg[0] = v6Type
	msg[1] = v6Code
	copy(msg[4:8], v6Rest[:])
	copy(msg[8:], innerV6)

	outerSrc6, err := embedV4(prefix, prefixLen, hdr.src)
	if err != nil {
		return nil, err
	}
	outerDst6 := bib.Addr6
	binary.BigEndian.PutUint16(msg[2:4], 0)
	binary.BigEndian.PutUint16(msg[2:4], checksumIPv6Pseudo(outerSrc6, outerDst6, ipProtoICMPv6, msg))

	outerTC := uint8(0)
	if cfg.CopyDSCP {
		outerTC = hdr.tos
	}
	outer := make([]byte, 40+len(msg))
	writeIPv6Header(outer, outerTC, len(msg), ipProtoICMPv6, hdr.ttl-1, outerSrc6, outerDst6)
	copy(outer[40:], msg)
	return prependEthernet(eth, etherTypeIPv6, cfg, true, outer), nil
}

func translateICMPv6ErrorToV4(
	eth ethFrameInfo,
	raw []byte,
	cfg Config,
	prefix [16]byte,
	prefixLen uint8,
	lookupBIBv6 func([16]byte, uint16, uint8) (nat64Nat64BibEntry, bool),
) ([]byte, error) {
	ipBytes := raw[eth.l3Offset:]
	outerHdr, err := parseIPv6Header(ipBytes)
	if err != nil {
		return nil, err
	}
	if len(ipBytes) < 40+outerHdr.payloadLen {
		return nil, fmt.Errorf("truncated IPv6 packet (%d < %d)", len(ipBytes), 40+outerHdr.payloadLen)
	}
	if outerHdr.next == 0 || outerHdr.next == 43 || outerHdr.next == 44 || outerHdr.next == 60 {
		return nil, ErrUnsupportedIPv6ExtHeader
	}
	if outerHdr.next != ipProtoICMPv6 {
		return nil, fmt.Errorf("ICMPv6 error slow path received next header %d", outerHdr.next)
	}
	if outerHdr.hop <= 1 {
		return nil, fmt.Errorf("IPv6 hop limit %d expired", outerHdr.hop)
	}
	icmp := ipBytes[40 : 40+outerHdr.payloadLen]
	if len(icmp) < 8+40 {
		return nil, fmt.Errorf("short ICMPv6 error message (%d bytes)", len(icmp))
	}
	var rest [4]byte
	copy(rest[:], icmp[4:8])
	v4Type, v4Code, v4Rest, err := translateICMPv6ErrorTypeCode(icmp[0], icmp[1], rest)
	if err != nil {
		return nil, err
	}

	inner := icmp[8:]
	innerHdr, err := parseIPv6Header(inner)
	if err != nil {
		return nil, fmt.Errorf("parse embedded IPv6 header: %w", err)
	}
	if innerHdr.next == 0 || innerHdr.next == 43 || innerHdr.next == 44 || innerHdr.next == 60 {
		return nil, ErrUnsupportedIPv6ExtHeader
	}
	if innerHdr.payloadLen < 8 {
		return nil, fmt.Errorf("invalid embedded IPv6 payload length %d", innerHdr.payloadLen)
	}
	if len(inner) < 40+8 {
		return nil, fmt.Errorf("truncated embedded IPv6 packet (%d bytes)", len(inner))
	}
	innerL4 := inner[40:]
	if lookupBIBv6 == nil {
		return nil, errors.New("ICMPv6 error translation requires BIB lookup")
	}
	var bib nat64Nat64BibEntry
	inbound := true
	innerL4Out := append([]byte(nil), innerL4...)
	var innerSrc4, innerDst4 [4]byte

	switch innerHdr.next {
	case ipProtoTCP, ipProtoUDP:
		srcPort := binary.BigEndian.Uint16(innerL4[0:2])
		dstPort := binary.BigEndian.Uint16(innerL4[2:4])
		if e, ok := lookupBibV6Auto(lookupBIBv6, innerHdr.dst, dstPort, innerHdr.next); ok {
			bib = e
			inbound = true
		} else if e, ok := lookupBibV6Auto(lookupBIBv6, innerHdr.src, srcPort, innerHdr.next); ok {
			bib = e
			inbound = false
		} else {
			return nil, fmt.Errorf("no BIB entry for embedded IPv6 %v:%d", innerHdr.dst, dstPort)
		}
		if inbound {
			v4, ok := extractIfPrefix(innerHdr.src, prefix, prefixLen)
			if !ok {
				return nil, fmt.Errorf("embedded IPv6 source not in NAT64 prefix")
			}
			innerSrc4 = v4
			innerDst4 = addr4FromBPF(bib.Addr4)
			binary.BigEndian.PutUint16(innerL4Out[0:2], srcPort)
			binary.BigEndian.PutUint16(innerL4Out[2:4], wire16FromBPF(bib.Port4))
		} else {
			innerSrc4 = addr4FromBPF(bib.Addr4)
			v4, ok := extractIfPrefix(innerHdr.dst, prefix, prefixLen)
			if !ok {
				return nil, fmt.Errorf("embedded IPv6 destination not in NAT64 prefix")
			}
			innerDst4 = v4
			binary.BigEndian.PutUint16(innerL4Out[0:2], wire16FromBPF(bib.Port4))
			binary.BigEndian.PutUint16(innerL4Out[2:4], dstPort)
		}
	case ipProtoICMPv6:
		id := binary.BigEndian.Uint16(innerL4[4:6])
		if e, ok := lookupBibV6Auto(lookupBIBv6, innerHdr.dst, id, ipProtoICMPv6); ok {
			bib = e
			inbound = true
		} else if e, ok := lookupBibV6Auto(lookupBIBv6, innerHdr.src, id, ipProtoICMPv6); ok {
			bib = e
			inbound = false
		} else {
			return nil, fmt.Errorf("no BIB entry for embedded ICMPv6 %v:%d", innerHdr.dst, id)
		}
		if inbound {
			v4, ok := extractIfPrefix(innerHdr.src, prefix, prefixLen)
			if !ok {
				return nil, fmt.Errorf("embedded IPv6 source not in NAT64 prefix")
			}
			innerSrc4 = v4
			innerDst4 = addr4FromBPF(bib.Addr4)
		} else {
			innerSrc4 = addr4FromBPF(bib.Addr4)
			v4, ok := extractIfPrefix(innerHdr.dst, prefix, prefixLen)
			if !ok {
				return nil, fmt.Errorf("embedded IPv6 destination not in NAT64 prefix")
			}
			innerDst4 = v4
		}
		switch innerL4[0] {
		case 128:
			innerL4Out[0] = 8
		case 129:
			innerL4Out[0] = 0
		default:
			return nil, fmt.Errorf("unsupported ICMPv6 type %d inside ICMPv6 error", innerL4[0])
		}
		innerL4Out[1] = 0
		binary.BigEndian.PutUint16(innerL4Out[4:6], wire16FromBPF(bib.Port4))
	default:
		return nil, fmt.Errorf("unsupported embedded IPv6 next header %d", innerHdr.next)
	}

	innerTotalLen := 20 + innerHdr.payloadLen
	if innerTotalLen > 0xffff {
		return nil, fmt.Errorf("translated embedded IPv4 total length %d too large", innerTotalLen)
	}
	inner4 := make([]byte, 20+len(innerL4Out))
	innerProto := innerHdr.next
	if innerProto == ipProtoICMPv6 {
		innerProto = ipProtoICMP
	}
	innerTC := uint8(0)
	if cfg.CopyDSCP {
		innerTC = innerHdr.tc
	}
	// RFC 7915 section 5.3: the inner Hop Limit/TTL is not decremented.
	writeIPv4Header(inner4, innerTC, innerTotalLen, 0, ipv4DFFlags(innerTotalLen), innerHdr.hop, innerProto, innerSrc4, innerDst4)
	copy(inner4[20:], innerL4Out)

	var outerDst4 [4]byte
	if v4, ok := extractIfPrefix(outerHdr.dst, prefix, prefixLen); ok {
		outerDst4 = v4
	} else if inbound {
		v4, ok := extractIfPrefix(innerHdr.src, prefix, prefixLen)
		if !ok {
			return nil, fmt.Errorf("outer IPv6 destination not in NAT64 prefix")
		}
		outerDst4 = v4
	} else {
		v4, ok := extractIfPrefix(innerHdr.dst, prefix, prefixLen)
		if !ok {
			return nil, fmt.Errorf("outer IPv6 destination not in NAT64 prefix")
		}
		outerDst4 = v4
	}
	outerSrc4 := addr4FromBPF(bib.Addr4)

	msg := make([]byte, 8+len(inner4))
	msg[0] = v4Type
	msg[1] = v4Code
	copy(msg[4:8], v4Rest[:])
	copy(msg[8:], inner4)
	binary.BigEndian.PutUint16(msg[2:4], 0)
	binary.BigEndian.PutUint16(msg[2:4], icmpv4Checksum(msg))

	totalLen := 20 + len(msg)
	if totalLen > 0xffff {
		return nil, fmt.Errorf("translated IPv4 packet length %d too large", totalLen)
	}
	outerTC := uint8(0)
	if cfg.CopyDSCP {
		outerTC = outerHdr.tc
	}
	outer4 := make([]byte, totalLen)
	writeIPv4Header(outer4, outerTC, totalLen, 0, ipv4DFFlags(totalLen), outerHdr.hop-1, ipProtoICMP, outerSrc4, outerDst4)
	copy(outer4[20:], msg)
	return prependEthernet(eth, etherTypeIPv4, cfg, false, outer4), nil
}

func protoName(p uint8) string {
	switch p {
	case ipProtoTCP:
		return "TCP"
	case ipProtoUDP:
		return "UDP"
	case ipProtoICMP:
		return "ICMP"
	case ipProtoICMPv6:
		return "ICMPv6"
	default:
		return fmt.Sprintf("proto-%d", p)
	}
}
