package nat64

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

const (
	DefaultPortMin       = 1024
	DefaultPortMax       = 65535
	DefaultIPv4MTU       = 1500
	DefaultIPv6MTU       = 1500
	DefaultGCIntervalSec = 10
	MaxPoolAddrs         = 64
	MaxStaticBIB         = 65536
)

const (
	flagHairpin  uint16 = 1 << 0
	flagCopyDSCP        = 1 << 1
	flagEIF             = 1 << 2
	flagUseFIB          = 1 << 3
	flagTestTX          = 1 << 4
)

// StaticBIBConfig describes a static binding entry installed in the BIB maps
// at load time. Proto is one of "tcp", "udp" or "icmp".
type StaticBIBConfig struct {
	Proto string `json:"proto"`
	Addr6 string `json:"addr6"`
	Port6 uint16 `json:"port6"`
	Addr4 string `json:"addr4"`
	Port4 uint16 `json:"port4"`
}

// Config is the JSON serializable configuration for xdp-nat64.
type Config struct {
	Prefix    string   `json:"prefix"`
	PoolAddrs []string `json:"pool_addrs"`

	PortMin uint16 `json:"port_min"`
	PortMax uint16 `json:"port_max"`

	IPv4MTU uint16 `json:"ipv4_mtu"`
	IPv6MTU uint16 `json:"ipv6_mtu"`

	Hairpin  bool `json:"hairpin"`
	CopyDSCP bool `json:"copy_dscp"`
	EIF      bool `json:"eif"`
	UseFIB   bool `json:"use_fib"`
	TestTX   bool `json:"test_tx"`

	V4Interface string `json:"v4_interface"`
	V6Interface string `json:"v6_interface"`

	V4SrcMAC string `json:"v4_src_mac"`
	V4DstMAC string `json:"v4_dst_mac"`
	V6SrcMAC string `json:"v6_src_mac"`
	V6DstMAC string `json:"v6_dst_mac"`

	GCIntervalSec int `json:"gc_interval_sec"`

	StaticBIB []StaticBIBConfig `json:"static_bib"`
}

// LoadConfig reads a JSON configuration file and applies the documented
// defaults. Validation is left to Config.Validate so callers can inspect the
// loaded configuration.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	cfg.applyDefaults()
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.PortMin == 0 {
		c.PortMin = DefaultPortMin
	}
	if c.PortMax == 0 {
		c.PortMax = DefaultPortMax
	}
	if c.IPv4MTU == 0 {
		c.IPv4MTU = DefaultIPv4MTU
	}
	if c.IPv6MTU == 0 {
		c.IPv6MTU = DefaultIPv6MTU
	}
	if c.GCIntervalSec == 0 {
		c.GCIntervalSec = DefaultGCIntervalSec
	}
}

func (c Config) normalized() Config {
	n := c
	n.applyDefaults()
	return n
}

// Validate checks the configuration for consistency and supported values.
func (c Config) Validate() error {
	n := c.normalized()
	if strings.TrimSpace(n.Prefix) == "" {
		return errors.New("prefix is required")
	}
	if _, _, err := parsePrefix(n.Prefix); err != nil {
		return err
	}
	if len(n.PoolAddrs) == 0 {
		return errors.New("pool_addrs must contain at least one IPv4 address")
	}
	if len(n.PoolAddrs) > MaxPoolAddrs {
		return fmt.Errorf("pool_addrs has %d entries; maximum is %d", len(n.PoolAddrs), MaxPoolAddrs)
	}
	for i, s := range n.PoolAddrs {
		if _, err := parseIPv4Addr(s); err != nil {
			return fmt.Errorf("pool_addrs[%d]: %w", i, err)
		}
	}
	if n.PortMin == 0 {
		return errors.New("port_min must be greater than zero")
	}
	if n.PortMin > n.PortMax {
		return fmt.Errorf("port_min %d is greater than port_max %d", n.PortMin, n.PortMax)
	}
	if n.IPv4MTU == 0 {
		return errors.New("ipv4_mtu must be greater than zero")
	}
	if n.IPv6MTU == 0 {
		return errors.New("ipv6_mtu must be greater than zero")
	}
	for name, mac := range map[string]string{
		"v4_src_mac": n.V4SrcMAC,
		"v4_dst_mac": n.V4DstMAC,
		"v6_src_mac": n.V6SrcMAC,
		"v6_dst_mac": n.V6DstMAC,
	} {
		if _, err := parseMAC(mac); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if n.GCIntervalSec < 0 {
		return errors.New("gc_interval_sec must not be negative")
	}
	if len(n.StaticBIB) > MaxStaticBIB {
		return fmt.Errorf("static_bib has %d entries; maximum is %d", len(n.StaticBIB), MaxStaticBIB)
	}
	for i, sb := range n.StaticBIB {
		if _, err := parseStaticProto(sb.Proto); err != nil {
			return fmt.Errorf("static_bib[%d]: %w", i, err)
		}
		if _, err := parseIPv6Addr(sb.Addr6); err != nil {
			return fmt.Errorf("static_bib[%d].addr6: %w", i, err)
		}
		if _, err := parseIPv4Addr(sb.Addr4); err != nil {
			return fmt.Errorf("static_bib[%d].addr4: %w", i, err)
		}
		p := strings.ToLower(strings.TrimSpace(sb.Proto))
		if (p == "tcp" || p == "udp") && (sb.Port6 == 0 || sb.Port4 == 0) {
			return fmt.Errorf("static_bib[%d]: ports must be non-zero for %s", i, p)
		}
	}
	return nil
}

// ToBPF converts the configuration into the packed nat64_config layout used by
// the BPF program.
func (c Config) ToBPF() (nat64Nat64Config, error) {
	n := c.normalized()
	if err := n.Validate(); err != nil {
		return nat64Nat64Config{}, err
	}
	prefix, prefixLen, err := parsePrefix(n.Prefix)
	if err != nil {
		return nat64Nat64Config{}, err
	}

	var out nat64Nat64Config
	out.Prefix = prefix
	out.PrefixLen = prefixLen
	out.PoolCount = uint8(len(n.PoolAddrs))
	for i, s := range n.PoolAddrs {
		addr, err := parseIPv4Addr(s)
		if err != nil {
			return nat64Nat64Config{}, fmt.Errorf("pool_addrs[%d]: %w", i, err)
		}
		out.PoolAddrs[i] = addr4ToBPF(addr)
	}

	out.PortMin = n.PortMin
	out.PortMax = n.PortMax
	out.Ipv4Mtu = n.IPv4MTU
	out.Ipv6Mtu = n.IPv6MTU

	if n.Hairpin {
		out.Flags |= flagHairpin
	}
	if n.CopyDSCP {
		out.Flags |= flagCopyDSCP
	}
	if n.EIF {
		out.Flags |= flagEIF
	}
	if n.UseFIB {
		out.Flags |= flagUseFIB
	}
	if n.TestTX {
		out.Flags |= flagTestTX
	}

	if n.V4Interface != "" {
		if iface, err := net.InterfaceByName(n.V4Interface); err == nil {
			out.V4Ifindex = uint32(iface.Index)
		}
	}
	if n.V6Interface != "" {
		if iface, err := net.InterfaceByName(n.V6Interface); err == nil {
			out.V6Ifindex = uint32(iface.Index)
		}
	}

	if out.V4Smac, err = parseMAC(n.V4SrcMAC); err != nil {
		return nat64Nat64Config{}, fmt.Errorf("v4_src_mac: %w", err)
	}
	if out.V4Dmac, err = parseMAC(n.V4DstMAC); err != nil {
		return nat64Nat64Config{}, fmt.Errorf("v4_dst_mac: %w", err)
	}
	if out.V6Smac, err = parseMAC(n.V6SrcMAC); err != nil {
		return nat64Nat64Config{}, fmt.Errorf("v6_src_mac: %w", err)
	}
	if out.V6Dmac, err = parseMAC(n.V6DstMAC); err != nil {
		return nat64Nat64Config{}, fmt.Errorf("v6_dst_mac: %w", err)
	}

	return out, nil
}

func parsePrefix(s string) ([16]byte, uint8, error) {
	var out [16]byte
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return out, 0, fmt.Errorf("invalid prefix %q: %w", s, err)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return out, 0, fmt.Errorf("prefix %q must be IPv6", s)
	}
	bits := p.Bits()
	switch bits {
	case 32, 40, 48, 56, 64, 96:
	default:
		return out, 0, fmt.Errorf("prefix %q has unsupported length /%d (want /32, /40, /48, /56, /64, or /96)", s, bits)
	}
	out = p.Masked().Addr().As16()
	return out, uint8(bits), nil
}

func parseIPv4Addr(s string) ([4]byte, error) {
	var out [4]byte
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return out, fmt.Errorf("invalid IPv4 address %q: %w", s, err)
	}
	if !addr.Is4() {
		return out, fmt.Errorf("address %q is not IPv4", s)
	}
	out = addr.As4()
	return out, nil
}

func parseIPv6Addr(s string) ([16]byte, error) {
	var out [16]byte
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return out, fmt.Errorf("invalid IPv6 address %q: %w", s, err)
	}
	if !addr.Is6() || addr.Is4In6() {
		return out, fmt.Errorf("address %q is not IPv6", s)
	}
	out = addr.As16()
	return out, nil
}

func parseMAC(s string) ([6]byte, error) {
	var out [6]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	hw, err := net.ParseMAC(s)
	if err != nil {
		return out, fmt.Errorf("invalid MAC address %q: %w", s, err)
	}
	if len(hw) != 6 {
		return out, fmt.Errorf("MAC address %q must be 6 bytes", s)
	}
	copy(out[:], hw)
	return out, nil
}

// parseStaticProto returns the protocol number used as the BIB map key. ICMP
// is normalized to ICMPv6 because the shared BIB ABI stores ICMP bindings
// under the IPv6 protocol number.
func parseStaticProto(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	case "icmp":
		return 58, nil
	default:
		return 0, fmt.Errorf("unsupported proto %q (want tcp, udp, or icmp)", s)
	}
}

// ExtractIPv4 extracts the embedded IPv4 address from a RFC 6052 IPv6
// address for the supported prefix lengths.
func ExtractIPv4(addr6 [16]byte, prefixLen uint8) ([4]byte, error) {
	var out [4]byte
	switch prefixLen {
	case 32:
		out = [4]byte{addr6[4], addr6[5], addr6[6], addr6[7]}
	case 40:
		out = [4]byte{addr6[5], addr6[6], addr6[7], addr6[9]}
	case 48:
		out = [4]byte{addr6[6], addr6[7], addr6[9], addr6[10]}
	case 56:
		out = [4]byte{addr6[7], addr6[9], addr6[10], addr6[11]}
	case 64:
		out = [4]byte{addr6[9], addr6[10], addr6[11], addr6[12]}
	case 96:
		out = [4]byte{addr6[12], addr6[13], addr6[14], addr6[15]}
	default:
		return out, fmt.Errorf("unsupported RFC 6052 prefix length /%d", prefixLen)
	}
	return out, nil
}

// EmbedIPv4 embeds an IPv4 address into an IPv6 prefix according to RFC 6052.
func EmbedIPv4(prefix [16]byte, prefixLen uint8, addr4 [4]byte) ([16]byte, error) {
	var out [16]byte
	switch prefixLen {
	case 32:
		copy(out[0:4], prefix[0:4])
		out[4], out[5], out[6], out[7] = addr4[0], addr4[1], addr4[2], addr4[3]
	case 40:
		copy(out[0:5], prefix[0:5])
		out[5], out[6], out[7], out[9] = addr4[0], addr4[1], addr4[2], addr4[3]
	case 48:
		copy(out[0:6], prefix[0:6])
		out[6], out[7], out[9], out[10] = addr4[0], addr4[1], addr4[2], addr4[3]
	case 56:
		copy(out[0:7], prefix[0:7])
		out[7], out[9], out[10], out[11] = addr4[0], addr4[1], addr4[2], addr4[3]
	case 64:
		copy(out[0:8], prefix[0:8])
		out[9], out[10], out[11], out[12] = addr4[0], addr4[1], addr4[2], addr4[3]
	case 96:
		copy(out[0:12], prefix[0:12])
		out[12], out[13], out[14], out[15] = addr4[0], addr4[1], addr4[2], addr4[3]
	default:
		return out, fmt.Errorf("unsupported RFC 6052 prefix length /%d", prefixLen)
	}
	return out, nil
}

// addr4ToBPF converts wire-order IPv4 bytes to the raw uint32 representation
// stored in a packed C __be32 field.
func addr4ToBPF(addr [4]byte) uint32 {
	return binary.NativeEndian.Uint32(addr[:])
}

// addr4FromBPF is the inverse of addr4ToBPF.
func addr4FromBPF(v uint32) [4]byte {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return b
}

// wire16ToBPF converts a host-order 16-bit value to the raw uint16 stored in
// a packed C __be16 field.
func wire16ToBPF(v uint16) uint16 {
	var b [2]byte
	b[0] = byte(v >> 8)
	b[1] = byte(v)
	return binary.NativeEndian.Uint16(b[:])
}

// wire16FromBPF is the inverse of wire16ToBPF.
func wire16FromBPF(v uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], v)
	return uint16(b[0])<<8 | uint16(b[1])
}
