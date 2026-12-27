package nat64

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:generate go tool bpf2go -target bpf -type nat64_config -type nat64_bib_v6_key -type nat64_bib_v4_key -type nat64_bib_entry -type nat64_sess_v6_key -type nat64_sess_v4_key -type nat64_sess_entry -type nat64_stats -type nat64_slowpath_hdr nat64 ../../src/xdp_nat64.c -- -O2 -g -Wall -Werror

// Objects holds the loaded BPF programs and maps for xdp-nat64.
type Objects struct {
	*nat64Objects
}

// Load loads the embedded BPF object, populates nat64_cfg_map[0] and installs
// any static BIB entries into both BIB maps.
func Load(cfg Config) (*Objects, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	bpfCfg, err := cfg.ToBPF()
	if err != nil {
		return nil, fmt.Errorf("convert config: %w", err)
	}

	base := &nat64Objects{}
	if err := loadNat64Objects(base, nil); err != nil {
		return nil, fmt.Errorf("load BPF objects: %w", err)
	}
	objs := &Objects{nat64Objects: base}

	var key uint32
	if err := objs.Nat64CfgMap.Update(key, bpfCfg, ebpf.UpdateAny); err != nil {
		_ = base.Close()
		return nil, fmt.Errorf("update nat64_cfg_map: %w", err)
	}

	for i, sb := range cfg.StaticBIB {
		proto, err := parseStaticProto(sb.Proto)
		if err != nil {
			_ = base.Close()
			return nil, fmt.Errorf("static_bib[%d]: %w", i, err)
		}
		addr6, err := parseIPv6Addr(sb.Addr6)
		if err != nil {
			_ = base.Close()
			return nil, fmt.Errorf("static_bib[%d].addr6: %w", i, err)
		}
		addr4, err := parseIPv4Addr(sb.Addr4)
		if err != nil {
			_ = base.Close()
			return nil, fmt.Errorf("static_bib[%d].addr4: %w", i, err)
		}
		entry := nat64Nat64BibEntry{
			Addr6:    addr6,
			Addr4:    addr4ToBPF(addr4),
			Port6:    wire16ToBPF(sb.Port6),
			Port4:    wire16ToBPF(sb.Port4),
			Proto:    proto,
			IsStatic: 1,
		}
		key6 := nat64Nat64BibV6Key{
			Addr6: addr6,
			Port:  wire16ToBPF(sb.Port6),
			Proto: proto,
		}
		key4 := nat64Nat64BibV4Key{
			Addr4: addr4ToBPF(addr4),
			Port:  wire16ToBPF(sb.Port4),
			Proto: proto,
		}
		if err := objs.Nat64BibV6.Update(key6, entry, ebpf.UpdateAny); err != nil {
			_ = base.Close()
			return nil, fmt.Errorf("install static BIB v6 entry %d: %w", i, err)
		}
		if err := objs.Nat64BibV4.Update(key4, entry, ebpf.UpdateAny); err != nil {
			_ = base.Close()
			return nil, fmt.Errorf("install static BIB v4 entry %d: %w", i, err)
		}
	}

	return objs, nil
}

// Attach attaches the XDP program to each interface in ifaces. It first tries
// native driver mode; when genericMode is true or the driver rejects the
// attach with EOPNOTSUPP, it falls back to generic XDP mode. The returned
// function detaches all attached links.
func (o *Objects) Attach(ifaces []string, genericMode bool) (func() error, error) {
	if o == nil || o.XdpNat64 == nil {
		return nil, errors.New("XDP program is not loaded")
	}
	if len(ifaces) == 0 {
		return nil, errors.New("no interfaces to attach")
	}

	var links []link.Link
	detach := func() error {
		var errs []error
		for i := len(links) - 1; i >= 0; i-- {
			errs = append(errs, links[i].Close())
		}
		links = nil
		return errors.Join(errs...)
	}

	for _, name := range ifaces {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			_ = detach()
			return nil, fmt.Errorf("find interface %q: %w", name, err)
		}
		attached, err := link.AttachXDP(link.XDPOptions{
			Program:   o.XdpNat64,
			Interface: iface.Index,
			Flags:     link.XDPDriverMode,
		})
		if err != nil && (genericMode || errors.Is(err, unix.EOPNOTSUPP)) {
			attached, err = link.AttachXDP(link.XDPOptions{
				Program:   o.XdpNat64,
				Interface: iface.Index,
				Flags:     link.XDPGenericMode,
			})
		}
		if err != nil {
			_ = detach()
			return nil, fmt.Errorf("attach XDP to %s: %w", name, err)
		}
		links = append(links, attached)
	}

	return detach, nil
}
