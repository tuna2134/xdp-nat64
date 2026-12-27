package nat64

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
)

// ReadStats reads nat64_stats_map and sums the per-CPU counters.
func ReadStats(m *ebpf.Map) (nat64Nat64Stats, error) {
	var total nat64Nat64Stats
	if m == nil {
		return total, errors.New("stats map is nil")
	}
	var perCPU []nat64Nat64Stats
	var key uint32
	if err := m.Lookup(key, &perCPU); err != nil {
		// Also accept a plain array map for callers that mock the stats map.
		var single nat64Nat64Stats
		if err2 := m.Lookup(key, &single); err2 == nil {
			return single, nil
		}
		return total, fmt.Errorf("lookup nat64 stats: %w", err)
	}
	for _, s := range perCPU {
		total.RxV6 += s.RxV6
		total.RxV4 += s.RxV4
		total.TxV4 += s.TxV4
		total.TxV6 += s.TxV6
		total.DropMalformed += s.DropMalformed
		total.DropNoBib += s.DropNoBib
		total.DropNoSession += s.DropNoSession
		total.DropPortExhausted += s.DropPortExhausted
		total.DropMtu += s.DropMtu
		total.DropTtl += s.DropTtl
		total.PassNonNat64 += s.PassNonNat64
		total.SlowpathSent += s.SlowpathSent
		total.HairpinPkts += s.HairpinPkts
		total.IcmpErrGen += s.IcmpErrGen
	}
	return total, nil
}

// FormatStats formats the counters as a human-readable summary.
func FormatStats(s nat64Nat64Stats) string {
	var b strings.Builder
	fmt.Fprintf(&b, "rx_v6=%d rx_v4=%d tx_v4=%d tx_v6=%d ", s.RxV6, s.RxV4, s.TxV4, s.TxV6)
	fmt.Fprintf(&b, "drop_malformed=%d drop_no_bib=%d drop_no_session=%d ", s.DropMalformed, s.DropNoBib, s.DropNoSession)
	fmt.Fprintf(&b, "drop_port_exhausted=%d drop_mtu=%d drop_ttl=%d ", s.DropPortExhausted, s.DropMtu, s.DropTtl)
	fmt.Fprintf(&b, "pass_non_nat64=%d slowpath_sent=%d hairpin_pkts=%d icmp_err_gen=%d",
		s.PassNonNat64, s.SlowpathSent, s.HairpinPkts, s.IcmpErrGen)
	return b.String()
}
