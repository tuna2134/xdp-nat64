package nat64

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// DefaultGCInterval is used when GC.Interval is not set.
const DefaultGCInterval = 10 * time.Second

// DefaultBIBGracePeriod is how long an unreferenced dynamic BIB entry is kept
// after creation before the garbage collector removes it.
const DefaultBIBGracePeriod = 60 * time.Second

// GC periodically expires NAT64 sessions and removes unreferenced dynamic BIB
// entries from both address-family maps.
type GC struct {
	Objs *Objects

	BibV6  *ebpf.Map
	BibV4  *ebpf.Map
	SessV6 *ebpf.Map
	SessV4 *ebpf.Map

	Interval    time.Duration
	GracePeriod time.Duration
}

// NewGC creates a garbage collector bound to the maps in objs. An optional
// interval defaults to DefaultGCInterval.
func NewGC(objs *Objects, intervals ...time.Duration) *GC {
	interval := DefaultGCInterval
	if len(intervals) > 0 && intervals[0] > 0 {
		interval = intervals[0]
	}
	g := &GC{
		Objs:        objs,
		Interval:    interval,
		GracePeriod: DefaultBIBGracePeriod,
	}
	if objs != nil && objs.nat64Objects != nil {
		g.BibV6 = objs.Nat64BibV6
		g.BibV4 = objs.Nat64BibV4
		g.SessV6 = objs.Nat64SessV6
		g.SessV4 = objs.Nat64SessV4
	}
	return g
}

// NewGCFromMaps creates a garbage collector from explicit map handles.
func NewGCFromMaps(bibV6, bibV4, sessV6, sessV4 *ebpf.Map, interval time.Duration) *GC {
	return &GC{
		BibV6:       bibV6,
		BibV4:       bibV4,
		SessV6:      sessV6,
		SessV4:      sessV4,
		Interval:    interval,
		GracePeriod: DefaultBIBGracePeriod,
	}
}

func (g *GC) maps() (bibV6, bibV4, sessV6, sessV4 *ebpf.Map) {
	bibV6, bibV4, sessV6, sessV4 = g.BibV6, g.BibV4, g.SessV6, g.SessV4
	if g.Objs != nil && g.Objs.nat64Objects != nil {
		if bibV6 == nil {
			bibV6 = g.Objs.Nat64BibV6
		}
		if bibV4 == nil {
			bibV4 = g.Objs.Nat64BibV4
		}
		if sessV6 == nil {
			sessV6 = g.Objs.Nat64SessV6
		}
		if sessV4 == nil {
			sessV4 = g.Objs.Nat64SessV4
		}
	}
	return
}

// Start runs the periodic GC loop until ctx is cancelled.
func (g *GC) Start(ctx context.Context) {
	interval := g.Interval
	if interval <= 0 {
		interval = DefaultGCInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			nowNs, err := monotonicNowNs()
			if err != nil {
				log.Printf("nat64 gc: read monotonic clock: %v", err)
				continue
			}
			sessions, bibs, err := g.RunOnce(nowNs)
			if err != nil {
				log.Printf("nat64 gc: %v", err)
			}
			if sessions > 0 || bibs > 0 {
				log.Printf("nat64 gc: expired %d sessions and %d BIB entries", sessions, bibs)
			}
		}
	}
}

func monotonicNowNs() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	if ts.Sec < 0 {
		return 0, fmt.Errorf("negative monotonic time %d", ts.Sec)
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec), nil
}

type sessID struct {
	Src6     [16]uint8
	Dst6     [16]uint8
	Src4     uint32
	Dst4     uint32
	SrcPort6 uint16
	DstPort6 uint16
	SrcPort4 uint16
	DstPort4 uint16
	Proto    uint8
}

func sessionID(e nat64Nat64SessEntry) sessID {
	return sessID{
		Src6:     e.Src6,
		Dst6:     e.Dst6,
		Src4:     e.Src4,
		Dst4:     e.Dst4,
		SrcPort6: e.SrcPort6,
		DstPort6: e.DstPort6,
		SrcPort4: e.SrcPort4,
		DstPort4: e.DstPort4,
		Proto:    e.Proto,
	}
}

type bibV6KeyID struct {
	Addr6 [16]uint8
	Port  uint16
	Proto uint8
}

type bibV4KeyID struct {
	Addr4 uint32
	Port  uint16
	Proto uint8
}

type bibID struct {
	Addr6 [16]uint8
	Addr4 uint32
	Port6 uint16
	Port4 uint16
	Proto uint8
}

func makeBIBID(e nat64Nat64BibEntry) bibID {
	return bibID{
		Addr6: e.Addr6,
		Addr4: e.Addr4,
		Port6: e.Port6,
		Port4: e.Port4,
		Proto: e.Proto,
	}
}

func isICMPProto(p uint8) bool { return p == 1 || p == 58 }

func addBibV6Active(set map[bibV6KeyID]struct{}, k bibV6KeyID) {
	set[k] = struct{}{}
	if isICMPProto(k.Proto) {
		if k.Proto == 1 {
			k.Proto = 58
		} else {
			k.Proto = 1
		}
		set[k] = struct{}{}
	}
}

func addBibV4Active(set map[bibV4KeyID]struct{}, k bibV4KeyID) {
	set[k] = struct{}{}
	if isICMPProto(k.Proto) {
		if k.Proto == 1 {
			k.Proto = 58
		} else {
			k.Proto = 1
		}
		set[k] = struct{}{}
	}
}

func bibV6Active(set map[bibV6KeyID]struct{}, k bibV6KeyID) bool {
	if _, ok := set[k]; ok {
		return true
	}
	if isICMPProto(k.Proto) {
		if k.Proto == 1 {
			k.Proto = 58
		} else {
			k.Proto = 1
		}
		_, ok := set[k]
		return ok
	}
	return false
}

func bibV4Active(set map[bibV4KeyID]struct{}, k bibV4KeyID) bool {
	if _, ok := set[k]; ok {
		return true
	}
	if isICMPProto(k.Proto) {
		if k.Proto == 1 {
			k.Proto = 58
		} else {
			k.Proto = 1
		}
		_, ok := set[k]
		return ok
	}
	return false
}

func markSessionActive(e nat64Nat64SessEntry, activeV6 map[bibV6KeyID]struct{}, activeV4 map[bibV4KeyID]struct{}) {
	addBibV6Active(activeV6, bibV6KeyID{Addr6: e.Src6, Port: e.SrcPort6, Proto: e.Proto})
	addBibV4Active(activeV4, bibV4KeyID{Addr4: e.Src4, Port: e.SrcPort4, Proto: e.Proto})
}

func sessionExpired(nowNs uint64, e nat64Nat64SessEntry) bool {
	if e.TimeoutNs > math.MaxUint64-e.LastSeenNs {
		return false
	}
	return nowNs > e.LastSeenNs+e.TimeoutNs
}

func (g *GC) bibExpired(nowNs uint64, e nat64Nat64BibEntry, active bool) bool {
	if active || e.IsStatic != 0 {
		return false
	}
	if e.CreatedNs == 0 {
		return true
	}
	grace := uint64(0)
	if g.GracePeriod > 0 {
		grace = uint64(g.GracePeriod)
	}
	if grace > math.MaxUint64-e.CreatedNs {
		return false
	}
	return nowNs > e.CreatedNs+grace
}

func deleteKey(m *ebpf.Map, key any) error {
	if m == nil {
		return nil
	}
	err := m.Delete(key)
	if err == nil || errors.Is(err, ebpf.ErrKeyNotExist) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func lookupFound(m *ebpf.Map, key, out any) bool {
	if m == nil {
		return false
	}
	err := m.Lookup(key, out)
	return err == nil
}

type sessV6Delete struct {
	key nat64Nat64SessV6Key
}

type sessV4Delete struct {
	canonical nat64Nat64SessV4Key
	mirror    nat64Nat64SessV4Key
	hasMirror bool
}

type bibDelete struct {
	v6Key *nat64Nat64BibV6Key
	v6Val nat64Nat64BibEntry
	v4Key *nat64Nat64BibV4Key
	v4Val nat64Nat64BibEntry
}

// RunOnce scans both session maps and both BIB maps using nowNs as the current
// monotonic clock value. It returns the number of expired sessions and BIB
// entries removed.
func (g *GC) RunOnce(nowNs uint64) (expiredSessions, expiredBIBs int, err error) {
	bibV6Map, bibV4Map, sessV6Map, sessV4Map := g.maps()

	activeV6 := make(map[bibV6KeyID]struct{})
	activeV4 := make(map[bibV4KeyID]struct{})

	var sessV6Deletes []sessV6Delete
	var sessV4Deletes []sessV4Delete
	expiredIDs := make(map[sessID]struct{})
	seenV6Keys := make(map[nat64Nat64SessV6Key]struct{})
	seenV4Keys := make(map[nat64Nat64SessV4Key]struct{})

	addSessV6Delete := func(k nat64Nat64SessV6Key) {
		if _, ok := seenV6Keys[k]; ok {
			return
		}
		seenV6Keys[k] = struct{}{}
		sessV6Deletes = append(sessV6Deletes, sessV6Delete{key: k})
	}
	addSessV4Delete := func(e nat64Nat64SessEntry) {
		canonical := nat64Nat64SessV4Key{
			Src4:    e.Dst4,
			Dst4:    e.Src4,
			SrcPort: e.DstPort4,
			DstPort: e.SrcPort4,
			Proto:   e.Proto,
		}
		mirror := nat64Nat64SessV4Key{
			Src4:    e.Src4,
			Dst4:    e.Dst4,
			SrcPort: e.SrcPort4,
			DstPort: e.DstPort4,
			Proto:   e.Proto,
		}
		if _, ok := seenV4Keys[canonical]; ok {
			return
		}
		seenV4Keys[canonical] = struct{}{}
		_, mirrorSeen := seenV4Keys[mirror]
		if !mirrorSeen {
			seenV4Keys[mirror] = struct{}{}
		}
		sessV4Deletes = append(sessV4Deletes, sessV4Delete{
			canonical: canonical,
			mirror:    mirror,
			hasMirror: !mirrorSeen && canonical != mirror,
		})
	}

	if sessV6Map != nil {
		iter := sessV6Map.Iterate()
		var key nat64Nat64SessV6Key
		var entry nat64Nat64SessEntry
		for iter.Next(&key, &entry) {
			if sessionExpired(nowNs, entry) {
				id := sessionID(entry)
				if _, seen := expiredIDs[id]; !seen {
					expiredIDs[id] = struct{}{}
					expiredSessions++
				}
				addSessV6Delete(key)
				addSessV4Delete(entry)
			} else {
				markSessionActive(entry, activeV6, activeV4)
			}
		}
		if iterErr := iter.Err(); iterErr != nil {
			err = errors.Join(err, fmt.Errorf("iterate nat64_sess_v6: %w", iterErr))
		}
	}

	if sessV4Map != nil {
		iter := sessV4Map.Iterate()
		var key nat64Nat64SessV4Key
		var entry nat64Nat64SessEntry
		for iter.Next(&key, &entry) {
			if sessionExpired(nowNs, entry) {
				id := sessionID(entry)
				if _, seen := expiredIDs[id]; !seen {
					expiredIDs[id] = struct{}{}
					expiredSessions++
					addSessV6Delete(nat64Nat64SessV6Key{
						Src6:    entry.Src6,
						Dst6:    entry.Dst6,
						SrcPort: entry.SrcPort6,
						DstPort: entry.DstPort6,
						Proto:   entry.Proto,
					})
				}
				if _, seen := seenV4Keys[key]; !seen {
					seenV4Keys[key] = struct{}{}
					sessV4Deletes = append(sessV4Deletes, sessV4Delete{canonical: key})
				}
			} else {
				markSessionActive(entry, activeV6, activeV4)
			}
		}
		if iterErr := iter.Err(); iterErr != nil {
			err = errors.Join(err, fmt.Errorf("iterate nat64_sess_v4: %w", iterErr))
		}
	}

	for _, d := range sessV6Deletes {
		if e := deleteKey(sessV6Map, d.key); e != nil {
			err = errors.Join(err, fmt.Errorf("delete nat64_sess_v6: %w", e))
		}
	}
	for _, d := range sessV4Deletes {
		if sessV4Map == nil {
			continue
		}
		var tmp nat64Nat64SessEntry
		switch {
		case lookupFound(sessV4Map, d.canonical, &tmp):
			if e := deleteKey(sessV4Map, d.canonical); e != nil {
				err = errors.Join(err, fmt.Errorf("delete nat64_sess_v4: %w", e))
			}
		case d.hasMirror && lookupFound(sessV4Map, d.mirror, &tmp):
			if e := deleteKey(sessV4Map, d.mirror); e != nil {
				err = errors.Join(err, fmt.Errorf("delete mirrored nat64_sess_v4: %w", e))
			}
		}
	}

	var bibDeletes []bibDelete
	expiredBibIDs := make(map[bibID]struct{})
	seenBibV6 := make(map[nat64Nat64BibV6Key]struct{})
	seenBibV4 := make(map[nat64Nat64BibV4Key]struct{})

	if bibV6Map != nil {
		iter := bibV6Map.Iterate()
		var key nat64Nat64BibV6Key
		var entry nat64Nat64BibEntry
		for iter.Next(&key, &entry) {
			if entry.Proto == 0 {
				entry.Proto = key.Proto
			}
			if entry.Addr6 == ([16]byte{}) {
				entry.Addr6 = key.Addr6
			}
			if entry.Port6 == 0 {
				entry.Port6 = key.Port
			}
			if !g.bibExpired(nowNs, entry, bibV6Active(activeV6, bibV6KeyID{Addr6: key.Addr6, Port: key.Port, Proto: key.Proto})) {
				continue
			}
			id := makeBIBID(entry)
			if _, ok := expiredBibIDs[id]; !ok {
				expiredBibIDs[id] = struct{}{}
				expiredBIBs++
			}
			if _, ok := seenBibV6[key]; !ok {
				seenBibV6[key] = struct{}{}
				k := key
				v := entry
				bibDeletes = append(bibDeletes, bibDelete{v6Key: &k, v6Val: v})
			}
		}
		if iterErr := iter.Err(); iterErr != nil {
			err = errors.Join(err, fmt.Errorf("iterate nat64_bib_v6: %w", iterErr))
		}
	}

	if bibV4Map != nil {
		iter := bibV4Map.Iterate()
		var key nat64Nat64BibV4Key
		var entry nat64Nat64BibEntry
		for iter.Next(&key, &entry) {
			if entry.Proto == 0 {
				entry.Proto = key.Proto
			}
			if entry.Addr4 == 0 {
				entry.Addr4 = key.Addr4
			}
			if entry.Port4 == 0 {
				entry.Port4 = key.Port
			}
			if !g.bibExpired(nowNs, entry, bibV4Active(activeV4, bibV4KeyID{Addr4: key.Addr4, Port: key.Port, Proto: key.Proto})) {
				continue
			}
			id := makeBIBID(entry)
			if _, ok := expiredBibIDs[id]; !ok {
				expiredBibIDs[id] = struct{}{}
				expiredBIBs++
			}
			if _, ok := seenBibV4[key]; !ok {
				seenBibV4[key] = struct{}{}
				k := key
				v := entry
				bibDeletes = append(bibDeletes, bibDelete{v4Key: &k, v4Val: v})
			}
		}
		if iterErr := iter.Err(); iterErr != nil {
			err = errors.Join(err, fmt.Errorf("iterate nat64_bib_v4: %w", iterErr))
		}
	}

	for _, d := range bibDeletes {
		if d.v6Key != nil {
			if e := deleteKey(bibV6Map, *d.v6Key); e != nil {
				err = errors.Join(err, fmt.Errorf("delete nat64_bib_v6: %w", e))
			}
			proto := d.v6Val.Proto
			if proto == 0 {
				proto = d.v6Key.Proto
			}
			k4 := nat64Nat64BibV4Key{
				Addr4: d.v6Val.Addr4,
				Port:  d.v6Val.Port4,
				Proto: proto,
			}
			if e := deleteKey(bibV4Map, k4); e != nil {
				err = errors.Join(err, fmt.Errorf("delete paired nat64_bib_v4: %w", e))
			}
		}
		if d.v4Key != nil {
			if e := deleteKey(bibV4Map, *d.v4Key); e != nil {
				err = errors.Join(err, fmt.Errorf("delete nat64_bib_v4: %w", e))
			}
			proto := d.v4Val.Proto
			if proto == 0 {
				proto = d.v4Key.Proto
			}
			k6 := nat64Nat64BibV6Key{
				Addr6: d.v4Val.Addr6,
				Port:  d.v4Val.Port6,
				Proto: proto,
			}
			if e := deleteKey(bibV6Map, k6); e != nil {
				err = errors.Join(err, fmt.Errorf("delete paired nat64_bib_v6: %w", e))
			}
		}
	}

	return expiredSessions, expiredBIBs, err
}
