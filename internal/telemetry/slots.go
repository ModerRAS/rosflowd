package telemetry

import (
	"math"
	"net/netip"
	"time"

	"rosflowd/internal/netflow"
)

// SlotStats estimates how many RouterOS conntrack entries are occupied on the
// fast WAN. It is intentionally based only on passive Traffic Flow records:
// conntrack keeps idle TCP/UDP entries after packets stop, while IPFIX active
// flows expire much sooner. Occupancy therefore uses transport-aware holds.
type SlotStats struct {
	Configured       bool    `json:"configured"`
	FastInterfaceID  uint32  `json:"fast_interface_id"`
	RawTotal         int     `json:"raw_total"`
	Guarded          int     `json:"guarded"`
	SafetyFactor     float64 `json:"safety_factor"`
	GuardMargin      int     `json:"guard_margin"`
	UDP              int     `json:"udp"`
	TCPEstablished   int     `json:"tcp_established"`
	TCPClosing       int     `json:"tcp_closing"`
	TCPHandshakeOnly int     `json:"tcp_handshake_only"`
	ICMP             int     `json:"icmp"`
	Other            int     `json:"other"`
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

type slotKey struct {
	exporter   string
	domain     uint32
	proto      uint8
	remote     netip.Addr
	remotePort uint16
	localPort  uint16
}

type slotEntry struct {
	lastEnd     time.Time
	flags       uint16
	reports     uint64
	established bool
}

// observeSlotRecordLocked folds both directions of an F flow into one
// conversation. RouterOS pre-NAT/pre-translation records retain the remote
// endpoint on ingress F (remote -> WAN) and on egress F (local -> remote).
// Matching remote address/port plus the original local port avoids counting a
// bidirectional connection twice. NAT remapping can prevent a match; that
// direction is then conservatively treated as a separate occupied slot.
func (t *Telemetry) observeSlotRecordLocked(exporter string, rec netflow.Record, now time.Time) {
	if t.cfg.FastInterfaceID == 0 {
		return
	}
	inF := rec.IngressInterface == t.cfg.FastInterfaceID
	outF := rec.EgressInterface == t.cfg.FastInterfaceID
	if !inF && !outF {
		return
	}
	t.diag.FSlotRecords++
	if inF && outF {
		// Not expected for a WAN interface; do not create two guesses for it.
		return
	}
	if !rec.HasStart || !rec.HasEnd || rec.EndMillis < rec.StartMillis || rec.StartMillis == 0 {
		t.diag.RejectedSlotRecords++
		t.markIncompleteLocked(now)
		return
	}
	var remote netip.Addr
	var remotePort, localPort uint16
	if inF {
		remote, remotePort, localPort = rec.SrcAddress, rec.SrcPort, rec.DstPort
	} else {
		remote, remotePort, localPort = rec.DstAddress, rec.DstPort, rec.SrcPort
	}
	if !remote.Is4() || remote.IsUnspecified() {
		return
	}
	key := slotKey{exporter: exporter, domain: rec.DomainID, proto: rec.Protocol, remote: remote, remotePort: remotePort, localPort: localPort}
	e := t.slots[key]
	if e == nil {
		e = &slotEntry{}
		if t.slots == nil {
			t.slots = make(map[slotKey]*slotEntry)
		}
		t.slots[key] = e
	}
	end := time.UnixMilli(int64(rec.EndMillis))
	if end.After(e.lastEnd) {
		e.lastEnd = end
	}
	e.reports++
	if rec.Protocol == 6 {
		e.flags |= uint16(rec.TCPControlBits)
	}
	// SYN-ACK alone is ambiguous: in RouterOS it can be a short flow that
	// quickly enters TIME_WAIT or an established connection. Only an ACK/data
	// packet without SYN confirms the established phase. Ambiguous flows use
	// the shorter handshake hold instead of accumulating for 24 hours.
	if rec.Protocol == 6 && rec.TCPControlBits&tcpACK != 0 && rec.TCPControlBits&tcpSYN == 0 {
		e.established = true
	}
}

// slotClass returns the conservative conntrack residency estimate for one
// observed conversation. A closed TCP flow releases its slot quickly; a TCP
// flow with no FIN/RST can remain ESTABLISHED and idle in conntrack for the
// configured established timeout even though IPFIX has stopped reporting it.
func (t *Telemetry) slotClass(key slotKey, e *slotEntry) (class string, hold time.Duration) {
	switch key.proto {
	case 17:
		return "udp", t.cfg.SlotUDPHold
	case 6:
		if e.flags&(tcpFIN|tcpRST) != 0 {
			return "tcp_closing", t.cfg.SlotTCPClosingHold
		}
		if e.established {
			return "tcp_established", t.cfg.SlotTCPEstablishedHold
		}
		return "tcp_handshake_only", t.cfg.SlotTCPHandshakeHold
	case 1:
		return "icmp", t.cfg.SlotICMPHold
	default:
		return "other", t.cfg.SlotOtherHold
	}
}

func (t *Telemetry) slotStatsLocked(now time.Time) SlotStats {
	out := SlotStats{Configured: t.cfg.FastInterfaceID != 0, FastInterfaceID: t.cfg.FastInterfaceID, SafetyFactor: t.cfg.SlotSafetyFactor, GuardMargin: t.cfg.SlotGuardMargin}
	if !out.Configured {
		return out
	}
	for key, e := range t.slots {
		class, hold := t.slotClass(key, e)
		if !now.Before(e.lastEnd.Add(hold)) {
			delete(t.slots, key)
			continue
		}
		out.RawTotal++
		switch class {
		case "udp":
			out.UDP++
		case "tcp_established":
			out.TCPEstablished++
		case "tcp_closing":
			out.TCPClosing++
		case "tcp_handshake_only":
			out.TCPHandshakeOnly++
		case "icmp":
			out.ICMP++
		default:
			out.Other++
		}
	}
	// Hourly snapshots showed that a proportional-only guard is systematically
	// low at small raw counts and high at large ones. Capacity is therefore an
	// affine envelope: a configurable gain plus an additive reserve for unseen
	// persistent entries and observed-flow noise.
	out.Guarded = guardSlots(out.RawTotal, t.cfg.SlotSafetyFactor, t.cfg.SlotGuardMargin)
	return out
}

// guardSlots is the capacity envelope used by PID. Raw is a passive observed-
// flow score, not an unbiased occupancy count. The independent 24h audit found
// a positive affine relation with a substantial reserve rather than a constant
// ratio, so the guard keeps a configurable gain and adds an absolute reserve.
// With zero observed flows it must not invent occupancy from the reserve.
func guardSlots(raw int, gain float64, margin int) int {
	if raw <= 0 {
		return 0
	}
	return int(math.Ceil(float64(raw)*gain + float64(margin)))
}
