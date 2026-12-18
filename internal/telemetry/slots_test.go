package telemetry

import (
	"net/netip"
	"testing"
	"time"

	"rosflowd/internal/netflow"
)

func slotTelemetry(t *testing.T, t0 time.Time) *Telemetry {
	t.Helper()
	tel := testTelemetry(t, t0)
	tel.cfg.FastInterfaceID = 16
	tel.cfg.SlotUDPHold = 30 * time.Second
	tel.cfg.SlotTCPEstablishedHold = 15 * time.Minute
	tel.cfg.SlotTCPClosingHold = 30 * time.Second
	tel.cfg.SlotTCPHandshakeHold = 10 * time.Second
	tel.cfg.SlotICMPHold = 30 * time.Second
	tel.cfg.SlotOtherHold = 5 * time.Minute
	tel.cfg.SlotSafetyFactor = 1.0
	tel.cfg.SlotGuardMargin = 208
	return tel
}

func srec(src, dst string, sport, dport uint16, proto uint8, ingress, egress uint32, flags uint8, start, end time.Time) netflow.Record {
	return netflow.Record{SrcAddress: netip.MustParseAddr(src), DstAddress: netip.MustParseAddr(dst), SrcPort: sport, DstPort: dport, Protocol: proto, HasStart: true, HasEnd: true, StartMillis: uint64(start.UnixMilli()), EndMillis: uint64(end.UnixMilli()), IngressInterface: ingress, EgressInterface: egress, TCPControlBits: flags, Octets: 100}
}

func TestSlotEstablishedBidirectionalThenClosed(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := slotTelemetry(t, t0)
	remote := "198.51.100.13"
	// One outbound NAT conversation: LAN->remote on egress F and its reverse
	// remote->WAN-public on ingress F. Both records must occupy one slot.
	in := srec(remote, "198.51.100.12", 443, 55000, 6, 16, 10, 0x12, t0, t0.Add(10*time.Second))
	out := srec("198.51.100.11", remote, 55000, 443, 6, 10, 16, 0x02, t0, t0.Add(10*time.Second))
	now := t0.Add(15 * time.Second)
	tel.ObserveMessage("e", dataMsg(1, in), now)
	tel.ObserveMessage("e", dataMsg(2, out), now)
	// SYN-ACK alone is ambiguous and stays in the short handshake class.
	if s := tel.Snapshot(now).Slots; s.RawTotal != 1 || s.TCPHandshakeOnly != 1 || s.TCPEstablished != 0 {
		t.Fatalf("SYN-ACK-only flow misclassified as long-lived: %+v", s)
	}
	ack := srec(remote, "198.51.100.12", 443, 55000, 6, 16, 10, 0x10, t0, t0.Add(12*time.Second))
	tel.ObserveMessage("e", dataMsg(3, ack), now)
	s := tel.Snapshot(now).Slots
	if !s.Configured || s.RawTotal != 1 || s.TCPEstablished != 1 || s.Guarded != 209 || s.FastInterfaceID != 16 || s.GuardMargin != 208 {
		t.Fatalf("established slot not merged/held: %+v", s)
	}
	// Even without packets, an established connection occupies a conntrack
	// slot far past the IPFIX active timeout.
	s = tel.Snapshot(t0.Add(10 * time.Minute)).Slots
	if s.RawTotal != 1 || s.TCPEstablished != 1 {
		t.Fatalf("established slot vanished while idle: %+v", s)
	}
	// A FIN observed in the continuing flow changes it to a closing slot.
	finEnd := t0.Add(3 * time.Hour)
	fin := srec(remote, "198.51.100.12", 443, 55000, 6, 16, 10, 0x11, t0, finEnd)
	tel.ObserveMessage("e", dataMsg(4, fin), finEnd)
	s = tel.Snapshot(finEnd.Add(29 * time.Second)).Slots
	if s.RawTotal != 1 || s.TCPClosing != 1 || s.TCPEstablished != 0 {
		t.Fatalf("FIN not observed: %+v", s)
	}
	if s = tel.Snapshot(finEnd.Add(30 * time.Second)).Slots; s.RawTotal != 0 {
		t.Fatalf("closing slot not released: %+v", s)
	}
}

func TestSlotUDPAndOtherHoldTimes(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := slotTelemetry(t, t0)
	in := srec("8.8.8.8", "198.51.100.12", 53, 55001, 17, 16, 10, 0, t0, t0)
	out := srec("198.51.100.11", "8.8.8.8", 55001, 53, 17, 10, 16, 0, t0, t0)
	tel.ObserveMessage("e", dataMsg(1, in), t0)
	tel.ObserveMessage("e", dataMsg(2, out), t0)
	if s := tel.Snapshot(t0.Add(29 * time.Second)).Slots; s.RawTotal != 1 || s.UDP != 1 {
		t.Fatalf("idle UDP slot released too early: %+v", s)
	}
	if s := tel.Snapshot(t0.Add(30 * time.Second)).Slots; s.RawTotal != 0 {
		t.Fatalf("UDP hold exceeded: %+v", s)
	}
	syn := srec("198.51.100.11", "203.0.113.9", 55002, 80, 6, 10, 16, 0x02, t0, t0)
	tel.ObserveMessage("e", dataMsg(3, syn), t0)
	if s := tel.Snapshot(t0.Add(9 * time.Second)).Slots; s.RawTotal != 1 || s.TCPHandshakeOnly != 1 {
		t.Fatalf("SYN-only handshake should be held briefly: %+v", s)
	}
	if s := tel.Snapshot(t0.Add(10 * time.Second)).Slots; s.RawTotal != 0 {
		t.Fatalf("SYN-only handshake hold exceeded: %+v", s)
	}
}

func TestSlotGuardIncludesBaselineAndSafetyFactor(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := slotTelemetry(t, t0)
	// Unrelated remote addresses and protocols model pre-existing policy-routed
	// F traffic, which the old owned-target-only estimate never counted.
	tel.ObserveMessage("e", dataMsg(1, srec("1.1.1.1", "198.51.100.12", 443, 55010, 6, 16, 10, 0x10, t0, t0)), t0)
	tel.ObserveMessage("e", dataMsg(2, srec("8.8.4.4", "198.51.100.12", 443, 55011, 6, 16, 10, 0x10, t0, t0)), t0)
	tel.ObserveMessage("e", dataMsg(3, srec("9.9.9.9", "198.51.100.12", 53, 55012, 17, 16, 10, 0, t0, t0)), t0)
	s := tel.Snapshot(t0).Slots
	if s.RawTotal != 3 || s.Guarded != 211 || s.GuardMargin != 208 { // 3 + additive reserve
		t.Fatalf("guarded estimate wrong: %+v", s)
	}
	// The reserve must be additive, not proportional: changing raw by one
	// changes guarded by exactly one while the gain is 1.0, and a gain > 1
	// still adds the same reserve after scaling.
	tel.cfg.SlotSafetyFactor = 1.25
	if got := tel.Snapshot(t0).Slots.Guarded; got != 212 { // ceil(3*1.25 + 208)
		t.Fatalf("affine guarded estimate wrong: %d", got)
	}
	// An idle estimator with no observed F conversations must not invent
	// capacity from the additive reserve alone.
	empty := slotTelemetry(t, t0)
	if got := empty.Snapshot(t0).Slots; got.RawTotal != 0 || got.Guarded != 0 || got.GuardMargin != 208 {
		t.Fatalf("idle guard invented occupancy: %+v", got)
	}
	// Non-F records never contribute to F occupancy.
	other := srec("1.0.0.1", "198.51.100.15", 443, 55020, 6, 2, 10, 0x10, t0, t0)
	tel.ObserveMessage("e", dataMsg(4, other), t0)
	if got := tel.Snapshot(t0).Slots.RawTotal; got != 3 {
		t.Fatalf("non-F flow counted: %d", got)
	}
}

func TestSlotInvalidTimestampFreezesControl(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := slotTelemetry(t, t0)
	bad := srec("1.1.1.1", "198.51.100.12", 443, 55030, 6, 16, 10, 0x10, t0, t0)
	bad.HasEnd = false
	tel.ObserveMessage("e", dataMsg(1, bad), t0)
	snap := tel.Snapshot(t0)
	if snap.Healthy || snap.Diagnostics.RejectedSlotRecords != 1 || snap.Slots.RawTotal != 0 {
		t.Fatalf("invalid F metadata not rejected safely: %+v %+v", snap.Diagnostics, snap.Slots)
	}
}

// Regression against the 25 independent hourly conntrack snapshots from the
// 2026-12-17/18 audit. Only passive raw counts feed guardSlots; the independent
// conntrack count is never an input. Re-run the external audit before changing
// the defaults or claiming coverage for a different RouterOS workload.
func TestSlotGuardAuditEnvelope(t *testing.T) {
	pairs := [][2]int{
		{712, 519}, {429, 282}, {535, 308}, {598, 514}, {588, 357},
		{683, 439}, {634, 577}, {607, 353}, {541, 402}, {320, 340},
		{396, 372}, {322, 298}, {386, 251}, {336, 274}, {431, 363},
		{1064, 724}, {486, 445}, {659, 692}, {477, 448}, {551, 654},
		{536, 458}, {598, 532}, {689, 443}, {527, 462}, {398, 430},
	}
	minReserve, maxReserve, minRatio, maxRatio := int(^uint(0)>>1), 0, 99.0, 0.0
	for _, p := range pairs {
		got := guardSlots(p[0], 1.0, 208)
		if got < p[1] {
			t.Fatalf("calibrated guard under-reserved raw=%d guarded=%d actual=%d", p[0], got, p[1])
		}
		if reserve := got - p[1]; reserve < minReserve || reserve > maxReserve {
			if reserve < minReserve {
				minReserve = reserve
			}
			if reserve > maxReserve {
				maxReserve = reserve
			}
		}
		ratio := float64(got) / float64(p[1])
		if ratio < minRatio {
			minRatio = ratio
		}
		if ratio > maxRatio {
			maxRatio = ratio
		}
	}
	if len(pairs) != 25 || minReserve != 105 || maxReserve != 548 || minRatio < 1.16 || maxRatio > 2.42 {
		t.Fatalf("audit envelope changed: n=%d reserve=%d..%d ratio=%.2f..%.2f", len(pairs), minReserve, maxReserve, minRatio, maxRatio)
	}
	if guardSlots(0, 1.0, 208) != 0 {
		t.Fatalf("zero observations must guard zero")
	}
}
