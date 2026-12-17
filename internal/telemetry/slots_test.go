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
	tel.cfg.SlotSafetyFactor = 1.5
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
	if !s.Configured || s.RawTotal != 1 || s.TCPEstablished != 1 || s.Guarded != 2 || s.FastInterfaceID != 16 {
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
	if s.RawTotal != 3 || s.Guarded != 5 { // ceil(3 * 1.5)
		t.Fatalf("guarded estimate wrong: %+v", s)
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
