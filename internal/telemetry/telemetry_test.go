package telemetry

import (
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"rosflowd/internal/netflow"
)

func mustPrefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func testTelemetry(t *testing.T, started time.Time) *Telemetry {
	t.Helper()
	cfg := Config{
		Window: 60 * time.Second, StaleAfter: 20 * time.Second,
		ActiveTimeout: 10 * time.Second, InactiveTimeout: 5 * time.Second,
		MinWindowBytes: 0, MinConnectionSeconds: 0,
		CandidatePrefixes: mustPrefixes(t, "0.0.0.0/0"),
		ExcludePrefixes:   mustPrefixes(t, "192.168.0.0/16", "10.0.0.0/8"),
	}
	tel, err := New(cfg, started)
	if err != nil {
		t.Fatal(err)
	}
	return tel
}

func flow(src, dst string, sport, dport uint16, proto uint8, start, end time.Time, octets uint64) netflow.Record {
	return netflow.Record{
		SrcAddress: netip.MustParseAddr(src), DstAddress: netip.MustParseAddr(dst),
		SrcPort: sport, DstPort: dport, Protocol: proto, Octets: octets,
		StartMillis: uint64(start.UnixMilli()), EndMillis: uint64(end.UnixMilli()),
		HasStart: true, HasEnd: true,
	}
}

func dataMsg(seq uint32, recs ...netflow.Record) netflow.Message {
	return netflow.Message{Version: netflow.VersionIPFIX, Sequence: seq, DomainID: 1, DataRecords: len(recs), Records: recs}
}

func closeTo(a, b, eps float64) bool { return math.Abs(a-b) <= eps }

func TestFlowIntervalBytesConnectionSecondsAndActive(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := netip.MustParseAddr("203.0.113.10")
	end := t0.Add(10 * time.Second)
	tel.ObserveMessage("e", dataMsg(1, flow(d.String(), "192.168.1.50", 443, 50000, 6, t0, end, 1000)), end)
	snap := tel.Snapshot(end)
	if !snap.Healthy {
		t.Fatalf("healthy expected: %v", snap.Reasons)
	}
	st, ok := snap.Stats[d]
	if !ok {
		t.Fatalf("no stats for %s: %+v", d, snap.Stats)
	}
	if !closeTo(st.ConnectionSeconds, 10, 1e-6) || st.WindowBytes != 1000 || !closeTo(st.Efficiency, 100, 1e-6) {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if !closeTo(st.ActiveConnections, 1, 1e-9) || !st.Eligible {
		t.Fatalf("active/eligible wrong: %+v", st)
	}
	// After active-timeout extrapolation the connection is no longer active,
	// but the observed interval and its efficiency evidence remain in the
	// rolling window. Short completed bursts must stay eligible for routing.
	snap = tel.Snapshot(end.Add(11 * time.Second))
	st = snap.Stats[d]
	if st.ActiveConnections != 0 || !st.Eligible || st.WindowBytes != 1000 || !closeTo(st.ConnectionSeconds, 10, 1e-6) {
		t.Fatalf("post-expiry stats wrong: %+v", st)
	}
	// Once the interval leaves the window both bytes and connection-seconds are gone.
	snap = tel.Snapshot(end.Add(61 * time.Second))
	if _, ok := snap.Stats[d]; ok {
		t.Fatalf("expired window still has stats: %+v", snap.Stats[d])
	}
}

func TestRepeatedActiveReportsDoNotDoubleCount(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.10"
	tel.ObserveMessage("e", dataMsg(1, flow(d, "192.168.1.50", 443, 50000, 6, t0, t0.Add(15*time.Second), 1500)), t0.Add(15*time.Second))
	tel.ObserveMessage("e", dataMsg(2, flow(d, "192.168.1.50", 443, 50000, 6, t0, t0.Add(30*time.Second), 3000)), t0.Add(30*time.Second))
	// Exact duplicate report (same start/end) is ignored.
	tel.ObserveMessage("e", dataMsg(3, flow(d, "192.168.1.50", 443, 50000, 6, t0, t0.Add(30*time.Second), 3000)), t0.Add(31*time.Second))
	now := t0.Add(31 * time.Second)
	st := tel.Snapshot(now).Stats[netip.MustParseAddr(d)]
	if st.WindowBytes != 4500 || !closeTo(st.ConnectionSeconds, 30, 1e-6) || !closeTo(st.ActiveConnections, 1, 1e-9) {
		t.Fatalf("repeated report accounting wrong: %+v", st)
	}
	if diag := tel.Snapshot(now).Diagnostics; diag.DuplicateReports != 1 || diag.AcceptedReports != 2 {
		t.Fatalf("diagnostics wrong: %+v", diag)
	}
}

func TestCompletedShortFlowBackfillsPastInterval(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.20"
	// Flow ran t0..t0+2s and was exported after inactive timeout at t0+7s.
	tel.ObserveMessage("e", dataMsg(1, flow(d, "192.168.1.50", 443, 51000, 6, t0, t0.Add(2*time.Second), 500)), t0.Add(7*time.Second))
	st := tel.Snapshot(t0.Add(7 * time.Second)).Stats[netip.MustParseAddr(d)]
	if st.WindowBytes != 500 || !closeTo(st.ConnectionSeconds, 2, 1e-6) || !closeTo(st.ActiveConnections, 1, 1e-9) {
		t.Fatalf("backfilled short flow wrong: %+v", st)
	}
}

func TestSubsecondBurstRemainsEligibleAfterItEnds(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	// Defaults have no minimum connection duration. A large burst lasting
	// only 400ms must contribute slot time and remain a promotion candidate
	// at the next tick, long after the short connection has closed.
	tel.cfg.MinWindowBytes = 262144
	tel.cfg.MinConnectionSeconds = 0
	d := netip.MustParseAddr("203.0.113.21")
	end := t0.Add(400 * time.Millisecond)
	tel.ObserveMessage("e", dataMsg(1, flow(d.String(), "192.168.1.50", 443, 51001, 6, t0, end, 2<<20)), end)
	st := tel.Snapshot(end.Add(16 * time.Second)).Stats[d]
	if st.ActiveConnections != 0 || !st.Eligible || st.WindowBytes != 2<<20 {
		t.Fatalf("completed subsecond burst should remain eligible: %+v", st)
	}
	if !closeTo(st.ConnectionSeconds, 0.4, 1e-6) || !closeTo(st.Efficiency, float64(2<<20)/0.4, 1e-3) {
		t.Fatalf("subsecond slot accounting wrong: %+v", st)
	}
}

func TestCandidateDirectionAndExclusionFilter(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.30"
	// Upload flow toward D must not be counted as download for D.
	up := flow("192.168.1.50", d, 50000, 443, 6, t0, t0.Add(5*time.Second), 9999)
	tel.ObserveMessage("e", dataMsg(1, up), t0.Add(5*time.Second))
	if got := len(tel.Snapshot(t0.Add(5 * time.Second)).Stats); got != 0 {
		t.Fatalf("upload flow counted, stats=%d", got)
	}
	// Source in excluded LAN range is ignored even if destination is public.
	lanSrc := flow("10.1.2.3", d, 50000, 443, 6, t0, t0.Add(5*time.Second), 777)
	tel.ObserveMessage("e", dataMsg(2, lanSrc), t0.Add(5*time.Second))
	if got := len(tel.Snapshot(t0.Add(5 * time.Second)).Stats); got != 0 {
		t.Fatalf("excluded source counted, stats=%d", got)
	}
	down := flow(d, "192.168.1.50", 443, 50000, 6, t0, t0.Add(5*time.Second), 888)
	tel.ObserveMessage("e", dataMsg(3, down), t0.Add(5*time.Second))
	st := tel.Snapshot(t0.Add(5 * time.Second)).Stats[netip.MustParseAddr(d)]
	if st.WindowBytes != 888 || !closeTo(st.ConnectionSeconds, 5, 1e-6) {
		t.Fatalf("download flow wrong: %+v", st)
	}
}

func TestSequenceGapFreezesUntilFullCleanWindow(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.40"
	tel.ObserveMessage("e", dataMsg(10, flow(d, "192.168.1.50", 443, 52000, 6, t0.Add(-2*time.Second), t0, 400)), t0)
	if snap := tel.Snapshot(t0); !snap.Healthy {
		t.Fatalf("first message should be healthy: %v", snap.Reasons)
	}
	// Expected 11, got 20: gap.
	tel.ObserveMessage("e", dataMsg(20, flow(d, "192.168.1.50", 443, 52000, 6, t0.Add(-1*time.Second), t0.Add(time.Second), 100)), t0.Add(time.Second))
	if snap := tel.Snapshot(t0.Add(2 * time.Second)); snap.Healthy || !strings.Contains(strings.Join(snap.Reasons, " "), "incomplete") {
		t.Fatalf("gap should mark incomplete: %+v", snap)
	}
	if snap := tel.Snapshot(t0.Add(61 * time.Second)); snap.Healthy {
		t.Fatalf("should still be incomplete before clean window: %+v", snap)
	}
	now2 := t0.Add(62 * time.Second)
	tel.ObserveMessage("e", dataMsg(21, flow(d, "192.168.1.50", 443, 52000, 6, now2.Add(-2*time.Second), now2, 800)), now2)
	if snap := tel.Snapshot(now2); !snap.Healthy {
		t.Fatalf("clean message after full window should recover: %v", snap.Reasons)
	}
	if dg := tel.Snapshot(now2).Diagnostics; dg.SequenceGaps != 1 {
		t.Fatalf("gaps=%d, want 1", dg.SequenceGaps)
	}
}

func TestSequenceReorderingDoesNotFreezeTelemetry(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.45"
	m10 := dataMsg(10, flow(d, "192.168.1.50", 443, 54000, 6, t0.Add(-2*time.Second), t0, 100))
	m11 := dataMsg(11, flow(d, "192.168.1.50", 443, 54001, 6, t0.Add(-2*time.Second), t0, 200))
	m12 := dataMsg(12, flow(d, "192.168.1.50", 443, 54002, 6, t0.Add(-2*time.Second), t0, 300))
	tel.ObserveMessage("e", m10, t0)
	// RouterOS may reorder UDP export packets: 12 arrives before 11.
	tel.ObserveMessage("e", m12, t0.Add(100*time.Millisecond))
	tel.ObserveMessage("e", m11, t0.Add(200*time.Millisecond))
	snap := tel.Snapshot(t0.Add(300 * time.Millisecond))
	if !snap.Healthy || snap.Diagnostics.SequenceGaps != 0 || snap.Diagnostics.DuplicateMessages != 0 {
		t.Fatalf("reordering must not look like a gap: healthy=%t diag=%+v reasons=%v", snap.Healthy, snap.Diagnostics, snap.Reasons)
	}
	if st := snap.Stats[netip.MustParseAddr(d)]; st.WindowBytes != 600 {
		t.Fatalf("reordered records bytes=%d want 600", st.WindowBytes)
	}
	// An exact retransmission after it was accepted is still deduplicated.
	tel.ObserveMessage("e", m11, t0.Add(300*time.Millisecond))
	snap = tel.Snapshot(t0.Add(400 * time.Millisecond))
	if snap.Diagnostics.DuplicateMessages != 1 || snap.Stats[netip.MustParseAddr(d)].WindowBytes != 600 {
		t.Fatalf("duplicate after reorder not handled: %+v", snap.Diagnostics)
	}
}

func TestDuplicateMessageAndMissingTimestamps(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.50"
	m := dataMsg(30, flow(d, "192.168.1.50", 443, 53000, 6, t0.Add(-2*time.Second), t0, 100))
	tel.ObserveMessage("e", m, t0)
	tel.ObserveMessage("e", m, t0.Add(5*time.Second))
	snap := tel.Snapshot(t0.Add(5 * time.Second))
	if snap.Diagnostics.DuplicateMessages != 1 || snap.Diagnostics.AcceptedReports != 1 {
		t.Fatalf("duplicate message handling wrong: %+v", snap.Diagnostics)
	}
	if snap.Stats[netip.MustParseAddr(d)].WindowBytes != 100 {
		t.Fatalf("duplicate message double counted bytes: %+v", snap.Stats)
	}

	tel2 := testTelemetry(t, t0)
	bad := flow(d, "192.168.1.50", 443, 53000, 6, t0, t0.Add(5*time.Second), 500)
	bad.HasEnd = false
	tel2.ObserveMessage("e", dataMsg(1, bad), t0)
	snap = tel2.Snapshot(t0)
	if snap.Healthy || snap.Diagnostics.RejectedTimestamps != 1 {
		t.Fatalf("missing timestamp should be rejected and freeze: %+v", snap)
	}
}

func TestOutOfOrderReportMarksIncomplete(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.51"
	tel.ObserveMessage("e", dataMsg(1, flow(d, "192.168.1.50", 443, 53400, 6, t0, t0.Add(10*time.Second), 100)), t0.Add(10*time.Second))
	tel.ObserveMessage("e", dataMsg(2, flow(d, "192.168.1.50", 443, 53400, 6, t0, t0.Add(5*time.Second), 50)), t0.Add(11*time.Second))
	snap := tel.Snapshot(t0.Add(11 * time.Second))
	if snap.Healthy || snap.Diagnostics.OutOfOrderReports != 1 {
		t.Fatalf("out-of-order report should mark incomplete: healthy=%t diag=%+v", snap.Healthy, snap.Diagnostics)
	}
	if snap.Stats[netip.MustParseAddr(d)].WindowBytes != 100 {
		t.Fatalf("out-of-order bytes were counted: %+v", snap.Stats[netip.MustParseAddr(d)])
	}
}

func TestZeroDurationFlowAndStale(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	d := "203.0.113.60"
	tel.ObserveMessage("e", dataMsg(1, flow(d, "192.168.1.50", 443, 53500, 6, t0, t0, 64)), t0)
	snap := tel.Snapshot(t0.Add(21 * time.Second))
	if snap.Healthy || len(snap.Reasons) == 0 {
		t.Fatalf("expected stale telemetry: %+v", snap)
	}
	st := snap.Stats[netip.MustParseAddr(d)]
	if st.WindowBytes != 64 || st.ConnectionSeconds != 0 || st.Eligible {
		t.Fatalf("zero-duration flow wrong: %+v", st)
	}
}

func TestDeliveredBytesAdditiveEpochAndPrune(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	tel := testTelemetry(t, t0)
	ip := netip.MustParseAddr("203.0.113.40")
	start, end1 := t0, t0.Add(10*time.Second)
	rec := flow(ip.String(), "192.168.1.50", 443, 50000, 6, start, end1, 1000)
	tel.ObserveMessage("e", dataMsg(1, rec), end1)
	snap := tel.Snapshot(end1)
	got, ok := snap.Delivered[ip]
	if !ok || got.Total != 1000 || got.Epoch == 0 {
		t.Fatalf("initial delivered counter=%+v ok=%v", got, ok)
	}
	epoch := got.Epoch
	// Re-export of the same final record must not charge credit twice.
	tel.ObserveMessage("e", dataMsg(2, rec), end1)
	snap = tel.Snapshot(end1)
	if got := snap.Delivered[ip]; got.Total != 1000 || got.Epoch != epoch {
		t.Fatalf("duplicate report changed credit: %+v", got)
	}
	// Reports carry incremental octets; only the delta accrues alongside decay.
	end2 := t0.Add(20 * time.Second)
	tel.ObserveMessage("e", dataMsg(3, flow(ip.String(), "192.168.1.50", 443, 50000, 6, start, end2, 300)), end2)
	snap = tel.Snapshot(end2)
	if got := snap.Delivered[ip]; got.Total != 1300 || got.Epoch != epoch {
		t.Fatalf("incremental report wrong: %+v", got)
	}
	// After a full flow-retention idle period the counter is pruned. Returning
	// traffic starts a new epoch and must not subtract the old cumulative total.
	idle := t0.Add(200 * time.Second)
	if _, ok := tel.Snapshot(idle).Delivered[ip]; ok {
		t.Fatal("idle additive byte counter was not pruned")
	}
	back := idle.Add(time.Second)
	tel.ObserveMessage("e", dataMsg(4, flow(ip.String(), "192.168.1.50", 443, 50001, 6, idle.Add(-5*time.Second), idle, 40)), back)
	got, ok = tel.Snapshot(back).Delivered[ip]
	if !ok || got.Total != 40 || got.Epoch == epoch {
		t.Fatalf("new epoch after prune=%+v ok=%v oldEpoch=%d", got, ok, epoch)
	}
}
