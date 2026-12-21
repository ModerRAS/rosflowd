package control

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"rosflowd/internal/config"
	"rosflowd/internal/telemetry"
)

func testConfig() config.ControlConfig {
	c := config.Default().Control
	c.BaseCutoffBytesPerConnSec = 1000
	c.Interval = config.Duration{Duration: 30 * time.Second}
	c.TargetConnections = 100
	c.HardLimitEsts = 130
	c.KeepFactor = 0.8
	c.MinDwell = config.Duration{Duration: 60 * time.Second}
	c.IdleRetention = config.Duration{Duration: 60 * time.Second}
	c.PromoteTicks = 2
	c.EvictTicks = 2
	c.MaxAddsPerCycle = 8
	c.MaxRemovesPerCycle = 4
	c.MaxRoutes = 100
	c.EmergencyShed = true
	return c
}

func zeroPID() config.PIDConfig {
	p := config.Default().PID
	p.KP, p.KI, p.KD = 0, 0, 0
	return p
}

func obs(active, eff float64, eligible bool) telemetry.IPStats {
	return telemetry.IPStats{ActiveConnections: active, Efficiency: eff, Eligible: eligible, WindowBytes: 1, ConnectionSeconds: 1}
}

func snap(at time.Time, healthy bool, stats map[netip.Addr]telemetry.IPStats) telemetry.Snapshot {
	return telemetry.Snapshot{At: at, Healthy: healthy, Stats: stats}
}

func ips(t *testing.T, ss ...string) []netip.Addr {
	t.Helper()
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func hasAddr(xs []netip.Addr, s string) bool {
	a := netip.MustParseAddr(s)
	for _, x := range xs {
		if x == a {
			return true
		}
	}
	return false
}

func TestPromotionNeedsConsecutiveFreshCyclesAndEfficiencyThreshold(t *testing.T) {
	cfg := testConfig()
	ctrl := New(cfg, zeroPID())
	high := netip.MustParseAddr("203.0.113.10")
	low := netip.MustParseAddr("198.51.100.7")
	t0 := time.Unix(1700000000, 0)
	stats := map[netip.Addr]telemetry.IPStats{
		high: obs(1, 2000, true), // above cutoff=1000
		low:  obs(50, 100, true), // many connections, low efficiency
	}
	d := ctrl.Evaluate(t0, snap(t0, true, stats), nil, nil)
	if len(d.Add) != 0 {
		t.Fatalf("added before confirmation: %v", d.Add)
	}
	d = ctrl.Evaluate(t0.Add(30*time.Second), snap(t0.Add(30*time.Second), true, stats), nil, nil)
	if len(d.Add) != 1 || d.Add[0] != high {
		t.Fatalf("expected only high-CE target added, got %v", d.Add)
	}
	// A missing observation resets the promotion streak.
	ctrl2 := New(cfg, zeroPID())
	ctrl2.Evaluate(t0, snap(t0, true, stats), nil, nil)
	ctrl2.Evaluate(t0.Add(30*time.Second), snap(t0.Add(30*time.Second), true, map[netip.Addr]telemetry.IPStats{high: obs(1, 2000, true)}), nil, nil)
	d = ctrl2.Evaluate(t0.Add(60*time.Second), snap(t0.Add(60*time.Second), true, map[netip.Addr]telemetry.IPStats{high: obs(1, 2000, true)}), nil, nil)
	if len(d.Add) != 0 {
		t.Fatalf("streak should have been consecutive, got adds %v", d.Add)
	}
	// Unhealthy telemetry never promotes or removes.
	ctrl3 := New(cfg, zeroPID())
	ctrl3.Evaluate(t0, snap(t0, true, stats), nil, nil)
	d = ctrl3.Evaluate(t0.Add(30*time.Second), snap(t0.Add(30*time.Second), false, stats), nil, nil)
	if len(d.Add) != 0 || len(d.Remove) != 0 || d.Fresh {
		t.Fatalf("degraded cycle produced actions: %+v", d)
	}
}

func TestCompletedHighEfficiencyBurstPromotedWithoutActiveConnection(t *testing.T) {
	cfg := testConfig()
	ctrl := New(cfg, zeroPID())
	high := netip.MustParseAddr("203.0.113.16")
	low := netip.MustParseAddr("203.0.113.17")
	t0 := time.Unix(1700000000, 0)
	// Both bursts have already finished: ActiveConnections is zero at the tick.
	// Their rolling-window slot efficiency is valid evidence for a persistent
	// destination route, so the high-CE target must still be promoted.
	first := map[netip.Addr]telemetry.IPStats{high: obs(0, 2000, true), low: obs(0, 100, true)}
	d := ctrl.Evaluate(t0, snap(t0, true, first), nil, nil)
	if len(d.Add) != 0 || d.CFEst != 0 {
		t.Fatalf("first cycle: adds=%v cf=%v, want no add and no active capacity estimate", d.Add, d.CFEst)
	}
	t1 := t0.Add(30 * time.Second)
	d = ctrl.Evaluate(t1, snap(t1, true, first), nil, nil)
	if len(d.Add) != 1 || d.Add[0] != high {
		t.Fatalf("completed burst should promote by efficiency, got %v", d.Add)
	}
	if d.Emergency || d.CFEst != 0 {
		t.Fatalf("inactive flows must not be charged as active connections: %+v", d)
	}
}

func TestGuardedFastSlotsReplaceOwnedActiveOnlyEstimate(t *testing.T) {
	cfg := testConfig()
	cfg.TargetConnections = 2200
	cfg.HardLimitEsts = 2700
	ctrl := New(cfg, zeroPID())
	ip := netip.MustParseAddr("203.0.113.90")
	baseline := netip.MustParseAddr("1.1.1.1")
	now := time.Unix(1700000000, 0)
	s := snap(now, true, map[netip.Addr]telemetry.IPStats{ip: obs(500, 100, true)})
	// 240 raw occupied F slots, rounded up by 1.25 => 300 guard. The old
	// estimate would have used 500 active owned connections plus ignored the
	// pre-existing F baseline entirely.
	s.Slots = telemetry.SlotStats{Configured: true, FastInterfaceID: 16, RawTotal: 240, Guarded: 300}
	d := ctrl.Evaluate(now, s, []netip.Addr{ip}, []netip.Addr{baseline})
	if d.CFEst != 300 || d.Error <= 0.86 || d.Error >= 0.87 {
		t.Fatalf("guard estimate not used as C_F_est: %+v", d)
	}
	// Crossing the hard limit is detected from total F slots even when only
	// a small subset of owned targets happens to have IPFIX-active flows.
	s.Slots = telemetry.SlotStats{Configured: true, RawTotal: 2200, Guarded: 2750}
	d = ctrl.Evaluate(now.Add(30*time.Second), s, []netip.Addr{ip}, nil)
	if !d.Emergency || len(d.Add) != 0 {
		t.Fatalf("guarded F saturation did not stop admissions: %+v", d)
	}
}

func TestLegacyActiveEstimateStillUsedWithoutSlotConfiguration(t *testing.T) {
	cfg := testConfig()
	ctrl := New(cfg, zeroPID())
	ip := netip.MustParseAddr("203.0.113.91")
	now := time.Unix(1700000000, 0)
	d := ctrl.Evaluate(now, snap(now, true, map[netip.Addr]telemetry.IPStats{ip: obs(7, 100, true)}), []netip.Addr{ip}, nil)
	if d.CFEst != 7 {
		t.Fatalf("dry-run legacy fallback changed: %+v", d)
	}
}

func TestHysteresisPressureRetiresLowEfficiencyActiveRoute(t *testing.T) {
	cfg := testConfig()
	ctrl := New(cfg, zeroPID())
	dip := netip.MustParseAddr("203.0.113.11")
	t0 := time.Unix(1700000000, 0)
	owned := []netip.Addr{dip}
	below := map[netip.Addr]telemetry.IPStats{dip: obs(120, 750, true)} // 120 >= target 100; below cutoff*0.8=800
	d := ctrl.Evaluate(t0, snap(t0, true, below), owned, nil)
	if !d.Pressure || len(d.Remove) != 0 {
		t.Fatalf("min dwell: pressure=%v removed=%v", d.Pressure, d.Remove)
	}
	t1 := t0.Add(61 * time.Second)
	d = ctrl.Evaluate(t1, snap(t1, true, below), owned, nil)
	if len(d.Remove) != 0 {
		t.Fatalf("removed on first below-threshold cycle: %v", d.Remove)
	}
	t2 := t1.Add(30 * time.Second)
	d = ctrl.Evaluate(t2, snap(t2, true, below), owned, nil)
	// The route is still active. Revoking its /32 redirects only new flows;
	// established flows are left alone and the slots drain naturally.
	if len(d.Remove) != 1 || d.Remove[0] != dip {
		t.Fatalf("sustained pressure should retire confirmed low-CE destination, got %v", d.Remove)
	}
	var pending bool
	for _, m := range ctrl.Members() {
		if m.IP == dip {
			pending = m.EvictPending
			if m.EvictStreak != 2 {
				t.Fatalf("evict streak=%d, want 2", m.EvictStreak)
			}
		}
	}
	if !pending {
		t.Fatal("route was not marked evict pending")
	}
}

func TestEfficiencyRecoveryCancelsPendingEviction(t *testing.T) {
	cfg := testConfig()
	ctrl := New(cfg, zeroPID())
	dip := netip.MustParseAddr("203.0.113.12")
	t0 := time.Unix(1700000000, 0)
	owned := []netip.Addr{dip}
	below := map[netip.Addr]telemetry.IPStats{dip: obs(120, 700, true)}
	ctrl.Evaluate(t0, snap(t0, true, below), owned, nil)
	if d := ctrl.Evaluate(t0.Add(61*time.Second), snap(t0.Add(61*time.Second), true, below), owned, nil); len(d.Remove) != 0 {
		t.Fatalf("removed before recovery: %v", d.Remove)
	}
	t2 := t0.Add(91 * time.Second)
	recovered := map[netip.Addr]telemetry.IPStats{dip: obs(120, 900, true)}
	ctrl.Evaluate(t2, snap(t2, true, recovered), owned, nil)
	for _, m := range ctrl.Members() {
		if m.IP == dip && (m.EvictStreak != 0 || m.EvictPending) {
			t.Fatalf("recovery did not clear eviction state: %+v", m)
		}
	}
	t3 := t2.Add(30 * time.Second)
	d := ctrl.Evaluate(t3, snap(t3, true, below), owned, nil)
	if len(d.Remove) != 0 {
		t.Fatalf("eviction progressed without a new confirmation streak: %v", d.Remove)
	}
}

func TestIdleRouteRetainedWithoutPressureAndMaxAddsPerCycle(t *testing.T) {
	cfg := testConfig()
	cfg.IdleRetention = config.Duration{Duration: 60 * time.Second}
	cfg.PromoteTicks = 1
	cfg.MaxAddsPerCycle = 1
	ctrl := New(cfg, zeroPID())
	ownedIP := netip.MustParseAddr("203.0.113.13")
	d1 := netip.MustParseAddr("203.0.113.14")
	d2 := netip.MustParseAddr("203.0.113.15")
	t0 := time.Unix(1700000000, 0)
	owned := []netip.Addr{ownedIP}
	active := map[netip.Addr]telemetry.IPStats{
		ownedIP: obs(1, 2000, true), d1: obs(1, 2000, true), d2: obs(1, 3000, true),
	}
	ctrl.Evaluate(t0, snap(t0, true, active), owned, nil) // adopt + first streak, add capped to d2
	ctrlAdd := New(cfg, zeroPID())
	dec := ctrlAdd.Evaluate(t0, snap(t0, true, active), nil, nil)
	if len(dec.Add) != 1 || dec.Add[0] != d2 {
		t.Fatalf("max adds per cycle or ordering wrong: %v", dec.Add)
	}
	for _, at := range []time.Time{t0.Add(30 * time.Second), t0.Add(61 * time.Second), t0.Add(24 * time.Hour)} {
		dec = ctrl.Evaluate(at, snap(at, true, map[netip.Addr]telemetry.IPStats{ownedIP: obs(0, 0, false)}), owned, nil)
		if len(dec.Remove) != 0 {
			t.Fatalf("idle managed route removed without pressure at %v: %v", at.Sub(t0), dec.Remove)
		}
	}
	var managed bool
	for _, m := range ctrl.Members() {
		if m.IP == ownedIP {
			managed = m.Managed
			if m.EvictPending || m.EvictStreak != 0 {
				t.Fatalf("idle route acquired eviction state without pressure: %+v", m)
			}
		}
	}
	if !managed {
		t.Fatal("idle managed route state was discarded")
	}
}

func creditSnapshot(at time.Time, stats map[netip.Addr]telemetry.IPStats, delivered map[netip.Addr]telemetry.DeliveredBytes) telemetry.Snapshot {
	s := snap(at, true, stats)
	s.Delivered = delivered
	return s
}

func closeEnough(a, b, eps float64) bool { return math.Abs(a-b) <= eps }

func memberCredit(t *testing.T, ctrl *Controller, ip netip.Addr) float64 {
	t.Helper()
	for _, m := range ctrl.Members() {
		if m.IP == ip {
			return m.CreditBytes
		}
	}
	t.Fatalf("member %s not found", ip)
	return 0
}

func TestCapacityEvictsLeastDecayedCreditEvenIfNewer(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRoutes = 2
	cfg.MaxRemovesPerCycle = 1
	cfg.PromoteTicks = 1
	ctrl := New(cfg, zeroPID())
	a := netip.MustParseAddr("203.0.113.20")
	b := netip.MustParseAddr("203.0.113.21")
	cand := netip.MustParseAddr("203.0.113.22")
	owned := []netip.Addr{a, b}
	t0 := time.Unix(1700000000, 0)
	delivered := map[netip.Addr]telemetry.DeliveredBytes{
		a: {Total: 2000, Epoch: 1}, b: {Total: 20, Epoch: 1},
	}
	ctrl.Evaluate(t0, creditSnapshot(t0, map[netip.Addr]telemetry.IPStats{a: obs(1, 2000, true)}, delivered), owned, nil)
	// b was active more recently (LRU would keep it), but contributed far less.
	tMid := t0.Add(10 * time.Second)
	ctrl.Evaluate(tMid, creditSnapshot(tMid, map[netip.Addr]telemetry.IPStats{a: obs(0, 0, false), b: obs(1, 2000, true)}, delivered), owned, nil)
	t1 := t0.Add(30 * time.Second)
	dec := ctrl.Evaluate(t1, creditSnapshot(t1, map[netip.Addr]telemetry.IPStats{cand: obs(1, 3000, true)}, delivered), owned, nil)
	if len(dec.Add) != 0 {
		t.Fatalf("must not add while pool full: %v", dec.Add)
	}
	if len(dec.Remove) != 1 || dec.Remove[0] != b {
		t.Fatalf("expected low-credit newer route %s removed, got %v", b, dec.Remove)
	}
	// Only after the removal is reflected in verified ownership can admission proceed.
	t2 := t1.Add(30 * time.Second)
	// b returns with the same live telemetry epoch. Its old 20-byte credit must
	// stay cleared; only the new 10-byte delta is accrued, never the full 30.
	delivered[b] = telemetry.DeliveredBytes{Total: 30, Epoch: 1}
	dec = ctrl.Evaluate(t2, creditSnapshot(t2, map[netip.Addr]telemetry.IPStats{b: obs(0, 0, false), cand: obs(1, 3000, true)}, delivered), []netip.Addr{a}, nil)
	if len(dec.Add) != 1 || dec.Add[0] != cand || len(dec.Remove) != 0 {
		t.Fatalf("candidate not admitted after credit eviction: add=%v remove=%v", dec.Add, dec.Remove)
	}
	if got := memberCredit(t, ctrl, b); !closeEnough(got, 10, 1e-6) {
		t.Fatalf("evicted route credit was not reset on re-observation: got %v want 10", got)
	}

	// Active routes are never capacity victims, regardless of credit or age.
	cfg2 := cfg
	ctrl2 := New(cfg2, zeroPID())
	stats := map[netip.Addr]telemetry.IPStats{a: obs(3, 2000, true), b: obs(4, 2000, true), cand: obs(1, 3000, true)}
	ctrl2.Evaluate(t0, snap(t0, true, stats), owned, nil)
	dec = ctrl2.Evaluate(t1, snap(t1, true, stats), owned, nil)
	if len(dec.Remove) != 0 || len(dec.Add) != 0 {
		t.Fatalf("active pool must neither add nor capacity-evict: add=%v remove=%v", dec.Add, dec.Remove)
	}
}

func TestCapacityDoesNotEvictWhileConcurrencyPressure(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRoutes = 2
	cfg.PromoteTicks = 1
	ctrl := New(cfg, zeroPID())
	a := netip.MustParseAddr("203.0.113.23")
	b := netip.MustParseAddr("203.0.113.24")
	cand := netip.MustParseAddr("203.0.113.25")
	owned := []netip.Addr{a, b}
	t0 := time.Unix(1700000000, 0)
	delivered := map[netip.Addr]telemetry.DeliveredBytes{a: {Total: 1, Epoch: 1}, b: {Total: 999999, Epoch: 1}}
	stats := map[netip.Addr]telemetry.IPStats{a: obs(0, 0, false), b: obs(120, 2000, true), cand: obs(1, 3000, true)}
	dec := ctrl.Evaluate(t0, creditSnapshot(t0, stats, delivered), owned, nil)
	if !dec.Pressure || len(dec.Remove) != 0 || len(dec.Add) != 0 {
		t.Fatalf("pressure must freeze admissions and pool-full eviction: %+v", dec)
	}
	// Occupancy returns below target: only now is low-credit idle a removed for cand.
	t1 := t0.Add(30 * time.Second)
	stats[b] = obs(50, 2000, true)
	dec = ctrl.Evaluate(t1, creditSnapshot(t1, stats, delivered), owned, nil)
	if dec.Pressure || len(dec.Add) != 0 || len(dec.Remove) != 1 || dec.Remove[0] != a {
		t.Fatalf("expected one idle credit eviction after recovery: %+v", dec)
	}
}

func TestEmergencySheddingLowestEfficiencyAndSwitch(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRemovesPerCycle = 1
	ctrl := New(cfg, zeroPID())
	low := netip.MustParseAddr("203.0.113.30")
	high := netip.MustParseAddr("203.0.113.31")
	t0 := time.Unix(1700000000, 0)
	owned := []netip.Addr{high, low}
	stats := map[netip.Addr]telemetry.IPStats{low: obs(80, 10, true), high: obs(60, 500, true)} // 140 >= hard 130
	d := ctrl.Evaluate(t0, snap(t0, true, stats), owned, nil)
	if !d.Emergency || len(d.Remove) != 1 || d.Remove[0] != low {
		t.Fatalf("emergency shed wrong: emergency=%t remove=%v cf=%v", d.Emergency, d.Remove, d.CFEst)
	}
	if len(d.Add) != 0 {
		t.Fatalf("emergency must stop adds: %v", d.Add)
	}
	cfg.EmergencyShed = false
	ctrl2 := New(cfg, zeroPID())
	d = ctrl2.Evaluate(t0, snap(t0, true, stats), owned, nil)
	if !d.Emergency || len(d.Remove) != 0 || len(d.Add) != 0 {
		t.Fatalf("emergency_shed=false should only stop adds: %+v", d)
	}
	// Below the hard limit normal logic resumes with no emergency.
	d = ctrl.Evaluate(t0.Add(30*time.Second), snap(t0.Add(30*time.Second), true, map[netip.Addr]telemetry.IPStats{high: obs(20, 500, true), low: obs(20, 10, true)}), owned, nil)
	if d.Emergency {
		t.Fatalf("emergency should clear below hard limit: cf=%v", d.CFEst)
	}
}

func TestPIDDirectionSlewDeadbandFreezeAndResume(t *testing.T) {
	cfg := testConfig()
	pid := config.Default().PID
	ctrl := New(cfg, pid)
	t0 := time.Unix(1700000000, 0)
	d := ctrl.Evaluate(t0, snap(t0, true, nil), nil, nil)
	if d.Error <= 0 || d.U <= 0 || d.U > pid.MaxOutputStep+1e-9 {
		t.Fatalf("under target should relax cutoff gradually, got error=%v u=%v", d.Error, d.U)
	}
	if d.Cutoff >= cfg.BaseCutoffBytesPerConnSec {
		t.Fatalf("cutoff did not decrease: %v", d.Cutoff)
	}
	// A measured jump from 0 to 90 (headroom 10%) gives negative derivative
	// damping: it lowers u relative to an otherwise identical static error.
	d = ctrl.Evaluate(t0.Add(30*time.Second), snap(t0.Add(30*time.Second), true, nil), nil, nil) // keep history, CF=0 again
	prevU := d.U
	// Freeze while telemetry is unhealthy; values must not move.
	dFrozen := ctrl.Evaluate(t0.Add(60*time.Second), snap(t0.Add(60*time.Second), false, map[netip.Addr]telemetry.IPStats{netip.MustParseAddr("203.0.113.50"): obs(90, 2000, true)}), nil, nil)
	if dFrozen.U != prevU || dFrozen.Fresh || len(dFrozen.Add) != 0 {
		t.Fatalf("PID not frozen on degraded telemetry: %+v", dFrozen)
	}
	// Resume: derivative is reset (no kick); integral stays bounded.
	dResume := ctrl.Evaluate(t0.Add(90*time.Second), snap(t0.Add(90*time.Second), true, nil), nil, nil)
	if dResume.Derivative != 0 {
		t.Fatalf("resume derivative not reset: %v", dResume.Derivative)
	}
	if math.Abs(dResume.Integral) > pid.IntegralLimit+1e-9 || math.Abs(dResume.U) > pid.OutputLimit+1e-9 {
		t.Fatalf("PID limits violated: integral=%v u=%v", dResume.Integral, dResume.U)
	}
	// Deadband holds output exactly.
	pid2 := config.Default().PID
	pid2.Deadband = 0.1
	ctrl2 := New(cfg, pid2)
	_ = ctrl2.Evaluate(t0, snap(t0, true, nil), nil, nil)
	before := ctrl2.LastDecision()
	dip := netip.MustParseAddr("203.0.113.60")
	stats := map[netip.Addr]telemetry.IPStats{dip: obs(95, 2000, true)}
	held := ctrl2.Evaluate(t0.Add(30*time.Second), snap(t0.Add(30*time.Second), true, stats), []netip.Addr{dip}, nil)
	if math.Abs(held.U-before.U) > 1e-12 || held.Integral != before.Integral || held.Derivative != 0 {
		t.Fatalf("deadband did not hold output: before=%+v held=%+v", before, held)
	}
}

func TestRouteCreditDecaysByHalfLifeAndHandlesEpochReset(t *testing.T) {
	cfg := testConfig()
	cfg.RouteCreditHalfLife = config.Duration{Duration: 60 * time.Second}
	ctrl := New(cfg, zeroPID())
	ip := netip.MustParseAddr("203.0.113.30")
	owned := []netip.Addr{ip}
	t0 := time.Unix(1700000000, 0)
	stats := map[netip.Addr]telemetry.IPStats{ip: obs(1, 2000, true)}
	d := map[netip.Addr]telemetry.DeliveredBytes{ip: {Total: 1000, Epoch: 7}}
	ctrl.Evaluate(t0, creditSnapshot(t0, stats, d), owned, nil)
	if got := memberCredit(t, ctrl, ip); !closeEnough(got, 1000, 1e-6) {
		t.Fatalf("initial credit=%v, want 1000", got)
	}
	t1 := t0.Add(60 * time.Second)
	ctrl.Evaluate(t1, creditSnapshot(t1, stats, d), owned, nil)
	if got := memberCredit(t, ctrl, ip); !closeEnough(got, 500, 1e-6) {
		t.Fatalf("one half-life credit=%v, want 500", got)
	}
	// Same epoch: only the additive delta (1600-1000=600) accrues; 1000 decays
	// by two half-lives to 250, then +600 => 850. Replaying the total does not double count.
	t2 := t0.Add(120 * time.Second)
	d[ip] = telemetry.DeliveredBytes{Total: 1600, Epoch: 7}
	ctrl.Evaluate(t2, creditSnapshot(t2, stats, d), owned, nil)
	if got := memberCredit(t, ctrl, ip); !closeEnough(got, 850, 1e-6) {
		t.Fatalf("incremental credit=%v, want 850", got)
	}
	t3 := t0.Add(180 * time.Second)
	ctrl.Evaluate(t3, creditSnapshot(t3, stats, d), owned, nil)
	if got := memberCredit(t, ctrl, ip); !closeEnough(got, 425, 1e-6) {
		t.Fatalf("duplicate report or no-byte interval changed credit: %v, want 425", got)
	}
	// A new epoch means the idle telemetry counter was pruned. Its fresh total
	// is added from zero: 850 decays two more half-lives to 212.5, then +200.
	t4 := t0.Add(240 * time.Second)
	d[ip] = telemetry.DeliveredBytes{Total: 200, Epoch: 8}
	ctrl.Evaluate(t4, creditSnapshot(t4, stats, d), owned, nil)
	if got := memberCredit(t, ctrl, ip); !closeEnough(got, 412.5, 1e-6) {
		t.Fatalf("new epoch credit=%v, want 412.5", got)
	}
}

func TestPressureClearedBeforeConfirmationCancelsRetirement(t *testing.T) {
	cfg := testConfig()
	ctrl := New(cfg, zeroPID())
	ip := netip.MustParseAddr("203.0.113.31")
	owned := []netip.Addr{ip}
	t0 := time.Unix(1700000000, 0)
	stats := map[netip.Addr]telemetry.IPStats{ip: obs(120, 750, true)}
	ctrl.Evaluate(t0, snap(t0, true, stats), owned, nil)
	t1 := t0.Add(61 * time.Second)
	ctrl.Evaluate(t1, snap(t1, true, stats), owned, nil)
	// Pressure lifts before the pending hysteresis completes; prior pressure
	// must not cause a later retirement without fresh sustained evidence.
	t2 := t1.Add(30 * time.Second)
	stats[ip] = obs(20, 750, true)
	dec := ctrl.Evaluate(t2, snap(t2, true, stats), owned, nil)
	if dec.Pressure || len(dec.Remove) != 0 {
		t.Fatalf("retired after pressure cleared: %+v", dec)
	}
	for _, m := range ctrl.Members() {
		if m.IP == ip && (m.EvictPending || m.EvictStreak != 0) {
			t.Fatalf("retirement state not cancelled: %+v", m)
		}
	}
}

func TestCapacityFreesOnlyNeededIdleSlotsByCredit(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRoutes = 3
	cfg.MaxRemovesPerCycle = 4
	cfg.MaxAddsPerCycle = 8
	cfg.PromoteTicks = 1
	ctrl := New(cfg, zeroPID())
	a := netip.MustParseAddr("203.0.113.41")
	b := netip.MustParseAddr("203.0.113.42")
	c := netip.MustParseAddr("203.0.113.43")
	d := netip.MustParseAddr("203.0.113.44")
	owned := []netip.Addr{a, b, c}
	stats := map[netip.Addr]telemetry.IPStats{d: obs(1, 3000, true)}
	delivered := map[netip.Addr]telemetry.DeliveredBytes{
		a: {Total: 10, Epoch: 1}, b: {Total: 20, Epoch: 1}, c: {Total: 3000, Epoch: 1},
	}
	t0 := time.Unix(1700000000, 0)
	dec := ctrl.Evaluate(t0, creditSnapshot(t0, stats, delivered), owned, nil)
	if len(dec.Add) != 0 || len(dec.Remove) != 1 || dec.Remove[0] != a {
		t.Fatalf("pool full should evict only the one needed lowest-credit idle route: add=%v remove=%v", dec.Add, dec.Remove)
	}
}
