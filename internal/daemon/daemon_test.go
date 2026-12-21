package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"rosflowd/internal/config"
	"rosflowd/internal/netflow"
	"rosflowd/internal/routes"
	"rosflowd/internal/telemetry"
)

const testComment = "rosflowd:elephant:v1"

type fakeRM struct {
	mu         sync.Mutex
	owned      []routes.Route
	foreign    []routes.Route
	nextID     int
	ownedErr   error
	defaults   []routes.Route
	defaultsEr error
	outcomes   map[netip.Addr]routes.AddResult
	addErrs    map[netip.Addr]error
	delErrs    map[string]error
	addCalls   []netip.Addr
	delCalls   []string
}

func newFakeRM(owned ...routes.Route) *fakeRM {
	return &fakeRM{
		owned: append([]routes.Route(nil), owned...), nextID: len(owned) + 1,
		outcomes: make(map[netip.Addr]routes.AddResult), addErrs: make(map[netip.Addr]error), delErrs: make(map[string]error),
	}
}

func (f *fakeRM) Owned(context.Context) ([]routes.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ownedErr != nil {
		return nil, f.ownedErr
	}
	return append([]routes.Route(nil), f.owned...), nil
}

func (f *fakeRM) Defaults(context.Context) ([]routes.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.defaultsEr != nil {
		return nil, f.defaultsEr
	}
	return append([]routes.Route(nil), f.defaults...), nil
}

func (f *fakeRM) CheckAndAdd(_ context.Context, ip netip.Addr) (routes.AddResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addCalls = append(f.addCalls, ip)
	if err := f.addErrs[ip]; err != nil {
		return routes.AddResult{}, err
	}
	if res, ok := f.outcomes[ip]; ok {
		return res, nil
	}
	// Refuse duplicates like RouterOS would; tests seed anomalies explicitly.
	for _, r := range f.owned {
		if r.DstAddress == ip.String()+"/32" {
			return routes.AddResult{Outcome: routes.Conflict, Detail: "duplicate in fake"}, nil
		}
	}
	id := fmt.Sprintf("*%d", f.nextID)
	f.nextID++
	f.owned = append(f.owned, routes.Route{
		ID: id, DstAddress: ip.String() + "/32", Gateway: "pppoe-outF",
		RoutingTable: "main", Comment: testComment,
	})
	return routes.AddResult{Outcome: routes.Added, Detail: "fake add"}, nil
}

func (f *fakeRM) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delCalls = append(f.delCalls, id)
	if err := f.delErrs[id]; err != nil {
		return err
	}
	for i, r := range f.owned {
		if r.ID == id {
			f.owned = append(f.owned[:i], f.owned[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("route %s not found", id)
}

func (f *fakeRM) counts() (adds, dels int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.addCalls), len(f.delCalls)
}

func fixedRoute(id, ip, gw, comment string) routes.Route {
	return routes.Route{ID: id, DstAddress: ip + "/32", Gateway: gw, RoutingTable: "main", Comment: comment}
}

type harness struct {
	t    *testing.T
	d    *Daemon
	fake *fakeRM
	tel  *telemetry.Telemetry
	now  time.Time
	seq  uint32
	cfg  config.Config
}

func zeroPID() config.PIDConfig {
	p := config.Default().PID
	p.KP, p.KI, p.KD = 0, 0, 0
	return p
}

func newHarness(t *testing.T, fake *fakeRM, mutate func(*config.Config)) *harness {
	t.Helper()
	cfg := config.Default()
	cfg.Router.URL = "https://192.168.88.1"
	cfg.Router.Username = "rosflowd"
	cfg.Router.PasswordEnv = "ROSFLOW_SECRET"
	cfg.Telemetry.Window = config.Duration{Duration: 120 * time.Second}
	cfg.Telemetry.Warmup = config.Duration{}
	cfg.Telemetry.StaleAfter = config.Duration{Duration: 60 * time.Second}
	cfg.Telemetry.CandidateCIDRs = []string{"0.0.0.0/0"}
	cfg.Telemetry.MinWindowBytes = 0
	cfg.Telemetry.MinConnectionSeconds = 0
	cfg.Telemetry.ExpectedFlowActiveTimeout = config.Duration{Duration: 10 * time.Second}
	cfg.Telemetry.ExpectedFlowInactiveTimeout = config.Duration{Duration: 5 * time.Second}
	cfg.Control.Interval = config.Duration{Duration: 30 * time.Second}
	cfg.Control.TargetConnections = 100
	cfg.Control.HardLimitEsts = 130
	cfg.Control.BaseCutoffBytesPerConnSec = 1000
	cfg.Control.PromoteTicks = 1
	cfg.Control.EvictTicks = 1
	cfg.Control.MinDwell = config.Duration{Duration: 30 * time.Second}
	cfg.Control.IdleRetention = config.Duration{Duration: 30 * time.Second}
	cfg.Control.MaxAddsPerCycle = 8
	cfg.Control.MaxRemovesPerCycle = 4
	cfg.Control.MaxRoutes = 100
	cfg.Control.FastGateway = "pppoe-outF"
	cfg.Control.RouteComment = testComment
	cfg.PID = zeroPID()
	cfg.DryRun = false
	cfg.Telemetry.FastInterfaceID = 16
	cfg.StatusListen = ""
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test config invalid: %v", err)
	}
	cand, _ := telemetry.ParsePrefixes(cfg.Telemetry.CandidateCIDRs)
	excl, _ := telemetry.ParsePrefixes(cfg.Telemetry.ExcludeCIDRs)
	h := &harness{t: t, fake: fake, now: time.Unix(1700000000, 0)}
	h.now = time.Unix(1700000000, 0)
	tel, err := telemetry.New(telemetry.Config{
		Window: cfg.Telemetry.Window.Duration, StaleAfter: cfg.Telemetry.StaleAfter.Duration,
		ActiveTimeout:   cfg.Telemetry.ExpectedFlowActiveTimeout.Duration,
		InactiveTimeout: cfg.Telemetry.ExpectedFlowInactiveTimeout.Duration,
		MinWindowBytes:  cfg.Telemetry.MinWindowBytes, MinConnectionSeconds: cfg.Telemetry.MinConnectionSeconds,
		CandidatePrefixes: cand, ExcludePrefixes: excl,
		FastInterfaceID: cfg.Telemetry.FastInterfaceID, SlotUDPHold: cfg.Telemetry.SlotUDPHold.Duration,
		SlotTCPEstablishedHold: cfg.Telemetry.SlotTCPEstablishedHold.Duration, SlotTCPClosingHold: cfg.Telemetry.SlotTCPClosingHold.Duration,
		SlotTCPHandshakeHold: cfg.Telemetry.SlotTCPHandshakeHold.Duration, SlotICMPHold: cfg.Telemetry.SlotICMPHold.Duration,
		SlotOtherHold: cfg.Telemetry.SlotOtherHold.Duration, SlotSafetyFactor: cfg.Telemetry.SlotSafetyFactor, SlotGuardMargin: cfg.Telemetry.SlotGuardMargin,
	}, h.now)
	if err != nil {
		t.Fatal(err)
	}
	h.tel = tel
	logger := slog.New(slog.NewTextHandler(ioDiscard{}, &slog.HandlerOptions{Level: slog.LevelError}))
	d, err := New(Options{Config: cfg, Telemetry: tel, Routes: fake, Logger: logger, Now: func() time.Time { return h.now }, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	h.d, h.cfg = d, cfg
	return h
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }

// feedDownload emits one IPFIX data message for download flow D232 -> client.
func (h *harness) feedDownload(now time.Time, src string, dur time.Duration, octets uint64) {
	h.feedDownloadOn(now, src, dur, octets, 0)
}

// feedFastDownload marks the record as entering/leaving the fast WAN so the
// passive slot guard also sees it. Used by pressure-gated retirement tests.
func (h *harness) feedFastDownload(now time.Time, src string, dur time.Duration, octets uint64) {
	h.feedDownloadOn(now, src, dur, octets, h.cfg.Telemetry.FastInterfaceID)
}

func (h *harness) feedDownloadOn(now time.Time, src string, dur time.Duration, octets uint64, iface uint32) {
	h.t.Helper()
	h.seq++
	start := now.Add(-dur)
	rec := netflow.Record{
		DomainID: 1, SrcAddress: netip.MustParseAddr(src), DstAddress: netip.MustParseAddr("192.168.1.50"),
		SrcPort: 443, DstPort: 50000, Protocol: 6, Octets: octets,
		IngressInterface: iface,
		StartMillis:      uint64(start.UnixMilli()), EndMillis: uint64(now.UnixMilli()), HasStart: true, HasEnd: true,
	}
	msg := netflow.Message{Version: netflow.VersionIPFIX, Sequence: h.seq, DomainID: 1, DataRecords: 1, Records: []netflow.Record{rec}}
	h.tel.ObserveMessage("router", msg, now)
}
func (h *harness) tick(at time.Time) Status {
	h.t.Helper()
	h.now = at
	h.d.ControlTick(context.Background(), at)
	h.d.mu.RLock()
	defer h.d.mu.RUnlock()
	return h.d.status
}

func statusIP(st Status, ip string) (IPStatus, bool) {
	for _, x := range st.IPs {
		if x.IP == ip {
			return x, true
		}
	}
	return IPStatus{}, false
}

func TestControlTickPromotesAndInstallsManagedRoute(t *testing.T) {
	fake := newFakeRM()
	h := newHarness(t, fake, nil)
	t0 := h.now
	const d = "203.0.113.10"
	h.feedDownload(t0, d, 5*time.Second, 10000) // CE = 2000 B/conn-s > cutoff 1000
	st := h.tick(t0)
	if st.WarmingUp || !st.Telemetry.Healthy || !st.PID.Fresh {
		t.Fatalf("status not fresh: warm=%t healthy=%t reasons=%v", st.WarmingUp, st.Telemetry.Healthy, st.Telemetry.Reasons)
	}
	if len(st.Routes.PendingAdd) != 1 || st.Routes.PendingAdd[0] != d {
		t.Fatalf("pending add=%v want [%s]", st.Routes.PendingAdd, d)
	}
	fake.mu.Lock()
	if len(fake.owned) != 1 {
		t.Fatalf("fake owned=%+v", fake.owned)
	}
	got := fake.owned[0]
	fake.mu.Unlock()
	if got.DstAddress != d+"/32" || got.Gateway != "pppoe-outF" || got.RoutingTable != "main" || got.Comment != testComment {
		t.Fatalf("added route fields wrong: %+v", got)
	}
	if st.Routes.Counters.Added != 1 || st.Routes.ValidManaged != 0 {
		t.Fatalf("unexpected counters/status on add cycle: %+v", st.Routes)
	}
	ip, ok := statusIP(st, d)
	if !ok || !ip.Eligible || ip.ActiveConnections != 1 || ip.WindowBytes != 10000 {
		t.Fatalf("IP status wrong: %+v ok=%t", ip, ok)
	}
	// Next cycle sees and validates the tagged route, adopts it, and does not re-add.
	st = h.tick(t0.Add(30 * time.Second))
	if st.Routes.ValidManaged != 1 || st.Routes.TaggedInstalled != 1 {
		t.Fatalf("route not adopted as valid managed: %+v", st.Routes)
	}
	if adds, dels := fake.counts(); adds != 1 || dels != 0 {
		t.Fatalf("unexpected operation counts adds=%d dels=%d", adds, dels)
	}
	ip, _ = statusIP(st, d)
	if !ip.Owned || !ip.Managed {
		t.Fatalf("IP not marked owned/managed after adoption: %+v", ip)
	}
}

func TestControlTickConflictAndSatisfiedForeignNeverMutated(t *testing.T) {
	const d = "203.0.113.11"
	foreign := fixedRoute("*foreign", d, "other-wan-gateway", "manual-policy")
	fake := newFakeRM()
	fake.foreign = append(fake.foreign, foreign)
	fake.outcomes[netip.MustParseAddr(d)] = routes.AddResult{Outcome: routes.Conflict, Detail: "untagged route *foreign via other-wan-gateway"}
	h := newHarness(t, fake, nil)
	t0 := h.now
	h.feedDownload(t0, d, 5*time.Second, 10000)
	st := h.tick(t0)
	if st.Routes.Counters.Conflicts != 1 || st.Routes.Counters.Errors != 0 {
		t.Fatalf("conflict counters wrong: %+v", st.Routes.Counters)
	}
	fake.mu.Lock()
	if len(fake.owned) != 0 || len(fake.foreign) != 1 || fake.foreign[0] != foreign {
		t.Fatalf("foreign route or owned routes changed: owned=%+v foreign=%+v", fake.owned, fake.foreign)
	}
	fake.mu.Unlock()
	if adds, dels := fake.counts(); adds != 1 || dels != 0 {
		t.Fatalf("expected one attempted add and zero deletes, got adds=%d dels=%d", adds, dels)
	}

	// Already-satisfied foreign route: no PUT, count conservatively in extra_on_f.
	d2 := "203.0.113.12"
	fake2 := newFakeRM()
	fake2.outcomes[netip.MustParseAddr(d2)] = routes.AddResult{Outcome: routes.AlreadySatisfied, Detail: "foreign route points to F"}
	h2 := newHarness(t, fake2, nil)
	t0 = h2.now
	h2.feedDownload(t0, d2, 5*time.Second, 10000)
	st = h2.tick(t0)
	if st.Routes.Counters.Satisfied != 1 || st.Routes.Counters.Added != 0 {
		t.Fatalf("satisfied counters wrong: %+v", st.Routes.Counters)
	}
	fake2.mu.Lock()
	if len(fake2.owned) != 0 {
		t.Fatalf("already-satisfied destination was added: %+v", fake2.owned)
	}
	fake2.mu.Unlock()
	// Need a fresh telemetry record to remain healthy on the next cycle.
	h2.feedDownload(t0.Add(30*time.Second), "203.0.113.200", 5*time.Second, 10000)
	st = h2.tick(t0.Add(30 * time.Second))
	if st.Routes.ExtraOnF != 1 {
		t.Fatalf("extra_on_f=%d want 1", st.Routes.ExtraOnF)
	}
	if ip, ok := statusIP(st, d2); !ok || !ip.ExtraOnF {
		t.Fatalf("satisfied IP not reported as extra_on_f: %+v ok=%t", ip, ok)
	}
	// It must not be added again on later cycles.
	fake2.mu.Lock()
	d2Calls := 0
	for _, a := range fake2.addCalls {
		if a.String() == d2 {
			d2Calls++
		}
	}
	fake2.mu.Unlock()
	if d2Calls != 1 {
		t.Fatalf("already-satisfied destination checked again: calls=%d", d2Calls)
	}
}

func TestControlTickTaggedAnomalyIsNeverDeleted(t *testing.T) {
	const d = "203.0.113.13"
	anomaly := fixedRoute("*7", d, "wrong-gateway", testComment)
	fake := newFakeRM(anomaly)
	fake.outcomes[netip.MustParseAddr(d)] = routes.AddResult{Outcome: routes.Conflict, Detail: "tagged anomaly"}
	h := newHarness(t, fake, nil)
	t0 := h.now
	h.feedDownload(t0, d, 5*time.Second, 10000)
	st := h.tick(t0)
	if st.Routes.ValidManaged != 0 || st.Routes.TaggedInstalled != 1 {
		t.Fatalf("anomaly should not be valid managed: %+v", st.Routes)
	}
	if len(st.Routes.Anomalies) == 0 || !strings.Contains(strings.Join(st.Routes.Anomalies, " "), "expected") {
		t.Fatalf("expected gateway anomaly: %v", st.Routes.Anomalies)
	}
	fake.mu.Lock()
	if len(fake.owned) != 1 || fake.owned[0] != anomaly || len(fake.delCalls) != 0 {
		t.Fatalf("anomaly mutated: owned=%+v delCalls=%v", fake.owned, fake.delCalls)
	}
	fake.mu.Unlock()
	if st.Routes.Counters.Removed != 0 || st.Routes.Counters.Conflicts != 1 {
		t.Fatalf("counters wrong: %+v", st.Routes.Counters)
	}
}

func TestControlTickOwnedQueryErrorSkipsAllMutations(t *testing.T) {
	fake := newFakeRM()
	fake.ownedErr = errors.New("boom from REST")
	h := newHarness(t, fake, nil)
	t0 := h.now
	h.feedDownload(t0, "203.0.113.14", 5*time.Second, 10000)
	st := h.tick(t0)
	if st.Routes.LastSyncOK || !strings.Contains(st.Routes.LastError, "boom") {
		t.Fatalf("route error not surfaced: %+v", st.Routes)
	}
	if st.Routes.Counters.Errors != 1 {
		t.Fatalf("errors=%d want 1", st.Routes.Counters.Errors)
	}
	if adds, dels := fake.counts(); adds != 0 || dels != 0 {
		t.Fatalf("mutations occurred on ownership query error: adds=%d dels=%d", adds, dels)
	}
	if st.Routes.PendingAdd != nil || st.Routes.PendingRemove != nil {
		t.Fatalf("unexpected decisions on failed query: %+v", st.Routes)
	}
}

func TestIdleRouteRetainedWithoutConcurrencyPressure(t *testing.T) {
	const d = "203.0.113.15"
	owned := fixedRoute("*1", d, "pppoe-outF", testComment)
	anomaly := fixedRoute("*9", "203.0.113.16", "wrong-gateway", testComment)
	fake := newFakeRM(owned, anomaly)
	cfgMut := func(c *config.Config) {
		c.Control.IdleRetention = config.Duration{Duration: 30 * time.Second}
		c.Control.MinDwell = config.Duration{Duration: 30 * time.Second}
	}
	h := newHarness(t, fake, cfgMut)
	t0 := h.now
	// Unmarked flow is not F occupancy: guarded=0, so no pressure and no removal.
	h.feedDownload(t0, d, 5*time.Second, 10000)
	st := h.tick(t0)
	if st.Routes.ValidManaged != 1 || st.PID.Pressure {
		t.Fatalf("valid managed=%d pressure=%v anomalies=%v", st.Routes.ValidManaged, st.PID.Pressure, st.Routes.Anomalies)
	}
	for _, at := range []time.Time{t0.Add(20 * time.Second), t0.Add(31 * time.Second), t0.Add(24 * time.Hour)} {
		h.feedDownload(at, "203.0.113.201", 2*time.Second, 100) // keep telemetry fresh
		st = h.tick(at)
		if len(st.Routes.PendingRemove) != 0 || st.Routes.Counters.Removed != 0 {
			t.Fatalf("idle route removed without pressure at %v: pending=%v removed=%d", at.Sub(t0), st.Routes.PendingRemove, st.Routes.Counters.Removed)
		}
	}
	fake.mu.Lock()
	if len(fake.delCalls) != 0 || len(fake.owned) != 2 {
		t.Fatalf("route/accounting changed without pressure: dels=%v owned=%+v", fake.delCalls, fake.owned)
	}
	fake.mu.Unlock()
}

func TestPressureRetirementDeleteFailureIsRetried(t *testing.T) {
	const d = "203.0.113.17"
	owned := fixedRoute("*1", d, "pppoe-outF", testComment)
	fake := newFakeRM(owned)
	fake.delErrs["*1"] = errors.New("HTTP 500")
	cfgMut := func(c *config.Config) {
		c.Control.MinDwell = config.Duration{Duration: 30 * time.Second}
		c.Control.HardLimitEsts = 1000 // guarded209 is pressure but not emergency
		c.Telemetry.ExpectedFlowActiveTimeout = config.Duration{Duration: 2 * time.Second}
		c.Telemetry.ExpectedFlowInactiveTimeout = config.Duration{Duration: time.Second}
	}
	h := newHarness(t, fake, cfgMut)
	t0 := h.now
	h.feedFastDownload(t0, d, 5*time.Second, 10000)
	st := h.tick(t0)
	if !st.PID.Pressure || st.PID.Emergency || len(st.Routes.PendingRemove) != 0 {
		t.Fatalf("min-dwell pressure setup wrong: pid=%+v pending=%v", st.PID, st.Routes.PendingRemove)
	}
	// Wait until the high-CE burst is out of the window and its slot hold expired.
	t1 := t0.Add(130 * time.Second)
	h.feedFastDownload(t1, d, 5*time.Second, 100) // CE=20 B/conn-sec, well below cutoff
	st = h.tick(t1)
	if st.Routes.Counters.Removed != 0 || st.Routes.Counters.Errors != 1 || len(st.Routes.PendingRemove) != 1 {
		t.Fatalf("first confirmed low-CE retirement failed: pending=%v counters=%+v", st.Routes.PendingRemove, st.Routes.Counters)
	}
	fake.mu.Lock()
	if len(fake.owned) != 1 || len(fake.delCalls) != 1 {
		t.Fatalf("fake state after failed delete: owned=%+v dels=%v", fake.owned, fake.delCalls)
	}
	fake.mu.Unlock()
	// Next cycle still under pressure retries the same removal without breaking established flows.
	t2 := t1.Add(30 * time.Second)
	h.feedFastDownload(t2, d, 5*time.Second, 100)
	st = h.tick(t2)
	fake.mu.Lock()
	if len(fake.delCalls) != 2 || len(fake.owned) != 1 {
		t.Fatalf("delete not retried: owned=%+v dels=%v", fake.owned, fake.delCalls)
	}
	fake.mu.Unlock()
	if st.Routes.Counters.Errors != 2 || st.Routes.Counters.Removed != 0 {
		t.Fatalf("failed deletes accounting wrong: %+v", st.Routes.Counters)
	}
}

func TestDryRunAndWarmupNeverMutate(t *testing.T) {
	fake := newFakeRM()
	h := newHarness(t, fake, func(c *config.Config) { c.DryRun = true })
	t0 := h.now
	h.feedDownload(t0, "203.0.113.20", 5*time.Second, 10000)
	st := h.tick(t0)
	if !st.DryRun || len(st.Routes.PendingAdd) != 1 {
		t.Fatalf("dry run status wrong: %+v", st.Routes)
	}
	if adds, dels := fake.counts(); adds != 0 || dels != 0 {
		t.Fatalf("dry run mutated routes adds=%d dels=%d", adds, dels)
	}
	if st.Routes.Counters.Added != 0 {
		t.Fatalf("dry run counters changed: %+v", st.Routes.Counters)
	}

	fake2 := newFakeRM()
	h2 := newHarness(t, fake2, func(c *config.Config) {
		c.Telemetry.Warmup = config.Duration{Duration: 60 * time.Second}
		c.Telemetry.StaleAfter = config.Duration{Duration: 30 * time.Second}
	})
	t0 = h2.now
	h2.feedDownload(t0, "203.0.113.21", 5*time.Second, 10000)
	st = h2.tick(t0)
	if !st.WarmingUp || len(st.Routes.PendingAdd) != 0 {
		t.Fatalf("warmup should block decisions: warming=%t pending=%v", st.WarmingUp, st.Routes.PendingAdd)
	}
	if adds, _ := fake2.counts(); adds != 0 {
		t.Fatalf("warmup mutated routes: adds=%d", adds)
	}
}

func TestStatusAndHealthEndpoints(t *testing.T) {
	fake := newFakeRM()
	h := newHarness(t, fake, nil)
	t0 := h.now
	h.feedDownload(t0, "203.0.113.30", 5*time.Second, 10000)
	h.tick(t0)
	rec := httptest.NewRecorder()
	h.d.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/status code=%d", rec.Code)
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("/status JSON: %v", err)
	}
	if len(st.Routes.PendingAdd) != 1 || st.PID.Target != 100 || st.Telemetry.Diagnostics.RejectedTimestamps != 0 {
		t.Fatalf("unexpected status values: %+v", st)
	}
	var compact map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &compact); err != nil {
		t.Fatalf("compact status JSON: %v", err)
	}
	if _, hasIPs := compact["ips"]; hasIPs || len(st.IPs) != 0 || !strings.Contains(rec.Body.String(), "cutoff_bytes_per_conn_sec") {
		t.Fatalf("/status must omit the ip list by default: ips=%d body=%s", len(st.IPs), rec.Body.String())
	}
	// Legacy/full snapshot remains explicitly available for diagnostics.
	full := httptest.NewRecorder()
	h.d.handleStatus(full, httptest.NewRequest(http.MethodGet, "/status?full=1", nil))
	var fullStatus Status
	if err := json.Unmarshal(full.Body.Bytes(), &fullStatus); err != nil {
		t.Fatalf("/status?full=1 JSON: %v", err)
	}
	if _, ok := statusIP(fullStatus, "203.0.113.30"); !ok || !strings.Contains(full.Body.String(), "203.0.113.30") {
		t.Fatalf("/status?full=1 missing IP: %+v", fullStatus.IPs)
	}

	rec = httptest.NewRecorder()
	h.d.handleStatus(rec, httptest.NewRequest(http.MethodPost, "/status", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("/status POST code=%d", rec.Code)
	}

	// Fresh healthy telemetry + successful route snapshot -> 200.
	h.d.mu.Lock()
	h.d.routeOK = true
	h.d.mu.Unlock()
	rec = httptest.NewRecorder()
	h.d.handleHealthz(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz code=%d body=%s", rec.Code, rec.Body.String())
	}
	// Ownership query failure -> routeOK false, 503 until next success.
	fake.ownedErr = errors.New("down")
	h.feedDownload(h.now.Add(30*time.Second), "203.0.113.31", 5*time.Second, 100)
	h.tick(h.now.Add(30 * time.Second))
	rec = httptest.NewRecorder()
	h.d.handleHealthz(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/healthz degraded code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSSEStreamsInitialAndUpdatedStatus(t *testing.T) {
	fake := newFakeRM()
	h := newHarness(t, fake, nil)
	t0 := h.now
	h.feedDownload(t0, "203.0.113.30", 5*time.Second, 10000)
	h.tick(t0)

	srv := httptest.NewServer(http.HandlerFunc(h.d.handleEvents))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("SSE headers status=%d content-type=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	rd := bufio.NewReader(resp.Body)
	readEvent := func() (string, Status) {
		t.Helper()
		event, data := "", ""
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				t.Fatalf("read SSE event: %v (event=%q data=%q)", err, event, data)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if data == "" {
					continue
				}
				break
			}
			if strings.HasPrefix(line, "event: ") {
				event = strings.TrimPrefix(line, "event: ")
			}
			if strings.HasPrefix(line, "data: ") {
				data += strings.TrimPrefix(line, "data: ")
			}
		}
		var st Status
		if err := json.Unmarshal([]byte(data), &st); err != nil {
			t.Fatalf("SSE data JSON: %v", err)
		}
		return event, st
	}
	event, st := readEvent()
	if event != "status" || !st.Time.Equal(t0) || st.PID.Target != 100 {
		t.Fatalf("initial SSE event=%q time=%v target=%v", event, st.Time, st.PID.Target)
	}
	if len(st.IPs) != 0 {
		t.Fatalf("SSE must carry only the compact summary, got %d IP rows", len(st.IPs))
	}

	t1 := t0.Add(30 * time.Second)
	h.feedDownload(t1, "203.0.113.30", 5*time.Second, 2000)
	h.tick(t1)
	event, st = readEvent()
	if event != "status" || !st.Time.Equal(t1) {
		t.Fatalf("updated SSE event=%q time=%v want %v", event, st.Time, t1)
	}
	if len(st.IPs) != 0 {
		t.Fatalf("updated SSE event must stay compact, got %d IP rows", len(st.IPs))
	}
}

func TestIPsEndpointPaginationFilterAndSort(t *testing.T) {
	fake := newFakeRM()
	h := newHarness(t, fake, nil)
	now := h.now
	rows := []IPStatus{
		{IP: "203.0.113.10", WindowBytes: 500, Efficiency: 50, Eligible: true, ActiveConnections: 1},
		{IP: "203.0.113.11", WindowBytes: 300, Efficiency: 100, Eligible: true, ActiveConnections: 2},
		{IP: "198.51.100.12", WindowBytes: 900, Efficiency: 10, Managed: true},
		{IP: "203.0.113.13", WindowBytes: 700, Efficiency: 200, Eligible: true, EvictPending: true, Managed: true, ActiveConnections: 3, LastActiveAt: now},
	}
	h.d.mu.Lock()
	h.d.status.IPs = rows
	h.d.mu.Unlock()
	request := func(path, method string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.d.handleIPs(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	rec := request("/ips?page=1&page_size=2&sort=window_bytes&order=desc&filter=eligible&search=203.0.113", http.MethodGet)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /ips code=%d body=%s", rec.Code, rec.Body.String())
	}
	var page IPPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("/ips JSON: %v body=%s", err, rec.Body.String())
	}
	if page.TotalIPs != 4 || page.Total != 3 || page.TotalPages != 2 || page.Page != 1 || len(page.Items) != 2 {
		t.Fatalf("page metadata wrong: %+v", page)
	}
	if page.Items[0].IP != "203.0.113.13" || page.Items[1].IP != "203.0.113.10" {
		t.Fatalf("eligible rows not sorted/filtered correctly: %+v", page.Items)
	}
	if page.Sort != "window_bytes" || page.Order != "desc" || page.Filter != "eligible" {
		t.Fatalf("echoed query wrong: %+v", page)
	}
	page = IPPage{}
	rec = request("/ips?page=2&page_size=2&sort=window_bytes&order=desc&filter=eligible&search=203.0.113", http.MethodGet)
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].IP != "203.0.113.11" {
		t.Fatalf("second page wrong: %+v err=%v", page, err)
	}
	page = IPPage{}
	rec = request("/ips?filter=pending&page=999&page_size=9999&sort=not-a-field&order=sideways", http.MethodGet)
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("filter JSON: %v", err)
	}
	if page.Total != 1 || page.Page != 1 || page.PageSize != 200 || len(page.Items) != 1 || page.Items[0].IP != "203.0.113.13" {
		t.Fatalf("pending filter/clamped query wrong: %+v", page)
	}
	if page.Sort != "efficiency_bytes_per_conn_sec" || page.Order != "desc" {
		t.Fatalf("unsafe sort/order not normalized: %+v", page)
	}
	if rec := request("/ips", http.MethodPost); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /ips code=%d", rec.Code)
	}
}
