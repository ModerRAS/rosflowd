// Package daemon wires the passive IPFIX collector, low-frequency controller,
// and RouterOS route manager together.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"time"

	"rosflowd/internal/config"
	"rosflowd/internal/control"
	"rosflowd/internal/netflow"
	"rosflowd/internal/routes"
	"rosflowd/internal/telemetry"
)

// RouteManager is the subset of routes.Manager used by the daemon; tests may
// substitute a fake.
type RouteManager interface {
	Owned(context.Context) ([]routes.Route, error)
	Defaults(context.Context) ([]routes.Route, error)
	CheckAndAdd(context.Context, netip.Addr) (routes.AddResult, error)
	Delete(context.Context, string) error
}

type Options struct {
	Config    config.Config
	Telemetry *telemetry.Telemetry
	Routes    RouteManager
	Logger    *slog.Logger
	Now       func() time.Time
	Version   string
}

type RouteCounters struct {
	Added     uint64 `json:"added"`
	Removed   uint64 `json:"removed"`
	Conflicts uint64 `json:"conflicts"`
	Satisfied uint64 `json:"already_satisfied_foreign"`
	Errors    uint64 `json:"errors"`
}

type DefaultRoute struct {
	ID         string `json:"id"`
	DstAddress string `json:"dst_address"`
	Gateway    string `json:"gateway"`
	Disabled   bool   `json:"disabled"`
	Dynamic    bool   `json:"dynamic"`
}

type PIDStatus struct {
	Target        float64 `json:"target_connections"`
	HardLimit     float64 `json:"hard_limit_ests"`
	CFEst         float64 `json:"c_f_est"`
	Error         float64 `json:"error"`
	Integral      float64 `json:"integral"`
	Derivative    float64 `json:"derivative"`
	U             float64 `json:"u"`
	Cutoff        float64 `json:"cutoff_bytes_per_conn_sec"`
	Emergency     bool    `json:"emergency"`
	EmergencyShed bool    `json:"emergency_shed_enabled"`
	Fresh         bool    `json:"fresh"`
}

type RoutesStatus struct {
	TaggedInstalled int            `json:"tagged_installed"`
	ValidManaged    int            `json:"valid_managed"`
	ExtraOnF        int            `json:"extra_on_f"`
	Anomalies       []string       `json:"anomalies,omitempty"`
	PendingAdd      []string       `json:"pending_add,omitempty"`
	PendingRemove   []string       `json:"pending_remove,omitempty"`
	LastSyncOK      bool           `json:"last_sync_ok"`
	LastError       string         `json:"last_error,omitempty"`
	Defaults        []DefaultRoute `json:"defaults,omitempty"`
	Counters        RouteCounters  `json:"counters"`
}

type TelemetryStatus struct {
	Healthy      bool                  `json:"healthy"`
	Reasons      []string              `json:"reasons,omitempty"`
	LastRecordAt time.Time             `json:"last_record_at,omitempty"`
	ActiveFlows  int                   `json:"active_flows"`
	Diagnostics  telemetry.Diagnostics `json:"diagnostics"`
}

type IPStatus struct {
	IP                string    `json:"ip"`
	WindowBytes       uint64    `json:"window_bytes"`
	ThroughputBps     float64   `json:"throughput_bps"`
	ConnectionSeconds float64   `json:"connection_seconds"`
	ActiveConnections float64   `json:"active_connections"`
	Efficiency        float64   `json:"efficiency_bytes_per_conn_sec"`
	Eligible          bool      `json:"eligible"`
	Owned             bool      `json:"owned"`
	ExtraOnF          bool      `json:"extra_on_f"`
	Managed           bool      `json:"managed"`
	AddedAt           time.Time `json:"added_at,omitempty"`
	LastActiveAt      time.Time `json:"last_active_at,omitempty"`
	LastCE            float64   `json:"last_ce"`
	PromoteStreak     int       `json:"promote_streak"`
	EvictStreak       int       `json:"evict_streak"`
	EvictPending      bool      `json:"evict_pending"`
}

type Status struct {
	Version   string          `json:"version"`
	Time      time.Time       `json:"time"`
	StartedAt time.Time       `json:"started_at"`
	DryRun    bool            `json:"dry_run"`
	WarmingUp bool            `json:"warming_up"`
	Telemetry TelemetryStatus `json:"telemetry"`
	PID       PIDStatus       `json:"pid"`
	Routes    RoutesStatus    `json:"routes"`
	IPs       []IPStatus      `json:"ips"`
}

type Daemon struct {
	cfg     config.Config
	tel     *telemetry.Telemetry
	rm      RouteManager
	logger  *slog.Logger
	now     func() time.Time
	version string
	decoder *netflow.Decoder
	ctrl    *control.Controller
	start   time.Time

	extraF map[netip.Addr]bool

	mu       sync.RWMutex
	status   Status
	routeOK  bool
	counters RouteCounters
	defaults []DefaultRoute

	rateMu  sync.Mutex
	lastLog map[string]time.Time
}

func New(opts Options) (*Daemon, error) {
	if opts.Telemetry == nil || opts.Routes == nil {
		return nil, errors.New("daemon: telemetry and routes are required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	start := opts.Now()
	return &Daemon{
		cfg: opts.Config, tel: opts.Telemetry, rm: opts.Routes, logger: opts.Logger,
		now: opts.Now, version: opts.Version, decoder: netflow.NewDecoder(),
		ctrl: control.New(opts.Config.Control, opts.Config.PID), start: start,
		extraF: make(map[netip.Addr]bool), lastLog: make(map[string]time.Time),
		status: Status{Version: opts.Version, StartedAt: start, DryRun: opts.Config.DryRun},
	}, nil
}

func (d *Daemon) logThrottled(key string, every time.Duration, level slog.Level, msg string, args ...any) {
	now := d.now()
	d.rateMu.Lock()
	last, ok := d.lastLog[key]
	if ok && now.Sub(last) < every {
		d.rateMu.Unlock()
		return
	}
	d.lastLog[key] = now
	d.rateMu.Unlock()
	d.logger.Log(context.Background(), level, msg, args...)
}

func addrStrings(addrs []netip.Addr) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func (d *Daemon) buildIPs(snap telemetry.Snapshot, valid map[netip.Addr]routes.Route, members []control.MemberStatus) []IPStatus {
	memberByIP := make(map[netip.Addr]control.MemberStatus, len(members))
	for _, m := range members {
		memberByIP[m.IP] = m
	}
	seen := make(map[netip.Addr]bool)
	var ips []netip.Addr
	add := func(ip netip.Addr) {
		if ip.IsValid() && !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	for ip := range snap.Stats {
		add(ip)
	}
	for ip := range valid {
		add(ip)
	}
	for ip := range d.extraF {
		add(ip)
	}
	for ip := range memberByIP {
		add(ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Compare(ips[j]) < 0 })
	out := make([]IPStatus, 0, len(ips))
	for _, ip := range ips {
		obs := snap.Stats[ip]
		ms := memberByIP[ip]
		_, owned := valid[ip]
		out = append(out, IPStatus{
			IP: ip.String(), WindowBytes: obs.WindowBytes, ThroughputBps: obs.ThroughputBps,
			ConnectionSeconds: obs.ConnectionSeconds, ActiveConnections: obs.ActiveConnections,
			Efficiency: obs.Efficiency, Eligible: obs.Eligible,
			Owned: owned, ExtraOnF: d.extraF[ip], Managed: ms.Managed,
			AddedAt: ms.AddedAt, LastActiveAt: ms.LastActiveAt, LastCE: ms.LastCE,
			PromoteStreak: ms.PromoteStreak, EvictStreak: ms.EvictStreak, EvictPending: ms.EvictPending,
		})
	}
	return out
}

func (d *Daemon) telemetryStatus(snap telemetry.Snapshot) TelemetryStatus {
	return TelemetryStatus{
		Healthy: snap.Healthy, Reasons: snap.Reasons, LastRecordAt: snap.LastRecordAt,
		ActiveFlows: snap.ActiveFlows, Diagnostics: snap.Diagnostics,
	}
}

func (d *Daemon) storeStatus(s Status) {
	s.Version = d.version
	// Strip monotonic clock reading for stable JSON.
	s.Time = s.Time.Round(0)
	s.StartedAt = s.StartedAt.Round(0)
	d.mu.Lock()
	d.status = s
	d.routeOK = s.Routes.LastSyncOK
	d.mu.Unlock()
}

func (d *Daemon) updateRouteError(now time.Time, snap telemetry.Snapshot, err error) {
	d.mu.RLock()
	prev := d.status
	d.mu.RUnlock()
	prev.Time = now
	prev.WarmingUp = false
	prev.Telemetry = d.telemetryStatus(snap)
	prev.Routes.LastSyncOK = false
	prev.Routes.LastError = err.Error()
	prev.Routes.Counters = d.counters
	prev.Routes.Defaults = d.defaults
	prev.Routes.Anomalies = nil
	prev.Routes.PendingAdd = nil
	prev.Routes.PendingRemove = nil
	prev.IPs = d.buildIPs(snap, nil, d.ctrl.Members())
	d.storeStatus(prev)
}

// ControlTick performs one low-frequency evaluation and applies rate-limited
// route changes unless dry_run is set. It is safe to call directly in tests.
func (d *Daemon) ControlTick(ctx context.Context, now time.Time) {
	now = wall(now)
	snap := d.tel.Snapshot(now)

	ownedTagged, err := d.rm.Owned(ctx)
	if err != nil {
		d.counters.Errors++
		d.updateRouteError(now, snap, err)
		d.logThrottled("owned-error", time.Minute, slog.LevelWarn, "route ownership query failed; skipping control and mutations", "error", err)
		return
	}
	validOwned, anomalies := routes.ClassifyOwned(ownedTagged, d.cfg.Control.FastGateway, d.cfg.Control.RouteComment)
	ownedAddrs := make([]netip.Addr, 0, len(validOwned))
	for ip := range validOwned {
		ownedAddrs = append(ownedAddrs, ip)
	}
	extraAddrs := make([]netip.Addr, 0, len(d.extraF))
	for ip := range d.extraF {
		extraAddrs = append(extraAddrs, ip)
	}
	for _, a := range anomalies {
		d.logThrottled("anomaly:"+a, 10*time.Minute, slog.LevelWarn, "tagged route anomaly left untouched", "detail", a)
	}

	warming := now.Sub(d.start) < d.cfg.Telemetry.Warmup.Duration
	routesStatus := RoutesStatus{
		TaggedInstalled: len(ownedTagged), ValidManaged: len(validOwned),
		ExtraOnF: len(d.extraF), Anomalies: anomalies,
		LastSyncOK: true, Defaults: d.defaults, Counters: d.counters,
	}
	if warming {
		s := Status{
			Time: now, StartedAt: d.start, DryRun: d.cfg.DryRun, WarmingUp: true,
			Telemetry: d.telemetryStatus(snap), Routes: routesStatus,
			PID: PIDStatus{Target: d.cfg.Control.TargetConnections, HardLimit: d.cfg.Control.HardLimitEsts},
			IPs: d.buildIPs(snap, validOwned, d.ctrl.Members()),
		}
		d.storeStatus(s)
		return
	}

	decision := d.ctrl.Evaluate(now, snap, ownedAddrs, extraAddrs)
	routesStatus.PendingAdd = addrStrings(decision.Add)
	routesStatus.PendingRemove = addrStrings(decision.Remove)

	status := Status{
		Time: now, StartedAt: d.start, DryRun: d.cfg.DryRun, WarmingUp: false,
		Telemetry: d.telemetryStatus(snap),
		PID: PIDStatus{
			Target: decision.Target, HardLimit: decision.HardLimit, CFEst: decision.CFEst,
			Error: decision.Error, Integral: decision.Integral, Derivative: decision.Derivative,
			U: decision.U, Cutoff: decision.Cutoff, Emergency: decision.Emergency,
			EmergencyShed: decision.EmergencyShed, Fresh: decision.Fresh,
		},
		Routes: routesStatus,
		IPs:    d.buildIPs(snap, validOwned, d.ctrl.Members()),
	}

	if d.cfg.DryRun {
		if len(decision.Add) > 0 {
			d.logThrottled("dryrun-add", time.Minute, slog.LevelInfo, "dry_run: would add routes", "count", len(decision.Add), "dst", addrStrings(decision.Add))
		}
		if len(decision.Remove) > 0 {
			d.logThrottled("dryrun-remove", time.Minute, slog.LevelInfo, "dry_run: would remove routes", "count", len(decision.Remove), "dst", addrStrings(decision.Remove))
		}
		if decision.Emergency {
			d.logThrottled("dryrun-emergency", time.Minute, slog.LevelWarn, "dry_run: emergency threshold reached", "c_f_est", decision.CFEst)
		}
		d.storeStatus(status)
		return
	}

	if decision.Emergency {
		d.logThrottled("emergency", 30*time.Second, slog.LevelError, "fast-line estimated connection hard limit reached; admissions stopped", "c_f_est", decision.CFEst, "hard_limit", decision.HardLimit, "shed", decision.EmergencyShed, "removing", len(decision.Remove))
	}

	// Execute removals first, then additions. Each operation is independent; a
	// failure is logged and retried on a later cycle, never treated as success.
	for _, ip := range decision.Remove {
		r, ok := validOwned[ip]
		if !ok || r.ID == "" {
			continue
		}
		if err := d.rm.Delete(ctx, r.ID); err != nil {
			d.counters.Errors++
			d.logThrottled("delete:"+ip.String(), 2*time.Minute, slog.LevelWarn, "route removal failed; will retry next cycle", "dst", ip.String(), "id", r.ID, "error", err)
			continue
		}
		d.counters.Removed++
		if d.extraF[ip] {
			delete(d.extraF, ip)
		}
		d.logger.Info("removed route from fast WAN", "dst", ip.String(), "id", r.ID, "emergency", decision.Emergency)
	}

	for _, ip := range decision.Add {
		res, err := d.rm.CheckAndAdd(ctx, ip)
		if err != nil {
			d.counters.Errors++
			d.logThrottled("add-error:"+ip.String(), 2*time.Minute, slog.LevelWarn, "route addition failed; will retry after re-confirmation", "dst", ip.String(), "error", err)
			continue
		}
		switch res.Outcome {
		case routes.Added:
			d.counters.Added++
			d.logger.Info("added route to fast WAN", "dst", ip.String(), "gateway", d.cfg.Control.FastGateway)
		case routes.AlreadySatisfied:
			if !d.extraF[ip] {
				d.extraF[ip] = true
				d.counters.Satisfied++
				d.logThrottled("satisfied:"+ip.String(), 10*time.Minute, slog.LevelInfo, "foreign untagged route already points to fast WAN; counted conservatively, left untouched", "dst", ip.String())
			}
		case routes.Conflict:
			d.counters.Conflicts++
			d.logThrottled("conflict:"+ip.String(), 10*time.Minute, slog.LevelWarn, "route conflict: destination left untouched", "dst", ip.String(), "detail", res.Detail)
		case routes.AlreadyOwned:
			// Route appeared between the snapshot and this check; next cycle adopts it.
		}
	}

	status.Routes.Counters = d.counters
	status.Routes.ExtraOnF = len(d.extraF)
	// Executed changes are reflected from the next control cycle's route snapshot.
	d.storeStatus(status)
}

func wall(t time.Time) time.Time { return time.Unix(0, t.UnixNano()) }

func (d *Daemon) applyDefaultsPreflight(ctx context.Context) {
	defs, err := d.rm.Defaults(ctx)
	if err != nil {
		d.logger.Warn("preflight default-route read failed", "error", err)
		return
	}
	out := make([]DefaultRoute, 0, len(defs))
	for _, r := range defs {
		out = append(out, DefaultRoute{
			ID: r.ID, DstAddress: r.DstAddress, Gateway: r.Gateway,
			Disabled: bool(r.Disabled), Dynamic: bool(r.Dynamic),
		})
	}
	d.defaults = out
	if len(out) == 0 {
		d.logger.Warn("preflight: no main-table default route found; verify router routing table before enabling writes")
	}
	for _, r := range out {
		d.logger.Info("preflight main default route (audit only, never modified)", "id", r.ID, "dst", r.DstAddress, "gateway", r.Gateway, "disabled", r.Disabled, "dynamic", r.Dynamic)
	}
}

func (d *Daemon) readLoop(ctx context.Context, pc *net.UDPConn) error {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("UDP read: %w", err)
		}
		now := d.now()
		exporter := addr.IP.String()
		msg, err := d.decoder.DecodeMessage(buf[:n], exporter)
		if err != nil {
			d.tel.RecordDecodeError(now)
			d.logThrottled("decode-error", 10*time.Second, slog.LevelDebug, "malformed flow datagram; telemetry marked incomplete", "exporter", exporter, "bytes", n, "error", err)
			continue
		}
		d.tel.ObserveMessage(exporter, msg, now)
	}
}

// Run listens for IPFIX on UDP, runs the low-frequency control ticker, and
// serves the local status endpoints until ctx is cancelled. It never deletes
// routes on shutdown; the ownership marker lets the next run adopt them.
func (d *Daemon) Run(ctx context.Context) error {
	udpAddr, err := net.ResolveUDPAddr("udp", d.cfg.Listen)
	if err != nil {
		return fmt.Errorf("resolve listen: %w", err)
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("listen UDP %s: %w", d.cfg.Listen, err)
	}
	defer pc.Close()
	if err := pc.SetReadBuffer(8 << 20); err != nil {
		d.logger.Debug("could not raise UDP receive buffer", "error", err)
	}
	d.applyDefaultsPreflight(ctx)
	d.logger.Info("rosflowd started", "version", d.version, "listen", pc.LocalAddr().String(), "dry_run", d.cfg.DryRun, "fast_gateway", d.cfg.Control.FastGateway, "route_comment", d.cfg.Control.RouteComment)

	httpDone := make(chan struct{})
	var httpSrv *http.Server
	if d.cfg.StatusListen != "" {
		ln, err := net.Listen("tcp", d.cfg.StatusListen)
		if err != nil {
			d.logger.Warn("status HTTP disabled: listen failed", "addr", d.cfg.StatusListen, "error", err)
			close(httpDone)
		} else {
			mux := http.NewServeMux()
			mux.HandleFunc("/status", d.handleStatus)
			mux.HandleFunc("/healthz", d.handleHealthz)
			httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
			go func() {
				defer close(httpDone)
				if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					d.logger.Warn("status HTTP stopped", "error", err)
				}
			}()
			d.logger.Info("status HTTP listening", "addr", ln.Addr().String())
		}
	} else {
		close(httpDone)
	}

	readErr := make(chan error, 1)
	go func() { readErr <- d.readLoop(ctx, pc) }()

	d.ControlTick(ctx, d.now())
	ticker := time.NewTicker(d.cfg.Control.Interval.Duration)
	defer ticker.Stop()
	var runErr error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err := <-readErr:
			if err != nil {
				runErr = err
			}
			break loop
		case <-ticker.C:
			d.ControlTick(ctx, d.now())
		}
	}
	_ = pc.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if httpSrv != nil {
		_ = httpSrv.Shutdown(shutdownCtx)
	}
	<-httpDone
	d.logger.Info("rosflowd stopped; managed routes are left in place")
	return runErr
}

func (d *Daemon) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	d.mu.RLock()
	s := d.status
	s.Routes.Anomalies = append([]string(nil), s.Routes.Anomalies...)
	s.Routes.PendingAdd = append([]string(nil), s.Routes.PendingAdd...)
	s.Routes.PendingRemove = append([]string(nil), s.Routes.PendingRemove...)
	s.Routes.Defaults = append([]DefaultRoute(nil), s.Routes.Defaults...)
	s.IPs = append([]IPStatus(nil), s.IPs...)
	d.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(s)
}

func (d *Daemon) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	snap := d.tel.Snapshot(d.now())
	d.mu.RLock()
	routeOK := d.routeOK
	d.mu.RUnlock()
	ok := snap.Healthy && routeOK
	code := http.StatusOK
	if !ok {
		code = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": ok, "telemetry_healthy": snap.Healthy, "telemetry_reasons": snap.Reasons,
		"route_sync_ok": routeOK, "time": snap.At,
	})
}
