// Package config loads and validates rosflowd's JSON configuration.
package config

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// Duration marshals as a Go duration string ("30s", "180s").
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"30s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.Duration.String()) }

type RouterConfig struct {
	URL            string   `json:"url"`
	Username       string   `json:"username"`
	Password       string   `json:"password,omitempty"`
	PasswordEnv    string   `json:"password_env"`
	InsecureTLS    bool     `json:"insecure_tls"`
	RequestTimeout Duration `json:"request_timeout"`
}

type TelemetryConfig struct {
	Window                      Duration `json:"window"`
	Warmup                      Duration `json:"warmup"`
	StaleAfter                  Duration `json:"stale_after"`
	CandidateCIDRs              []string `json:"candidate_cidrs"`
	ExcludeCIDRs                []string `json:"exclude_cidrs"`
	MinWindowBytes              uint64   `json:"min_window_bytes"`
	MinConnectionSeconds        float64  `json:"min_connection_seconds"`
	ExpectedFlowActiveTimeout   Duration `json:"expected_flow_active_timeout"`
	ExpectedFlowInactiveTimeout Duration `json:"expected_flow_inactive_timeout"`
	// FastInterfaceID is RouterOS' interface index for WAN F as exported in
	// IPFIX ingress/egressInterface. It is distinct from the REST .id.
	FastInterfaceID uint32 `json:"fast_interface_id"`
	// Idle connection slots remain in conntrack after IPFIX stops reporting.
	// Holds estimate that occupancy from passive bidirectional flow records.
	SlotUDPHold            Duration `json:"slot_udp_hold"`
	SlotTCPEstablishedHold Duration `json:"slot_tcp_established_hold"`
	SlotTCPClosingHold     Duration `json:"slot_tcp_closing_hold"`
	SlotTCPHandshakeHold   Duration `json:"slot_tcp_handshake_hold"`
	SlotICMPHold           Duration `json:"slot_icmp_hold"`
	SlotOtherHold          Duration `json:"slot_other_hold"`
	SlotSafetyFactor       float64  `json:"slot_safety_factor"`
	SlotGuardMargin        int      `json:"slot_guard_margin"`
}

type ControlConfig struct {
	Interval          Duration `json:"interval"`
	TargetConnections float64  `json:"target_connections"`
	HardLimitEsts     float64  `json:"hard_limit_ests"`
	EmergencyShed     bool     `json:"emergency_shed"`
	FastGateway       string   `json:"fast_gateway"`
	RouteComment      string   `json:"route_comment"`
	RouteDistance     int      `json:"route_distance"`
	MaxRoutes         int      `json:"max_routes"`
	IdleRetention     Duration `json:"idle_retention"`
	// RouteCreditHalfLife controls how quickly accumulated download-byte
	// credit decays while a destination is not contributing new bytes.
	RouteCreditHalfLife       Duration `json:"route_credit_half_life"`
	MinDwell                  Duration `json:"min_dwell"`
	KeepFactor                float64  `json:"keep_factor"`
	PromoteTicks              int      `json:"promote_ticks"`
	EvictTicks                int      `json:"evict_ticks"`
	MaxAddsPerCycle           int      `json:"max_adds_per_cycle"`
	MaxRemovesPerCycle        int      `json:"max_removes_per_cycle"`
	MaxRouteOpsPerSec         float64  `json:"max_route_ops_per_sec"`
	BaseCutoffBytesPerConnSec float64  `json:"base_cutoff_bytes_per_conn_sec"`
}

type PIDConfig struct {
	KP            float64 `json:"kp"`
	KI            float64 `json:"ki"`
	KD            float64 `json:"kd"`
	CutoffScale   float64 `json:"cutoff_scale"`
	Deadband      float64 `json:"deadband"`
	OutputLimit   float64 `json:"output_limit"`
	IntegralLimit float64 `json:"integral_limit"`
	MaxOutputStep float64 `json:"max_output_step"`
}

// PinningConfig installs RouterOS connection-mark policy routing. It pins
// an already classified connection to its observed WAN while the existing
// /32 main-table routes continue to steer only newly arriving connections.
type PinningConfig struct {
	Enabled       bool   `json:"enabled"`
	SlowGateway   string `json:"slow_gateway"`
	FastMark      string `json:"fast_mark"`
	SlowMark      string `json:"slow_mark"`
	FastTable     string `json:"fast_table"`
	SlowTable     string `json:"slow_table"`
	InterfaceList string `json:"interface_list"`
}

type Config struct {
	Listen       string          `json:"listen"`
	Router       RouterConfig    `json:"router"`
	Telemetry    TelemetryConfig `json:"telemetry"`
	Control      ControlConfig   `json:"control"`
	PID          PIDConfig       `json:"pid"`
	Pinning      PinningConfig   `json:"pinning"`
	DryRun       bool            `json:"dry_run"`
	LogLevel     string          `json:"log_level"`
	StatusListen string          `json:"status_listen"`
}

var defaultExclude = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
}

func Default() Config {
	return Config{
		Listen: "0.0.0.0:2055",
		Router: RouterConfig{
			Username:       "rosflowd",
			PasswordEnv:    "ROSFLOW_ROUTER_PASSWORD",
			RequestTimeout: Duration{10 * time.Second},
		},
		Telemetry: TelemetryConfig{
			Window:                      Duration{180 * time.Second},
			Warmup:                      Duration{60 * time.Second},
			StaleAfter:                  Duration{45 * time.Second},
			ExcludeCIDRs:                append([]string(nil), defaultExclude...),
			MinWindowBytes:              256 << 10,
			MinConnectionSeconds:        0,
			ExpectedFlowActiveTimeout:   Duration{15 * time.Second},
			ExpectedFlowInactiveTimeout: Duration{10 * time.Second},
			SlotUDPHold:                 Duration{30 * time.Second},
			SlotTCPEstablishedHold:      Duration{15 * time.Minute},
			SlotTCPClosingHold:          Duration{30 * time.Second},
			SlotTCPHandshakeHold:        Duration{10 * time.Second},
			SlotICMPHold:                Duration{30 * time.Second},
			SlotOtherHold:               Duration{5 * time.Minute},
			// Calibrated 2026-12-18 against 25 independent hourly snapshots.
			// guarded = ceil(raw_total * 1.0 + 208); see README slot audit.
			SlotSafetyFactor: 1.0,
			SlotGuardMargin:  208,
		},
		Control: ControlConfig{
			Interval:                  Duration{30 * time.Second},
			TargetConnections:         2200,
			HardLimitEsts:             2700,
			EmergencyShed:             true,
			FastGateway:               "",
			RouteComment:              "rosflowd:elephant:v1",
			RouteDistance:             10,
			MaxRoutes:                 50000,
			IdleRetention:             Duration{24 * time.Hour},
			RouteCreditHalfLife:       Duration{6 * time.Hour},
			MinDwell:                  Duration{5 * time.Minute},
			KeepFactor:                0.8,
			PromoteTicks:              2,
			EvictTicks:                3,
			MaxAddsPerCycle:           8,
			MaxRemovesPerCycle:        4,
			MaxRouteOpsPerSec:         5,
			BaseCutoffBytesPerConnSec: 1 << 20,
		},
		Pinning: PinningConfig{
			FastMark:      "wan_pppoe",
			SlowMark:      "wan_ether2",
			FastTable:     "rosflowd-f",
			SlowTable:     "rosflowd-o",
			InterfaceList: "LAN",
		},
		PID: PIDConfig{
			KP:            0.6,
			KI:            0.002,
			KD:            0.2,
			CutoffScale:   2.0,
			Deadband:      0.05,
			OutputLimit:   2.0,
			IntegralLimit: 1.0,
			MaxOutputStep: 0.2,
		},
		LogLevel:     "info",
		StatusListen: "127.0.0.1:9090",
	}
}

// Load decodes path over the defaults and validates the result.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func (c *Config) Validate() error {
	var p []string
	add := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }

	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		add("listen: %v", err)
	}
	if c.StatusListen != "" {
		if _, _, err := net.SplitHostPort(c.StatusListen); err != nil {
			add("status_listen: %v", err)
		}
	}
	// Router is needed even in dry_run because preflight reads routes.
	u, err := url.Parse(c.Router.URL)
	if c.Router.URL == "" || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		add("router.url must be an absolute http(s) URL such as https://192.168.88.1")
	} else if path := strings.TrimRight(u.Path, "/"); path != "" {
		add("router.url must not contain a path (use scheme://host[:port])")
	}
	if strings.TrimSpace(c.Router.Username) == "" {
		add("router.username must not be empty")
	}
	if strings.TrimSpace(c.Router.Password) == "" && strings.TrimSpace(c.Router.PasswordEnv) == "" {
		add("router.password or router.password_env must be set")
	}
	if c.Router.RequestTimeout.Duration < time.Second {
		add("router.request_timeout must be at least 1s")
	}

	t := &c.Telemetry
	if t.Window.Duration < time.Second {
		add("telemetry.window must be at least 1s")
	}
	if t.Warmup.Duration < 0 {
		add("telemetry.warmup must not be negative")
	}
	if t.StaleAfter.Duration < time.Second {
		add("telemetry.stale_after must be at least 1s")
	}
	if t.StaleAfter.Duration < t.ExpectedFlowActiveTimeout.Duration {
		add("telemetry.stale_after must be at least expected_flow_active_timeout")
	}
	if t.ExpectedFlowActiveTimeout.Duration < time.Second {
		add("telemetry.expected_flow_active_timeout must be at least 1s")
	}
	if t.ExpectedFlowInactiveTimeout.Duration < time.Second {
		add("telemetry.expected_flow_inactive_timeout must be at least 1s")
	}
	if len(t.CandidateCIDRs) == 0 {
		add("telemetry.candidate_cidrs must contain at least one IPv4 prefix")
	}
	checkPrefixes := func(field string, values []string) {
		for _, s := range values {
			pf, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				add("%s: %q: %v", field, s, err)
				continue
			}
			if !pf.Addr().Is4() {
				add("%s: %q: only IPv4 is supported", field, s)
			}
		}
	}
	checkPrefixes("telemetry.candidate_cidrs", t.CandidateCIDRs)
	checkPrefixes("telemetry.exclude_cidrs", t.ExcludeCIDRs)
	if t.MinWindowBytes > 1<<50 {
		add("telemetry.min_window_bytes is unreasonably large")
	}
	if !finite(t.MinConnectionSeconds) || t.MinConnectionSeconds < 0 {
		add("telemetry.min_connection_seconds must be a non-negative finite number")
	}
	if !c.DryRun && t.FastInterfaceID == 0 {
		add("telemetry.fast_interface_id must be the WAN F IPFIX interface index when dry_run=false; ignoring idle F connections is unsafe")
	}
	for name, v := range map[string]time.Duration{
		"slot_udp_hold": t.SlotUDPHold.Duration, "slot_tcp_established_hold": t.SlotTCPEstablishedHold.Duration,
		"slot_tcp_closing_hold": t.SlotTCPClosingHold.Duration, "slot_tcp_handshake_hold": t.SlotTCPHandshakeHold.Duration,
		"slot_icmp_hold": t.SlotICMPHold.Duration, "slot_other_hold": t.SlotOtherHold.Duration,
	} {
		if v <= 0 {
			add("telemetry." + name + " must be positive")
		}
	}
	if !finite(t.SlotSafetyFactor) || t.SlotSafetyFactor < 1 || t.SlotSafetyFactor > 10 {
		add("telemetry.slot_safety_factor must be between 1 and 10")
	}
	if t.SlotGuardMargin < 0 || t.SlotGuardMargin > 10000 {
		add("telemetry.slot_guard_margin must be between 0 and 10000")
	}

	cc := &c.Control
	if cc.Interval.Duration < time.Second {
		add("control.interval must be at least 1s")
	}
	if !finite(cc.TargetConnections) || cc.TargetConnections <= 0 {
		add("control.target_connections must be positive")
	}
	if !finite(cc.HardLimitEsts) || cc.HardLimitEsts <= cc.TargetConnections || cc.HardLimitEsts > 3000 {
		add("control.hard_limit_ests must be greater than target_connections and at most 3000")
	}
	if strings.TrimSpace(cc.FastGateway) == "" {
		add("control.fast_gateway must not be empty")
	}
	if strings.TrimSpace(cc.RouteComment) == "" || len(cc.RouteComment) > 200 {
		add("control.route_comment must be 1..200 bytes")
	}
	if cc.RouteDistance < 1 || cc.RouteDistance > 255 {
		add("control.route_distance must be between 1 and 255")
	}
	if cc.MaxRoutes < 1 || cc.MaxRoutes > 100000 {
		add("control.max_routes must be between 1 and 100000")
	}
	if cc.IdleRetention.Duration < 0 {
		add("control.idle_retention must not be negative")
	}
	if cc.RouteCreditHalfLife.Duration <= 0 || !finite(cc.RouteCreditHalfLife.Duration.Seconds()) {
		add("control.route_credit_half_life must be positive and finite")
	}
	if cc.MinDwell.Duration < 0 {
		add("control.min_dwell must not be negative")
	}
	if !finite(cc.KeepFactor) || cc.KeepFactor <= 0 || cc.KeepFactor > 1 {
		add("control.keep_factor must be in (0, 1]")
	}
	if cc.PromoteTicks < 1 {
		add("control.promote_ticks must be at least 1")
	}
	if cc.EvictTicks < 1 {
		add("control.evict_ticks must be at least 1")
	}
	if cc.MaxAddsPerCycle < 1 {
		add("control.max_adds_per_cycle must be at least 1")
	}
	if cc.MaxRemovesPerCycle < 1 {
		add("control.max_removes_per_cycle must be at least 1")
	}
	if !finite(cc.MaxRouteOpsPerSec) || cc.MaxRouteOpsPerSec <= 0 {
		add("control.max_route_ops_per_sec must be positive")
	}
	if !finite(cc.BaseCutoffBytesPerConnSec) || cc.BaseCutoffBytesPerConnSec <= 0 {
		add("control.base_cutoff_bytes_per_conn_sec must be positive")
	}

	pc := c.Pinning
	if pc.Enabled {
		if c.DryRun {
			add("pinning.enabled requires dry_run=false; dry-run must not mutate RouterOS firewall/routing")
		}
		names := map[string]string{
			"pinning.fast_gateway": cc.FastGateway, "pinning.slow_gateway": pc.SlowGateway,
			"pinning.fast_mark": pc.FastMark, "pinning.slow_mark": pc.SlowMark,
			"pinning.fast_table": pc.FastTable, "pinning.slow_table": pc.SlowTable,
			"pinning.interface_list": pc.InterfaceList,
		}
		for field, value := range names {
			if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value || len(value) > 96 {
				add("%s must be a non-empty RouterOS name/address without surrounding whitespace", field)
			}
		}
		if pc.FastMark == "no-mark" || pc.SlowMark == "no-mark" || pc.FastMark == pc.SlowMark {
			add("pinning fast_mark and slow_mark must be distinct non-empty marks other than no-mark")
		}
		if pc.FastTable == "main" || pc.SlowTable == "main" || pc.FastTable == pc.SlowTable {
			add("pinning fast_table and slow_table must be distinct custom routing tables, not main")
		}
	}

	pid := &c.PID
	if !finite(pid.KP) || pid.KP < 0 || !finite(pid.KI) || pid.KI < 0 || !finite(pid.KD) || pid.KD < 0 {
		add("pid.kp, pid.ki and pid.kd must be non-negative finite numbers")
	}
	if !finite(pid.CutoffScale) || pid.CutoffScale <= 0 {
		add("pid.cutoff_scale must be positive")
	}
	if !finite(pid.Deadband) || pid.Deadband < 0 || pid.Deadband >= 1 {
		add("pid.deadband must be in [0, 1)")
	}
	if !finite(pid.OutputLimit) || pid.OutputLimit <= 0 {
		add("pid.output_limit must be positive")
	}
	if !finite(pid.IntegralLimit) || pid.IntegralLimit < 0 {
		add("pid.integral_limit must be non-negative")
	}
	if !finite(pid.MaxOutputStep) || pid.MaxOutputStep <= 0 {
		add("pid.max_output_step must be positive")
	}

	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		add("log_level must be debug, info, warn or error")
	}
	if len(p) > 0 {
		return fmt.Errorf("%s", strings.Join(p, "; "))
	}
	return nil
}
