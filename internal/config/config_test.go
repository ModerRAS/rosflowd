package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validConfig() Config {
	c := Default()
	c.Router.URL = "https://192.168.88.1"
	c.Telemetry.CandidateCIDRs = []string{"0.0.0.0/0"}
	c.Control.FastGateway = "pppoe-outF"
	c.Telemetry.FastInterfaceID = 16
	return c
}

func TestDefaultValidConfig(t *testing.T) {
	c := validConfig()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if c.Control.Interval.Duration != 30*time.Second || c.Telemetry.Window.Duration != 180*time.Second {
		t.Fatalf("unexpected low-frequency defaults: interval=%v window=%v", c.Control.Interval.Duration, c.Telemetry.Window.Duration)
	}
	if c.Control.PromoteTicks != 2 || c.Control.EvictTicks != 3 || c.Control.MaxAddsPerCycle != 8 || c.Control.MaxRemovesPerCycle != 4 {
		t.Fatalf("unexpected anti-flap defaults: %+v", c.Control)
	}
	if c.Control.TargetConnections != 2200 || c.Control.HardLimitEsts != 2700 {
		t.Fatalf("unexpected capacity defaults: target=%v hard=%v", c.Control.TargetConnections, c.Control.HardLimitEsts)
	}
	if c.Control.RouteDistance != 10 {
		t.Fatalf("unexpected managed route distance default: %d", c.Control.RouteDistance)
	}
	if c.Telemetry.SlotSafetyFactor != 1.0 || c.Telemetry.SlotGuardMargin != 208 {
		t.Fatalf("unexpected calibrated guard defaults: factor=%v margin=%d", c.Telemetry.SlotSafetyFactor, c.Telemetry.SlotGuardMargin)
	}
	if c.Control.RouteCreditHalfLife.Duration != 6*time.Hour {
		t.Fatalf("unexpected route credit half-life default: %v", c.Control.RouteCreditHalfLife.Duration)
	}
	enabled := validConfig()
	enabled.Pinning.Enabled = true
	enabled.Pinning.SlowGateway = "198.51.100.14"
	if err := enabled.Validate(); err != nil {
		t.Fatalf("valid enabled pinning rejected: %v", err)
	}
}

func TestLoadRoundTripAndDefaults(t *testing.T) {
	dir := t.TempDir()
	c := validConfig()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Control.RouteComment != "rosflowd:elephant:v1" || got.Control.FastGateway != "pppoe-outF" {
		t.Fatalf("unexpected loaded values: %+v", got.Control)
	}
}

func TestValidationRejectsBadValues(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"missing candidate", func(c *Config) { c.Telemetry.CandidateCIDRs = nil }, "candidate_cidrs"},
		{"ipv6 candidate", func(c *Config) { c.Telemetry.CandidateCIDRs = []string{"2001:db8::/32"} }, "only IPv4"},
		{"window zero", func(c *Config) { c.Telemetry.Window = Duration{} }, "telemetry.window"},
		{"stale below active", func(c *Config) { c.Telemetry.StaleAfter = Duration{time.Second} }, "stale_after"},
		{"hard not above target", func(c *Config) { c.Control.HardLimitEsts = c.Control.TargetConnections }, "hard_limit_ests"},
		{"hard above 3000", func(c *Config) { c.Control.HardLimitEsts = 3001 }, "hard_limit_ests"},
		{"empty gateway", func(c *Config) { c.Control.FastGateway = " " }, "fast_gateway"},
		{"long comment", func(c *Config) { c.Control.RouteComment = strings.Repeat("x", 201) }, "route_comment"},
		{"route distance zero", func(c *Config) { c.Control.RouteDistance = 0 }, "route_distance"},
		{"route distance high", func(c *Config) { c.Control.RouteDistance = 256 }, "route_distance"},
		{"max routes high", func(c *Config) { c.Control.MaxRoutes = 100001 }, "max_routes"},
		{"keep factor zero", func(c *Config) { c.Control.KeepFactor = 0 }, "keep_factor"},
		{"credit half-life zero", func(c *Config) { c.Control.RouteCreditHalfLife = Duration{} }, "route_credit_half_life"},
		{"credit half-life negative", func(c *Config) { c.Control.RouteCreditHalfLife = Duration{-time.Second} }, "route_credit_half_life"},
		{"no adds", func(c *Config) { c.Control.MaxAddsPerCycle = 0 }, "max_adds_per_cycle"},
		{"bad interval", func(c *Config) { c.Control.Interval = Duration{} }, "control.interval"},
		{"missing fast interface", func(c *Config) { c.DryRun = false; c.Telemetry.FastInterfaceID = 0 }, "fast_interface_id"},
		{"zero slot hold", func(c *Config) { c.Telemetry.SlotUDPHold = Duration{} }, "slot_udp_hold"},
		{"unsafe slot factor", func(c *Config) { c.Telemetry.SlotSafetyFactor = 0.5 }, "slot_safety_factor"},
		{"negative guard margin", func(c *Config) { c.Telemetry.SlotGuardMargin = -1 }, "slot_guard_margin"},
		{"excessive guard margin", func(c *Config) { c.Telemetry.SlotGuardMargin = 10001 }, "slot_guard_margin"},
		{"bad pid", func(c *Config) { c.PID.KP = -1 }, "pid.kp"},
		{"bad log level", func(c *Config) { c.LogLevel = "loud" }, "log_level"},
		{"router path", func(c *Config) { c.Router.URL = "https://router/rest" }, "must not contain a path"},
		{"missing password", func(c *Config) { c.Router.PasswordEnv = ""; c.Router.Password = "" }, "router.password"},
		{"pinning dry run", func(c *Config) { c.Pinning.Enabled = true; c.Pinning.SlowGateway = "198.51.100.14"; c.DryRun = true }, "pinning.enabled requires dry_run=false"},
		{"pinning no slow gateway", func(c *Config) { c.Pinning.Enabled = true }, "pinning.slow_gateway"},
		{"pinning no fast gateway", func(c *Config) {
			c.Pinning.Enabled = true
			c.Pinning.SlowGateway = "198.51.100.14"
			c.Control.FastGateway = ""
		}, "pinning.fast_gateway"},
		{"pinning same marks", func(c *Config) {
			c.Pinning.Enabled = true
			c.Pinning.SlowGateway = "198.51.100.14"
			c.Pinning.SlowMark = c.Pinning.FastMark
		}, "distinct non-empty marks"},
		{"pinning no-mark", func(c *Config) {
			c.Pinning.Enabled = true
			c.Pinning.SlowGateway = "198.51.100.14"
			c.Pinning.FastMark = "no-mark"
		}, "distinct non-empty marks"},
		{"pinning same tables", func(c *Config) {
			c.Pinning.Enabled = true
			c.Pinning.SlowGateway = "198.51.100.14"
			c.Pinning.SlowTable = c.Pinning.FastTable
		}, "distinct custom routing tables"},
		{"pinning main table", func(c *Config) {
			c.Pinning.Enabled = true
			c.Pinning.SlowGateway = "198.51.100.14"
			c.Pinning.FastTable = "main"
		}, "distinct custom routing tables"},
		{"pinning whitespace mark", func(c *Config) {
			c.Pinning.Enabled = true
			c.Pinning.SlowGateway = "198.51.100.14"
			c.Pinning.FastMark = " wan"
		}, "pinning.fast_mark"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.mut(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestUnmarshalDurationRejectsBadJSON(t *testing.T) {
	var c struct {
		Window Duration `json:"window"`
	}
	if err := json.Unmarshal([]byte(`{"window": 30}`), &c); err == nil {
		t.Fatal("numeric duration should be rejected")
	}
	if err := json.Unmarshal([]byte(`{"window": "bad"}`), &c); err == nil {
		t.Fatal("invalid duration string should be rejected")
	}
}
