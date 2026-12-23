package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"rosflowd/internal/config"
	"rosflowd/internal/daemon"
	"rosflowd/internal/pinning"
	"rosflowd/internal/routeros"
	"rosflowd/internal/routes"
	"rosflowd/internal/telemetry"
)

var version = "0.3.1"

func main() { os.Exit(run()) }

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func run() int {
	configPath := flag.String("config", "", "path to JSON configuration")
	check := flag.Bool("check", false, "validate configuration and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("rosflowd", version)
		return 0
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "rosflowd: -config is required")
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rosflowd:", err)
		return 2
	}
	if *check {
		fmt.Printf("config OK: version=%s listen=%s status=%s window=%s interval=%s target=%.0f hard=%.0f max_routes=%d dry_run=%t\n",
			version, cfg.Listen, cfg.StatusListen, cfg.Telemetry.Window.Duration, cfg.Control.Interval.Duration,
			cfg.Control.TargetConnections, cfg.Control.HardLimitEsts, cfg.Control.MaxRoutes, cfg.DryRun)
		return 0
	}
	password := cfg.Router.Password
	if password == "" && cfg.Router.PasswordEnv != "" {
		password = os.Getenv(cfg.Router.PasswordEnv)
	}
	if password == "" {
		fmt.Fprintf(os.Stderr, "rosflowd: router password is empty (set router.password or environment variable %s)\n", cfg.Router.PasswordEnv)
		return 2
	}
	candidate, err := telemetry.ParsePrefixes(cfg.Telemetry.CandidateCIDRs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rosflowd: candidate_cidrs:", err)
		return 2
	}
	exclude, err := telemetry.ParsePrefixes(cfg.Telemetry.ExcludeCIDRs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rosflowd: exclude_cidrs:", err)
		return 2
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: parseLevel(cfg.LogLevel)}))
	client, err := routeros.NewClient(routeros.Options{
		BaseURL: cfg.Router.URL, Username: cfg.Router.Username, Password: password,
		InsecureTLS: cfg.Router.InsecureTLS, RequestTimeout: cfg.Router.RequestTimeout.Duration,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "rosflowd:", err)
		return 2
	}
	routeMgr, err := routes.New(routes.Options{
		Client: client, Comment: cfg.Control.RouteComment, FastGateway: cfg.Control.FastGateway,
		RouteDistance: cfg.Control.RouteDistance, MaxOpsPerSec: cfg.Control.MaxRouteOpsPerSec,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "rosflowd:", err)
		return 2
	}
	if cfg.Pinning.Enabled {
		pm, err := pinning.New(pinning.Options{
			Client: client, FastGateway: cfg.Control.FastGateway, SlowGateway: cfg.Pinning.SlowGateway,
			FastMark: cfg.Pinning.FastMark, SlowMark: cfg.Pinning.SlowMark,
			FastTable: cfg.Pinning.FastTable, SlowTable: cfg.Pinning.SlowTable,
			InterfaceList: cfg.Pinning.InterfaceList,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "rosflowd: pinning:", err)
			return 2
		}
		rep, err := pm.Ensure(context.Background())
		if err != nil {
			fmt.Fprintln(os.Stderr, "rosflowd: pinning preflight failed; no route mutations will run:", err)
			return 2
		}
		logger.Info("connmark route pinning ready", "fast_rule", rep.FastRuleID, "slow_rule", rep.SlowRuleID,
			"fast_table", cfg.Pinning.FastTable, "slow_table", cfg.Pinning.SlowTable, "fast_mark", cfg.Pinning.FastMark,
			"slow_mark", cfg.Pinning.SlowMark, "created", rep.Created)
	}
	tel, err := telemetry.New(telemetry.Config{
		Window: cfg.Telemetry.Window.Duration, StaleAfter: cfg.Telemetry.StaleAfter.Duration,
		ActiveTimeout:        cfg.Telemetry.ExpectedFlowActiveTimeout.Duration,
		InactiveTimeout:      cfg.Telemetry.ExpectedFlowInactiveTimeout.Duration,
		MinWindowBytes:       cfg.Telemetry.MinWindowBytes,
		MinConnectionSeconds: cfg.Telemetry.MinConnectionSeconds,
		CandidatePrefixes:    candidate, ExcludePrefixes: exclude,
		FastInterfaceID:        cfg.Telemetry.FastInterfaceID,
		SlotUDPHold:            cfg.Telemetry.SlotUDPHold.Duration,
		SlotTCPEstablishedHold: cfg.Telemetry.SlotTCPEstablishedHold.Duration,
		SlotTCPClosingHold:     cfg.Telemetry.SlotTCPClosingHold.Duration,
		SlotTCPHandshakeHold:   cfg.Telemetry.SlotTCPHandshakeHold.Duration,
		SlotICMPHold:           cfg.Telemetry.SlotICMPHold.Duration,
		SlotOtherHold:          cfg.Telemetry.SlotOtherHold.Duration,
		SlotSafetyFactor:       cfg.Telemetry.SlotSafetyFactor,
		SlotGuardMargin:        cfg.Telemetry.SlotGuardMargin,
	}, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "rosflowd:", err)
		return 2
	}
	d, err := daemon.New(daemon.Options{
		Config: cfg, Telemetry: tel, Routes: routeMgr, Logger: logger, Version: version,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "rosflowd:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := d.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("rosflowd exited with error", "error", err)
		return 1
	}
	return 0
}
