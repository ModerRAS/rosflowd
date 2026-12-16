package daemon

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"rosflowd/internal/config"
	"rosflowd/internal/routeros"
	"rosflowd/internal/routes"
	"rosflowd/internal/telemetry"
)

type e2eRouter struct {
	mu     sync.Mutex
	routes []routes.Route
	nextID int
	added  chan routes.Route
}

func (f *e2eRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if u, p, ok := r.BasicAuth(); !ok || u != "rosflowd" || p != "secret" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/rest/ip/route") {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		f.mu.Lock()
		comment := r.URL.Query().Get("comment")
		dst := r.URL.Query().Get("dst-address")
		out := make([]routes.Route, 0)
		for _, rt := range f.routes {
			if comment != "" && rt.Comment != comment {
				continue
			}
			if dst != "" && rt.DstAddress != dst {
				continue
			}
			out = append(out, rt)
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	case http.MethodPut:
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.nextID++
		rt := routes.Route{
			ID: "*" + string(rune('0'+f.nextID)), DstAddress: body["dst-address"], Gateway: body["gateway"],
			RoutingTable: body["routing-table"], Comment: body["comment"],
		}
		f.routes = append(f.routes, rt)
		f.mu.Unlock()
		select {
		case f.added <- rt:
		default:
		}
		w.WriteHeader(http.StatusCreated)
	case http.MethodDelete:
		id := strings.TrimPrefix(r.URL.Path, "/rest/ip/route/")
		f.mu.Lock()
		for i, rt := range f.routes {
			if rt.ID == id {
				f.routes = append(f.routes[:i], f.routes[i+1:]...)
				break
			}
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func be16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func be32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func be64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func setBytes(id uint16, payload []byte) []byte {
	payload = pad4(payload)
	out := append(be16(id), be16(uint16(4+len(payload)))...)
	return append(out, payload...)
}

// ipfixPacket builds one IPFIX message carrying an inline template and one
// download flow record (remote source -> local destination).
func ipfixPacket(seq uint32, src, dst string, now time.Time, octets uint32) []byte {
	type field struct {
		id  uint16
		len uint16
	}
	fields := []field{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {1, 4}, {152, 8}, {153, 8}}
	var tmpl []byte
	tmpl = append(tmpl, be16(256)...)
	tmpl = append(tmpl, be16(uint16(len(fields)))...)
	for _, f := range fields {
		tmpl = append(tmpl, be16(f.id)...)
		tmpl = append(tmpl, be16(f.len)...)
	}
	var rec []byte
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	rec = append(rec, s[:]...)
	rec = append(rec, d[:]...)
	rec = append(rec, be16(443)...)
	rec = append(rec, be16(50000)...)
	rec = append(rec, 6)
	rec = append(rec, be32(octets)...)
	rec = append(rec, be64(uint64(now.Add(-5*time.Second).UnixMilli()))...)
	rec = append(rec, be64(uint64(now.UnixMilli()))...)
	body := append(setBytes(2, tmpl), setBytes(256, rec)...)
	hdr := make([]byte, 16)
	binary.BigEndian.PutUint16(hdr[0:2], 10)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(16+len(body)))
	binary.BigEndian.PutUint32(hdr[4:8], uint32(now.Unix()))
	binary.BigEndian.PutUint32(hdr[8:12], seq)
	binary.BigEndian.PutUint32(hdr[12:16], 77)
	return append(hdr, body...)
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func TestRunEndToEndUDPIPFIXToFakeRouterOSREST(t *testing.T) {
	fr := &e2eRouter{added: make(chan routes.Route, 4)}
	ts := httptest.NewServer(fr)
	defer ts.Close()

	cfg := config.Default()
	cfg.Router.URL = ts.URL
	cfg.Listen = freeUDPAddr(t)
	cfg.StatusListen = ""
	cfg.DryRun = false
	cfg.Telemetry.Window = config.Duration{Duration: 10 * time.Second}
	cfg.Telemetry.Warmup = config.Duration{}
	cfg.Telemetry.StaleAfter = config.Duration{Duration: time.Second}
	cfg.Telemetry.CandidateCIDRs = []string{"0.0.0.0/0"}
	cfg.Telemetry.MinWindowBytes = 0
	cfg.Telemetry.MinConnectionSeconds = 0
	cfg.Telemetry.ExpectedFlowActiveTimeout = config.Duration{Duration: 500 * time.Millisecond}
	cfg.Telemetry.ExpectedFlowInactiveTimeout = config.Duration{Duration: 200 * time.Millisecond}
	cfg.Control.Interval = config.Duration{Duration: 25 * time.Millisecond}
	cfg.Control.TargetConnections = 100
	cfg.Control.HardLimitEsts = 130
	cfg.Control.BaseCutoffBytesPerConnSec = 1000
	cfg.Control.PromoteTicks = 1
	cfg.Control.EvictTicks = 1
	cfg.Control.MaxRoutes = 100
	cfg.Control.FastGateway = "pppoe-outF"
	cfg.Control.RouteComment = testComment
	cfg.Control.IdleRetention = config.Duration{Duration: time.Hour}
	cfg.Control.MinDwell = config.Duration{Duration: time.Second}
	cfg.PID = zeroPID()

	cand, _ := telemetry.ParsePrefixes(cfg.Telemetry.CandidateCIDRs)
	excl, _ := telemetry.ParsePrefixes(cfg.Telemetry.ExcludeCIDRs)
	now := time.Now()
	tel, err := telemetry.New(telemetry.Config{
		Window: cfg.Telemetry.Window.Duration, StaleAfter: cfg.Telemetry.StaleAfter.Duration,
		ActiveTimeout: cfg.Telemetry.ExpectedFlowActiveTimeout.Duration, InactiveTimeout: cfg.Telemetry.ExpectedFlowInactiveTimeout.Duration,
		MinWindowBytes: cfg.Telemetry.MinWindowBytes, MinConnectionSeconds: cfg.Telemetry.MinConnectionSeconds,
		CandidatePrefixes: cand, ExcludePrefixes: excl,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := routeros.NewClient(routeros.Options{BaseURL: ts.URL, Username: "rosflowd", Password: "secret", RequestTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rm, err := routes.New(routes.Options{Client: cl, Comment: cfg.Control.RouteComment, FastGateway: cfg.Control.FastGateway, MaxOpsPerSec: 1000})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	d, err := New(Options{Config: cfg, Telemetry: tel, Routes: rm, Logger: logger, Version: "e2e"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	time.Sleep(80 * time.Millisecond) // allow UDP listener and preflight to start

	const want = "203.0.113.77"
	conn, err := net.Dial("udp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The template + data record are inline in one packet. CE is about 20,000
	// bytes/connection-second (100000 bytes over 5 seconds), above cutoff 1000.
	if _, err := conn.Write(ipfixPacket(1, want, "192.168.1.50", time.Now(), 100000)); err != nil {
		t.Fatal(err)
	}
	select {
	case rt := <-fr.added:
		if rt.DstAddress != want+"/32" || rt.Gateway != "pppoe-outF" || rt.RoutingTable != "main" || rt.Comment != testComment {
			t.Fatalf("E2E added route wrong: %+v", rt)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for route added from UDP IPFIX flow")
	}
	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop")
	}
	// Routes are deliberately left in place on shutdown.
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(fr.routes) != 1 || fr.routes[0].DstAddress != want+"/32" {
		t.Fatalf("route not persisted after shutdown: %+v", fr.routes)
	}
}
