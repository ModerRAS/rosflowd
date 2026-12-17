// Package routes owns the RouterOS main-table /32 routes managed by rosflowd.
// Ownership is established by an exact comment marker; untagged routes are
// never modified or deleted.
package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"rosflowd/internal/routeros"
)

type Boolish bool

func (b *Boolish) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*b = false
		return nil
	}
	if len(s) >= 2 && s[0] == '"' {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		str = strings.ToLower(strings.TrimSpace(str))
		switch str {
		case "true", "yes", "on", "1":
			*b = true
			return nil
		case "false", "no", "off", "0", "":
			*b = false
			return nil
		}
		return fmt.Errorf("invalid boolean %q", str)
	}
	switch strings.ToLower(s) {
	case "true", "1":
		*b = true
	case "false", "0":
		*b = false
	default:
		return fmt.Errorf("invalid boolean %s", s)
	}
	return nil
}

type Route struct {
	ID           string  `json:".id"`
	DstAddress   string  `json:"dst-address"`
	Gateway      string  `json:"gateway"`
	Distance     string  `json:"distance"`
	RoutingTable string  `json:"routing-table"`
	Dynamic      Boolish `json:"dynamic"`
	Disabled     Boolish `json:"disabled"`
	Active       Boolish `json:"active"`
	Comment      string  `json:"comment"`
}

type Options struct {
	Client        *routeros.Client
	Comment       string
	FastGateway   string
	RouteDistance int
	MaxOpsPerSec  float64
	Now           func() time.Time
	Sleep         func(context.Context, time.Duration) error
}

type Manager struct {
	client        *routeros.Client
	comment       string
	fastGateway   string
	routeDistance int
	now           func() time.Time
	sleep         func(context.Context, time.Duration) error

	mu       sync.Mutex
	rate     float64
	burst    float64
	tokens   float64
	lastFill time.Time
}

func New(opts Options) (*Manager, error) {
	if opts.Client == nil {
		return nil, fmt.Errorf("routes: nil client")
	}
	if opts.Comment == "" || opts.FastGateway == "" {
		return nil, fmt.Errorf("routes: comment and fast gateway must not be empty")
	}
	if opts.MaxOpsPerSec <= 0 {
		opts.MaxOpsPerSec = 1
	}
	if opts.RouteDistance == 0 {
		opts.RouteDistance = 10
	}
	if opts.RouteDistance < 1 || opts.RouteDistance > 255 {
		return nil, fmt.Errorf("routes: distance must be between 1 and 255")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Sleep == nil {
		opts.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	burst := opts.MaxOpsPerSec * 2
	if burst < 1 {
		burst = 1
	}
	return &Manager{
		client: opts.Client, comment: opts.Comment, fastGateway: opts.FastGateway, routeDistance: opts.RouteDistance,
		now: opts.Now, sleep: opts.Sleep, rate: opts.MaxOpsPerSec, burst: burst,
		tokens: burst, lastFill: opts.Now(),
	}, nil
}

var routeProps = ".id,dst-address,gateway,distance,active,routing-table,dynamic,disabled,comment"

// HostPrefix formats an IPv4 address as an explicit /32 prefix.
func HostPrefix(ip netip.Addr) string { return ip.String() + "/32" }

func routeHostIP(s string) (netip.Addr, bool) {
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Bits() == 32 {
		return p.Addr(), true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return a, true
	}
	return netip.Addr{}, false
}

func isMain(r Route) bool { return r.RoutingTable == "" || r.RoutingTable == "main" }

// Owned returns only routes carrying the exact configured comment. The query
// is server-side filtered with .proplist and comment=, so it never pulls the
// whole routing table on each control cycle.
func (m *Manager) Owned(ctx context.Context) ([]Route, error) {
	q := url.Values{}
	q.Set(".proplist", routeProps)
	q.Set("comment", m.comment)
	var all []Route
	if err := m.client.Do(ctx, "GET", "/ip/route", q, nil, &all); err != nil {
		return nil, err
	}
	out := make([]Route, 0, len(all))
	for _, r := range all {
		if r.Comment == m.comment {
			out = append(out, r)
		}
	}
	return out, nil
}

// ClassifyOwned validates the exact-tag snapshot. Only valid, unique, static
// main-table routes to the configured gateway are returned in valid. Every
// anomaly is reported and excluded from mutation.
func ClassifyOwned(tagged []Route, fastGateway, comment string) (map[netip.Addr]Route, []string) {
	valid := make(map[netip.Addr]Route)
	var anomalies []string
	groups := make(map[netip.Addr][]Route)
	for _, r := range tagged {
		if r.Comment != comment {
			anomalies = append(anomalies, fmt.Sprintf("route %s: unexpected comment %q", r.ID, r.Comment))
			continue
		}
		ip, ok := routeHostIP(r.DstAddress)
		if !ok {
			anomalies = append(anomalies, fmt.Sprintf("route %s: tagged route is not an IPv4 /32 host route: %q", r.ID, r.DstAddress))
			continue
		}
		groups[ip] = append(groups[ip], r)
	}
	for ip, group := range groups {
		if len(group) != 1 {
			anomalies = append(anomalies, fmt.Sprintf("%s: %d tagged routes for the same destination; leaving all untouched", ip, len(group)))
			continue
		}
		r := group[0]
		switch {
		case !isMain(r):
			anomalies = append(anomalies, fmt.Sprintf("%s: tagged route %s is in table %q, not main", ip, r.ID, r.RoutingTable))
		case bool(r.Dynamic):
			anomalies = append(anomalies, fmt.Sprintf("%s: tagged route %s is dynamic", ip, r.ID))
		case bool(r.Disabled):
			anomalies = append(anomalies, fmt.Sprintf("%s: tagged route %s is disabled", ip, r.ID))
		case strings.TrimSpace(r.Gateway) != fastGateway:
			anomalies = append(anomalies, fmt.Sprintf("%s: tagged route %s has gateway %q, expected %q", ip, r.ID, r.Gateway, fastGateway))
		default:
			valid[ip] = r
		}
	}
	return valid, anomalies
}

// Defaults reads only main-table default routes for dry-run/preflight audit.
func (m *Manager) Defaults(ctx context.Context) ([]Route, error) {
	q := url.Values{}
	q.Set(".proplist", routeProps)
	q.Set("dst-address", "0.0.0.0/0")
	var all []Route
	if err := m.client.Do(ctx, "GET", "/ip/route", q, nil, &all); err != nil {
		return nil, err
	}
	out := make([]Route, 0, len(all))
	for _, r := range all {
		if strings.HasPrefix(r.DstAddress, "0.0.0.0/0") && isMain(r) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *Manager) waitToken(ctx context.Context) error {
	for {
		m.mu.Lock()
		now := m.now()
		elapsed := now.Sub(m.lastFill).Seconds()
		if elapsed > 0 {
			m.tokens += elapsed * m.rate
			if m.tokens > m.burst {
				m.tokens = m.burst
			}
			m.lastFill = now
		}
		if m.tokens >= 1 {
			m.tokens -= 1
			m.mu.Unlock()
			return nil
		}
		need := (1 - m.tokens) / m.rate
		m.mu.Unlock()
		wait := time.Duration(need * float64(time.Second))
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		if err := m.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (m *Manager) forDestination(ctx context.Context, ip netip.Addr) ([]Route, error) {
	q := url.Values{}
	q.Set(".proplist", routeProps)
	q.Set("dst-address", HostPrefix(ip))
	var all []Route
	if err := m.client.Do(ctx, "GET", "/ip/route", q, nil, &all); err != nil {
		return nil, err
	}
	out := make([]Route, 0, len(all))
	for _, r := range all {
		rIP, ok := routeHostIP(r.DstAddress)
		if ok && rIP == ip {
			out = append(out, r)
		}
	}
	return out, nil
}

type AddOutcome string

const (
	Added            AddOutcome = "added"
	AlreadyOwned     AddOutcome = "already_owned"
	AlreadySatisfied AddOutcome = "already_satisfied_foreign"
	Conflict         AddOutcome = "conflict"
)

type AddResult struct {
	Outcome AddOutcome
	Detail  string
}

// CheckAndAdd performs a destination-specific conflict query and only adds a
// tag-bearing static main route when no active /32 route for that destination
// exists. It never overwrites or removes foreign routes.
func (m *Manager) CheckAndAdd(ctx context.Context, ip netip.Addr) (AddResult, error) {
	existing, err := m.forDestination(ctx, ip)
	if err != nil {
		return AddResult{}, fmt.Errorf("query existing route: %w", err)
	}
	var validManaged int
	var foreignF bool
	var conflicts []string
	for _, r := range existing {
		if r.Disabled {
			continue
		}
		if !isMain(r) {
			if r.Comment == m.comment {
				conflicts = append(conflicts, fmt.Sprintf("tagged route %s anomaly (table %q)", r.ID, r.RoutingTable))
			}
			continue
		}
		if r.Comment == m.comment {
			if r.Dynamic || strings.TrimSpace(r.Gateway) != m.fastGateway {
				conflicts = append(conflicts, fmt.Sprintf("tagged route %s anomaly (dynamic=%t gateway=%q)", r.ID, bool(r.Dynamic), r.Gateway))
			} else {
				validManaged++
			}
			continue
		}
		if r.Dynamic {
			conflicts = append(conflicts, fmt.Sprintf("active dynamic route %s via %q", r.ID, r.Gateway))
			continue
		}
		if strings.TrimSpace(r.Gateway) == m.fastGateway {
			foreignF = true
		} else {
			conflicts = append(conflicts, fmt.Sprintf("untagged route %s via %q", r.ID, r.Gateway))
		}
	}
	if len(conflicts) > 0 {
		return AddResult{Outcome: Conflict, Detail: strings.Join(conflicts, "; ")}, nil
	}
	if validManaged > 1 {
		return AddResult{Outcome: Conflict, Detail: "multiple tagged routes for destination"}, nil
	}
	if validManaged == 1 {
		return AddResult{Outcome: AlreadyOwned, Detail: "tagged route already present"}, nil
	}
	if foreignF {
		return AddResult{Outcome: AlreadySatisfied, Detail: fmt.Sprintf("untagged static route already points to %s", m.fastGateway)}, nil
	}
	if err := m.waitToken(ctx); err != nil {
		return AddResult{}, err
	}
	body := map[string]string{
		"dst-address":   HostPrefix(ip),
		"gateway":       m.fastGateway,
		"routing-table": "main",
		"comment":       m.comment,
		"distance":      strconv.Itoa(m.routeDistance),
	}
	if err := m.client.Do(ctx, "PUT", "/ip/route", nil, body, nil); err != nil {
		return AddResult{}, fmt.Errorf("add route: %w", err)
	}
	return AddResult{Outcome: Added, Detail: fmt.Sprintf("dst=%s gateway=%s", HostPrefix(ip), m.fastGateway)}, nil
}

// Delete removes a previously verified managed route by its RouterOS .id.
func (m *Manager) Delete(ctx context.Context, id string) error {
	if id == "" || strings.HasPrefix(id, "/") {
		return fmt.Errorf("routes: refusing invalid route id %q", id)
	}
	if err := m.waitToken(ctx); err != nil {
		return err
	}
	if err := m.client.Do(ctx, "DELETE", "/ip/route/"+id, nil, nil, nil); err != nil {
		return fmt.Errorf("delete route %s: %w", id, err)
	}
	return nil
}
