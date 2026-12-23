// Package pinning installs RouterOS connection-mark policy routing so an
// established connection keeps its WAN while /32 routes change only which WAN
// newly arriving connections select. Pinning never reads or mutates conntrack.
package pinning

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

type Doer interface {
	Do(ctx context.Context, method, path string, query url.Values, in, out any) error
}

type Options struct {
	Client         Doer
	FastGateway    string
	SlowGateway    string
	FastMark       string
	SlowMark       string
	FastTable      string
	SlowTable      string
	InterfaceList  string
	CommentPrefix  string
	Now            func() time.Time
	Sleep          func(context.Context, time.Duration) error
	ActiveAttempts int
	ActiveInterval time.Duration
}

type Manager struct {
	client         Doer
	fastGateway    string
	slowGateway    string
	fastMark       string
	slowMark       string
	fastTable      string
	slowTable      string
	list           string
	prefix         string
	sleep          func(context.Context, time.Duration) error
	activeAttempts int
	activeInterval time.Duration
}

// Report describes the installed policy objects. It contains no credentials.
type Report struct {
	FastRuleID  string `json:"fast_rule_id"`
	SlowRuleID  string `json:"slow_rule_id"`
	FastRouteID string `json:"fast_route_id"`
	SlowRouteID string `json:"slow_route_id"`
	Created     int    `json:"created"`
}

type object map[string]any

func field(o object, name string) string {
	if v, ok := o[name]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func boolField(o object, name string) bool { return field(o, name) == "true" }

func New(opts Options) (*Manager, error) {
	if opts.Client == nil {
		return nil, errors.New("pinning: nil REST client")
	}
	required := map[string]string{
		"fast gateway": opts.FastGateway, "slow gateway": opts.SlowGateway,
		"fast mark": opts.FastMark, "slow mark": opts.SlowMark,
		"fast table": opts.FastTable, "slow table": opts.SlowTable, "interface list": opts.InterfaceList,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "/\r\n") {
			return nil, fmt.Errorf("pinning: invalid %s %q", name, value)
		}
	}
	if opts.FastMark == opts.SlowMark || opts.FastMark == "no-mark" || opts.SlowMark == "no-mark" {
		return nil, errors.New("pinning: fast and slow marks must be distinct non-empty marks")
	}
	if opts.FastTable == opts.SlowTable || opts.FastTable == "main" || opts.SlowTable == "main" {
		return nil, errors.New("pinning: fast and slow tables must be distinct custom tables")
	}
	if opts.CommentPrefix == "" {
		opts.CommentPrefix = "rosflowd:pin"
	}
	if strings.ContainsAny(opts.CommentPrefix, "\r\n") {
		return nil, errors.New("pinning: invalid comment prefix")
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
	if opts.ActiveAttempts <= 0 {
		opts.ActiveAttempts = 15
	}
	if opts.ActiveInterval <= 0 {
		opts.ActiveInterval = 200 * time.Millisecond
	}
	return &Manager{
		client: opts.Client, fastGateway: opts.FastGateway, slowGateway: opts.SlowGateway,
		fastMark: opts.FastMark, slowMark: opts.SlowMark, fastTable: opts.FastTable, slowTable: opts.SlowTable,
		list: opts.InterfaceList, prefix: opts.CommentPrefix, sleep: opts.Sleep,
		activeAttempts: opts.ActiveAttempts, activeInterval: opts.ActiveInterval,
	}, nil
}

func (m *Manager) get(ctx context.Context, path string, query url.Values) ([]object, error) {
	var out []object
	if err := m.client.Do(ctx, "GET", path, query, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (m *Manager) ensureTable(ctx context.Context, name string) (bool, error) {
	tables, err := m.get(ctx, "/routing/table", nil)
	if err != nil {
		return false, err
	}
	id := ""
	for _, t := range tables {
		if field(t, "name") == name {
			id = field(t, ".id")
			break
		}
	}
	created := false
	if id == "" {
		var out object
		if err := m.client.Do(ctx, "PUT", "/routing/table", nil, map[string]any{"name": name}, &out); err != nil {
			return false, err
		}
		id = field(out, ".id")
		created = true
		if id == "" {
			tables, err = m.get(ctx, "/routing/table", nil)
			if err != nil {
				return false, err
			}
			for _, t := range tables {
				if field(t, "name") == name {
					id = field(t, ".id")
					break
				}
			}
		}
		if id == "" {
			return false, fmt.Errorf("pinning: created routing table %q cannot be located", name)
		}
	}
	// RouterOS 7.23 does not make a newly REST-created routing table selectable
	// as new-routing-mark until the table's FIB/default field is persisted.
	// Keeping FIB off is sufficient; this PATCH also repairs tables left by an
	// earlier interrupted Ensure. Without it RouterOS rejects mangle PUTs with
	// "input does not match any value of new-routing-mark".
	p, err := resourcePath("/routing/table", id)
	if err != nil {
		return false, err
	}
	if err := m.client.Do(ctx, "PATCH", p, nil, map[string]any{"fib": "false"}, nil); err != nil {
		return false, fmt.Errorf("pinning: activate routing table %q: %w", name, err)
	}
	return created, nil
}

func resourcePath(base, id string) (string, error) {
	if !strings.HasPrefix(id, "*") || len(id) < 2 || strings.ContainsAny(id, "/?#%") {
		return "", fmt.Errorf("pinning: unsafe RouterOS resource id %q", id)
	}
	return base + "/" + id, nil
}

func (m *Manager) ensureRoute(ctx context.Context, table, gateway, role string) (id string, created bool, err error) {
	comment := m.prefix + ":route:" + role
	q := url.Values{"comment": {comment}}
	routes, err := m.get(ctx, "/ip/route", q)
	if err != nil {
		return "", false, err
	}
	var owned []object
	for _, r := range routes {
		if field(r, "comment") == comment {
			owned = append(owned, r)
		}
	}
	if len(owned) > 1 {
		return "", false, fmt.Errorf("pinning: multiple routes carry owned comment %q", comment)
	}
	// A foreign default route in one of our dedicated tables would compete with
	// the route we are about to install. Refuse rather than creating ECMP.
	q = url.Values{"routing-table": {table}}
	tableRoutes, err := m.get(ctx, "/ip/route", q)
	if err != nil {
		return "", false, err
	}
	for _, r := range tableRoutes {
		if field(r, "dst-address") == "0.0.0.0/0" && field(r, "comment") != comment {
			return "", false, fmt.Errorf("pinning: foreign default route already exists in table %q", table)
		}
	}
	if len(owned) == 1 {
		r := owned[0]
		id = field(r, ".id")
		if id == "" {
			return "", false, errors.New("pinning: route has no .id")
		}
		if field(r, "gateway") != gateway || field(r, "routing-table") != table || field(r, "distance") != "1" || boolField(r, "disabled") {
			p, err := resourcePath("/ip/route", id)
			if err != nil {
				return "", false, err
			}
			if err := m.client.Do(ctx, "PATCH", p, nil, map[string]any{"gateway": gateway, "distance": "1", "disabled": "false"}, nil); err != nil {
				return "", false, err
			}
		}
		return id, false, nil
	}
	var out object
	err = m.client.Do(ctx, "PUT", "/ip/route", nil, map[string]any{
		"dst-address": "0.0.0.0/0", "gateway": gateway, "distance": "1", "routing-table": table, "comment": comment,
	}, &out)
	if err != nil {
		return "", false, err
	}
	id = field(out, ".id")
	if id == "" {
		// Some RouterOS versions return an empty body for PUT; locate by the
		// unique owned comment on the next read.
		rs, err := m.get(ctx, "/ip/route", q)
		if err != nil {
			return "", false, err
		}
		for _, r := range rs {
			if field(r, "comment") == comment {
				if id != "" {
					return "", false, fmt.Errorf("pinning: duplicate owned route %q", comment)
				}
				id = field(r, ".id")
			}
		}
	}
	if id == "" {
		return "", false, fmt.Errorf("pinning: created route %q not found", comment)
	}
	return id, true, nil
}

func (m *Manager) routeActive(ctx context.Context, table, gateway, role string) (bool, error) {
	comment := m.prefix + ":route:" + role
	routes, err := m.get(ctx, "/ip/route", url.Values{"comment": {comment}, "routing-table": {table}})
	if err != nil {
		return false, err
	}
	for _, r := range routes {
		if field(r, "comment") == comment && field(r, "routing-table") == table && field(r, "gateway") == gateway &&
			field(r, "dst-address") == "0.0.0.0/0" && !boolField(r, "disabled") && boolField(r, "active") {
			return true, nil
		}
	}
	return false, nil
}

func (m *Manager) waitActive(ctx context.Context, table, gateway, role string) error {
	for attempt := 0; attempt < m.activeAttempts; attempt++ {
		ok, err := m.routeActive(ctx, table, gateway, role)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if attempt+1 < m.activeAttempts {
			if err := m.sleep(ctx, m.activeInterval); err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("pinning: default route in table %q via %q is not active; refusing to enable pin rules", table, gateway)
}

func (m *Manager) ensureInterfaceList(ctx context.Context) error {
	lists, err := m.get(ctx, "/interface/list", nil)
	if err != nil {
		return err
	}
	for _, l := range lists {
		if field(l, "name") == m.list {
			return nil
		}
	}
	return fmt.Errorf("pinning: interface list %q does not exist", m.list)
}

func (m *Manager) requireMarkProducer(ctx context.Context, mark string) error {
	rules, err := m.get(ctx, "/ip/firewall/mangle", nil)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if !boolField(r, "disabled") && field(r, "action") == "mark-connection" && field(r, "new-connection-mark") == mark {
			return nil
		}
	}
	return fmt.Errorf("pinning: no enabled mangle rule produces connection-mark %q; refusing to install pin rules", mark)
}

func (m *Manager) pinDesired(mark, table, role string) map[string]any {
	return map[string]any{
		"chain": "prerouting", "action": "mark-routing", "connection-mark": mark,
		"new-routing-mark": table, "in-interface-list": m.list, "dst-address-type": "!local", "passthrough": "false",
		"disabled": "false", "comment": m.prefix + ":rule:" + role,
	}
}

func ruleMatches(r object, desired map[string]any) bool {
	for k, v := range desired {
		if field(r, k) != fmt.Sprint(v) {
			return false
		}
	}
	return true
}

// Ensure creates the two dedicated tables/default routes and then enables the
// two existing-mark pin rules. Calling it repeatedly is safe. Nothing is
// changed in conntrack and no packet payload or active connection is touched.
func (m *Manager) Ensure(ctx context.Context) (Report, error) {
	var rep Report
	createdRules := map[string]bool{}
	rollbackRules := func() {
		for id := range createdRules {
			if p, err := resourcePath("/ip/firewall/mangle", id); err == nil {
				_ = m.client.Do(context.Background(), "PATCH", p, nil, map[string]any{"disabled": "true"}, nil)
			}
		}
	}
	for _, table := range []string{m.slowTable, m.fastTable} {
		created, err := m.ensureTable(ctx, table)
		if err != nil {
			return rep, fmt.Errorf("pinning: ensure table %q: %w", table, err)
		}
		if created {
			rep.Created++
		}
	}
	if err := m.ensureInterfaceList(ctx); err != nil {
		return rep, err
	}
	if err := m.requireMarkProducer(ctx, m.slowMark); err != nil {
		return rep, err
	}
	if err := m.requireMarkProducer(ctx, m.fastMark); err != nil {
		return rep, err
	}
	type routeSpec struct{ table, gateway, role string }
	specs := []routeSpec{{m.slowTable, m.slowGateway, "o"}, {m.fastTable, m.fastGateway, "f"}}
	for _, s := range specs {
		id, created, err := m.ensureRoute(ctx, s.table, s.gateway, s.role)
		if err != nil {
			return rep, fmt.Errorf("pinning: ensure route %s: %w", s.role, err)
		}
		if created {
			rep.Created++
		}
		if s.role == "f" {
			rep.FastRouteID = id
		} else {
			rep.SlowRouteID = id
		}
		if err := m.waitActive(ctx, s.table, s.gateway, s.role); err != nil {
			return rep, err
		}
	}

	rules, err := m.get(ctx, "/ip/firewall/mangle", nil)
	if err != nil {
		return rep, err
	}
	type ruleSpec struct{ role, mark, table string }
	rspecs := []ruleSpec{{"o", m.slowMark, m.slowTable}, {"f", m.fastMark, m.fastTable}}
	ruleIDs := map[string]string{}
	wasEnabled := map[string]bool{}
	for _, s := range rspecs {
		comment := m.prefix + ":rule:" + s.role
		var owned []object
		for _, r := range rules {
			if field(r, "comment") == comment {
				owned = append(owned, r)
			}
		}
		if len(owned) > 1 {
			rollbackRules()
			return rep, fmt.Errorf("pinning: multiple mangle rules carry owned comment %q", comment)
		}
		if len(owned) == 1 {
			id := field(owned[0], ".id")
			if id == "" {
				rollbackRules()
				return rep, fmt.Errorf("pinning: owned rule %q has no .id", comment)
			}
			ruleIDs[s.role] = id
			wasEnabled[s.role] = !boolField(owned[0], "disabled")
			continue
		}
		body := m.pinDesired(s.mark, s.table, s.role)
		body["disabled"] = "true"
		var out object
		if err := m.client.Do(ctx, "PUT", "/ip/firewall/mangle", nil, body, &out); err != nil {
			rollbackRules()
			return rep, fmt.Errorf("pinning: create rule %q: %w", comment, err)
		}
		id := field(out, ".id")
		if id == "" {
			// Re-read to resolve the id when a RouterOS build returns no body.
			rs, err := m.get(ctx, "/ip/firewall/mangle", nil)
			if err != nil {
				return rep, err
			}
			for _, r := range rs {
				if field(r, "comment") == comment {
					if id != "" && id != field(r, ".id") {
						rollbackRules()
						return rep, fmt.Errorf("pinning: duplicate owned rule %q", comment)
					}
					id = field(r, ".id")
				}
			}
		}
		if id == "" {
			return rep, fmt.Errorf("pinning: created rule %q cannot be located", comment)
		}
		createdRules[id] = true
		ruleIDs[s.role] = id
		rep.Created++
	}
	// Normalize both managed rules before enabling them. New rules were
	// created disabled, so an error here cannot leave only half configured.
	for _, s := range rspecs {
		id := ruleIDs[s.role]
		p, err := resourcePath("/ip/firewall/mangle", id)
		if err != nil {
			rollbackRules()
			return rep, err
		}
		// Preserve the existing enabled/disabled state while patching fields.
		body := m.pinDesired(s.mark, s.table, s.role)
		if createdRules[id] || !wasEnabled[s.role] {
			body["disabled"] = "true"
		}
		if err := m.client.Do(ctx, "PATCH", p, nil, body, nil); err != nil {
			rollbackRules()
			return rep, fmt.Errorf("pinning: configure rule %s: %w", s.role, err)
		}
	}
	// Enable the slow pin first (same primary WAN as default main), then the
	// fast pin. Existing route traffic keeps its current WAN in both steps.
	for _, s := range rspecs {
		id := ruleIDs[s.role]
		p, err := resourcePath("/ip/firewall/mangle", id)
		if err != nil {
			rollbackRules()
			return rep, err
		}
		if err := m.client.Do(ctx, "PATCH", p, nil, map[string]any{"disabled": "false"}, nil); err != nil {
			rollbackRules()
			return rep, fmt.Errorf("pinning: enable rule %s: %w", s.role, err)
		}
	}
	rep.SlowRuleID = ruleIDs["o"]
	rep.FastRuleID = ruleIDs["f"]

	// Read back enabled rules as a last guard against silent REST rejection.
	verify, err := m.get(ctx, "/ip/firewall/mangle", nil)
	if err != nil {
		return rep, err
	}
	byID := map[string]object{}
	for _, r := range verify {
		byID[field(r, ".id")] = r
	}
	for _, s := range rspecs {
		desired := m.pinDesired(s.mark, s.table, s.role)
		r, ok := byID[ruleIDs[s.role]]
		if !ok || !ruleMatches(r, desired) {
			rollbackRules()
			return rep, fmt.Errorf("pinning: rule %s failed read-back verification", s.role)
		}
	}
	return rep, nil
}

// Cleanup disables and removes only objects carrying our exact comment prefix.
// It is used by tests/operators, never automatically during normal shutdown.
func (m *Manager) Cleanup(ctx context.Context) error {
	var errs []string
	rules, err := m.get(ctx, "/ip/firewall/mangle", nil)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if strings.HasPrefix(field(r, "comment"), m.prefix+":rule:") {
			if p, err := resourcePath("/ip/firewall/mangle", field(r, ".id")); err == nil {
				if err := m.client.Do(ctx, "PATCH", p, nil, map[string]any{"disabled": "true"}, nil); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
	}
	for _, r := range rules {
		if strings.HasPrefix(field(r, "comment"), m.prefix+":rule:") {
			if p, err := resourcePath("/ip/firewall/mangle", field(r, ".id")); err == nil {
				if err := m.client.Do(ctx, "DELETE", p, nil, nil, nil); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
	}
	routes, err := m.get(ctx, "/ip/route", nil)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if strings.HasPrefix(field(r, "comment"), m.prefix+":route:") {
			if p, err := resourcePath("/ip/route", field(r, ".id")); err == nil {
				if err := m.client.Do(ctx, "DELETE", p, nil, nil, nil); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
	}
	sort.Strings(errs)
	if len(errs) > 0 {
		return fmt.Errorf("pinning cleanup: %s", strings.Join(errs, "; "))
	}
	return nil
}
