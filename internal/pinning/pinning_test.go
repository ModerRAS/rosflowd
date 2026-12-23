package pinning

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

type fakeREST struct {
	t        *testing.T
	nextID   int
	seq      []string
	objects  map[string][]object
	inactive map[string]bool
	failPUT  map[string]bool
	puts     int
	patches  int
	deletes  int
}

func newFake() *fakeREST {
	f := &fakeREST{t: nil, nextID: 100, objects: map[string][]object{}, inactive: map[string]bool{}, failPUT: map[string]bool{}}
	f.objects["/routing/table"] = []object{{".id": "*0", "name": "main"}, {".id": "*1", "name": "rt_inbound"}}
	f.objects["/interface/list"] = []object{{"name": "LAN"}, {"name": "WAN"}}
	f.objects["/ip/firewall/mangle"] = []object{
		{".id": "*10", "chain": "postrouting", "action": "mark-connection", "new-connection-mark": "wan_pppoe", "connection-mark": "no-mark", "disabled": "false"},
		{".id": "*11", "chain": "postrouting", "action": "mark-connection", "new-connection-mark": "wan_ether2", "connection-mark": "no-mark", "disabled": "false"},
		{".id": "*12", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "rt_inbound", "disabled": "false"},
	}
	f.objects["/ip/route"] = []object{{".id": "*500", "dst-address": "0.0.0.0/0", "gateway": "198.51.100.14", "routing-table": "main", "distance": "35", "active": "true", "comment": "UnicomDedicated"}}
	return f
}

func (f *fakeREST) newID() string { f.nextID++; return fmt.Sprintf("*%X", f.nextID) }

func (f *fakeREST) Do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	f.seq = append(f.seq, method+" "+path)
	var body map[string]any
	if in != nil {
		raw, _ := json.Marshal(in)
		if err := json.Unmarshal(raw, &body); err != nil {
			return err
		}
	}
	if method == "PUT" && f.failPUT[path] {
		return fmt.Errorf("injected PUT failure %s", path)
	}
	listPath := path
	if i := strings.LastIndex(path, "/"); i > 0 && strings.HasPrefix(path[i+1:], "*") {
		listPath = path[:i]
		id := path[i+1:]
		arr := f.objects[listPath]
		idx := -1
		for i := range arr {
			if field(arr[i], ".id") == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("no resource %s", path)
		}
		switch method {
		case "PATCH":
			f.patches++
			if body["disabled"] != nil {
				f.t.Helper()
			}
			for k, v := range body {
				arr[idx][k] = fmt.Sprint(v)
			}
			if listPath == "/ip/route" {
				f.refreshRoute(arr[idx])
			}
			if out != nil {
				*out.(*object) = cloneObject(arr[idx])
			}
		case "DELETE":
			f.deletes++
			f.objects[listPath] = append(arr[:idx], arr[idx+1:]...)
		default:
			return fmt.Errorf("unsupported %s %s", method, path)
		}
		return nil
	}
	switch method {
	case "GET":
		arr := f.objects[listPath]
		selected := make([]object, 0, len(arr))
		for _, o := range arr {
			ok := true
			for k, vs := range query {
				if len(vs) == 0 {
					continue
				}
				if field(o, k) != vs[0] {
					ok = false
					break
				}
			}
			if ok {
				selected = append(selected, cloneObject(o))
			}
		}
		raw, _ := json.Marshal(selected)
		return json.Unmarshal(raw, out)
	case "PUT":
		f.puts++
		o := object{".id": f.newID(), "disabled": "false"}
		for k, v := range body {
			o[k] = fmt.Sprint(v)
		}
		if listPath == "/ip/route" {
			f.refreshRoute(o)
		}
		f.objects[listPath] = append(f.objects[listPath], o)
		if out != nil {
			*out.(*object) = cloneObject(o)
		}
		return nil
	default:
		return fmt.Errorf("unsupported fake %s %s", method, path)
	}
}

func (f *fakeREST) refreshRoute(o object) {
	o["dst-address"] = "0.0.0.0/0"
	o["routing-table"] = field(o, "routing-table")
	o["gateway"] = field(o, "gateway")
	o["distance"] = field(o, "distance")
	o["active"] = "true"
	if f.inactive[field(o, "gateway")] || field(o, "routing-table") == "" {
		o["active"] = "false"
	}
}

func cloneObject(o object) object {
	c := object{}
	for k, v := range o {
		c[k] = v
	}
	return c
}

func testOptions(f *fakeREST) Options {
	return Options{Client: f, FastGateway: "pppoe-out1", SlowGateway: "198.51.100.14", FastMark: "wan_pppoe", SlowMark: "wan_ether2", FastTable: "rosflowd-f", SlowTable: "rosflowd-o", InterfaceList: "LAN", ActiveAttempts: 1, Now: func() time.Time { return time.Unix(1700000000, 0) }}
}

func objectsWith(t *testing.T, f *fakeREST, path, key, value string) []object {
	t.Helper()
	var out []object
	for _, o := range f.objects[path] {
		if field(o, key) == value {
			out = append(out, cloneObject(o))
		}
	}
	return out
}

func TestEnsureInstallsBothPinsIdempotentlyAndCleanupIsOwned(t *testing.T) {
	f := newFake()
	f.t = t
	m, err := New(testOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := m.Ensure(context.Background())
	if err != nil {
		t.Fatalf("Ensure: %v seq=%v", err, f.seq)
	}
	if rep.Created != 6 || rep.FastRuleID == "" || rep.SlowRuleID == "" || rep.FastRouteID == "" || rep.SlowRouteID == "" {
		t.Fatalf("report=%+v", rep)
	}
	if len(f.objects["/routing/table"]) != 4 {
		t.Fatalf("tables=%v", f.objects["/routing/table"])
	}
	for _, role := range []string{"o", "f"} {
		comment := "rosflowd:pin:rule:" + role
		rs := objectsWith(t, f, "/ip/firewall/mangle", "comment", comment)
		if len(rs) != 1 {
			t.Fatalf("%s rules=%v", role, rs)
		}
		r := rs[0]
		wantMark, wantTable := "wan_ether2", "rosflowd-o"
		if role == "f" {
			wantMark, wantTable = "wan_pppoe", "rosflowd-f"
		}
		for k, want := range map[string]string{"chain": "prerouting", "action": "mark-routing", "connection-mark": wantMark, "new-routing-mark": wantTable, "in-interface-list": "LAN", "passthrough": "false", "disabled": "false"} {
			if field(r, k) != want {
				t.Errorf("%s %s=%q want %q", comment, k, field(r, k), want)
			}
		}
	}
	// Existing user mangle rules are untouched and relative order is preserved.
	if field(f.objects["/ip/firewall/mangle"][0], ".id") != "*10" || len(f.objects["/ip/firewall/mangle"]) != 5 {
		t.Fatalf("foreign rules disturbed: %v", f.objects["/ip/firewall/mangle"])
	}
	puts := f.puts
	rep2, err := m.Ensure(context.Background())
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if rep2.Created != 0 || rep2.FastRuleID != rep.FastRuleID || rep2.SlowRuleID != rep.SlowRuleID || f.puts != puts {
		t.Fatalf("not idempotent: rep1=%+v rep2=%+v puts=%d/%d", rep, rep2, puts, f.puts)
	}
	// Add a foreign route using the same custom table but no owned comment.
	f.objects["/ip/route"] = append(f.objects["/ip/route"], object{".id": "*900", "dst-address": "0.0.0.0/0", "gateway": "other", "routing-table": "rosflowd-o", "comment": "foreign"})
	f.objects["/ips"] = []object{{".id": "*901", "whatever": "keep"}}
	if err := m.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	for _, role := range []string{"o", "f"} {
		if rs := objectsWith(t, f, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:"+role); len(rs) != 0 {
			t.Fatalf("cleanup left rule %v", rs)
		}
	}
	for _, role := range []string{"o", "f"} {
		if rs := objectsWith(t, f, "/ip/route", "comment", "rosflowd:pin:route:"+role); len(rs) != 0 {
			t.Fatalf("cleanup left route %v", rs)
		}
	}
	if len(objectsWith(t, f, "/ip/route", "comment", "foreign")) != 1 || len(objectsWith(t, f, "/ip/firewall/mangle", ".id", "*10")) != 1 {
		t.Fatal("foreign objects removed")
	}
}

func TestEnsureRequiresEnabledProducerForBothMarksBeforeRules(t *testing.T) {
	for _, disable := range []string{"wan_pppoe", "wan_ether2"} {
		t.Run(disable, func(t *testing.T) {
			f := newFake()
			f.t = t
			for i := range f.objects["/ip/firewall/mangle"] {
				if field(f.objects["/ip/firewall/mangle"][i], "new-connection-mark") == disable {
					f.objects["/ip/firewall/mangle"][i]["disabled"] = "true"
				}
			}
			m, _ := New(testOptions(f))
			_, err := m.Ensure(context.Background())
			if err == nil || !strings.Contains(err.Error(), "no enabled mangle rule") {
				t.Fatalf("err=%v", err)
			}
			if rs := objectsWith(t, f, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:f"); len(rs) != 0 {
				t.Fatalf("rules created without producer: %v", rs)
			}
			if rs := objectsWith(t, f, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:o"); len(rs) != 0 {
				t.Fatalf("rules created without producer: %v", rs)
			}
			if rs := objectsWith(t, f, "/ip/route", "comment", "rosflowd:pin:route:f"); len(rs) != 0 {
				t.Fatalf("routes created before preflight: %v", rs)
			}
		})
	}
}

func TestEnsureRefusesInactiveDefaultRoutes(t *testing.T) {
	for _, gateway := range []string{"pppoe-out1", "198.51.100.14"} {
		t.Run(gateway, func(t *testing.T) {
			f := newFake()
			f.t = t
			f.inactive[gateway] = true
			m, _ := New(testOptions(f))
			_, err := m.Ensure(context.Background())
			if err == nil || !strings.Contains(err.Error(), "not active") {
				t.Fatalf("err=%v", err)
			}
			for _, role := range []string{"o", "f"} {
				if rs := objectsWith(t, f, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:"+role); len(rs) != 0 {
					t.Fatalf("pin enabled despite inactive route: %v", rs)
				}
			}
			// Default routes are harmless while inactive; no pins may exist.
			if len(f.objects["/ip/firewall/mangle"]) != 3 {
				t.Fatalf("foreign mangle altered: %v", f.objects["/ip/firewall/mangle"])
			}
		})
	}
}

func TestEnsureRefusesForeignDefaultRouteInOwnedTable(t *testing.T) {
	f := newFake()
	f.t = t
	f.objects["/ip/route"] = append(f.objects["/ip/route"], object{".id": "*800", "dst-address": "0.0.0.0/0", "gateway": "other", "routing-table": "rosflowd-o", "active": "true", "comment": "user-route"})
	m, _ := New(testOptions(f))
	_, err := m.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "foreign default route") {
		t.Fatalf("err=%v", err)
	}
	if rs := objectsWith(t, f, "/ip/route", "comment", "rosflowd:pin:route:o"); len(rs) != 0 {
		t.Fatal("created conflicting owned route")
	}
	if rs := objectsWith(t, f, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:o"); len(rs) != 0 {
		t.Fatal("created pin rule despite route conflict")
	}
}

func TestEnsureRollsBackFirstRuleIfSecondCreationFails(t *testing.T) {
	f := newFake()
	f.t = t
	f.failPUT["/ip/firewall/mangle"] = true
	m, _ := New(testOptions(f))
	_, err := m.Ensure(context.Background())
	if err == nil {
		t.Fatal("expected injected failure")
	}
	if len(objectsWith(t, f, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:")) != 0 {
		t.Fatal("unexpected created rule with prefix")
	}
	// Allow first create, then disable failing second via counting wrapper.
	f2 := newFake()
	f2.t = t
	wrapper := &failSecondMangle{fakeREST: f2}
	m2, _ := New(func() Options { o := testOptions(f2); o.Client = wrapper; return o }())
	_, err = m2.Ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "create rule") {
		t.Fatalf("expected second create failure, got %v", err)
	}
	for _, r := range f2.objects["/ip/firewall/mangle"] {
		if strings.HasPrefix(field(r, "comment"), "rosflowd:pin:rule:") && field(r, "disabled") != "true" {
			t.Fatalf("partial rule left enabled: %v", r)
		}
	}
}

type failSecondMangle struct{ *fakeREST }

func (w *failSecondMangle) Do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	if method == "PUT" && path == "/ip/firewall/mangle" && len(objectsWith(w.t, w.fakeREST, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:o")) == 1 {
		// The first owned rule is created disabled; reject the second.
		if len(objectsWith(w.t, w.fakeREST, "/ip/firewall/mangle", "comment", "rosflowd:pin:rule:f")) == 0 {
			return fmt.Errorf("injected second-rule failure")
		}
	}
	return w.fakeREST.Do(ctx, method, path, q, in, out)
}

func TestEnsureRepairsExistingOwnedRuleFields(t *testing.T) {
	f := newFake()
	f.t = t
	f.objects["/ip/firewall/mangle"] = append(f.objects["/ip/firewall/mangle"], object{".id": "*601", "comment": "rosflowd:pin:rule:o", "disabled": "true", "chain": "prerouting", "action": "mark-routing", "connection-mark": "wrong", "new-routing-mark": "wrong", "in-interface-list": "LAN", "passthrough": "false"})
	m, _ := New(testOptions(f))
	rep, err := m.Ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rs := objectsWith(t, f, "/ip/firewall/mangle", ".id", "*601")
	if len(rs) != 1 || field(rs[0], "disabled") != "false" || field(rs[0], "connection-mark") != "wan_ether2" || field(rs[0], "new-routing-mark") != "rosflowd-o" {
		t.Fatalf("rule not repaired: %v", rs)
	}
	if rep.SlowRuleID != "*601" {
		t.Fatalf("did not reuse rule id: %+v", rep)
	}
	// Stable ordering of recorded methods is useful in failures without leaking bodies.
	var methods []string
	for _, s := range f.seq {
		methods = append(methods, strings.Fields(s)[0])
	}
	sort.Strings(methods)
}
