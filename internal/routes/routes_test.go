package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"rosflowd/internal/routeros"
)

const testComment = "rosflowd:elephant:v1"

type fakeRouter struct {
	mu           sync.Mutex
	routes       []Route
	nextID       int
	queries      []url.Values
	putBodies    []map[string]string
	deleteIDs    []string
	ignoreFilter bool
	failGET      bool
	failPUT      bool
	failDELETE   bool
}

func newFakeRouter(routes ...Route) *fakeRouter {
	return &fakeRouter{routes: append([]Route(nil), routes...), nextID: 1}
}

func (f *fakeRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		defer f.mu.Unlock()
		f.queries = append(f.queries, r.URL.Query())
		if f.failGET {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		comment := r.URL.Query().Get("comment")
		dst := r.URL.Query().Get("dst-address")
		out := make([]Route, 0)
		for _, rt := range f.routes {
			if !f.ignoreFilter {
				if comment != "" && rt.Comment != comment {
					continue
				}
				if dst != "" && rt.DstAddress != dst {
					continue
				}
			}
			out = append(out, rt)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	case http.MethodPut:
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failPUT {
			http.Error(w, "put failed", http.StatusBadRequest)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.putBodies = append(f.putBodies, body)
		id := fmt.Sprintf("*%d", f.nextID)
		f.nextID++
		rt := Route{
			ID: id, DstAddress: body["dst-address"], Gateway: body["gateway"],
			RoutingTable: body["routing-table"], Comment: body["comment"],
		}
		f.routes = append(f.routes, rt)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(rt)
	case http.MethodDelete:
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failDELETE {
			http.Error(w, "delete failed", http.StatusInternalServerError)
			return
		}
		// RouterOS requires the literal RouterOS resource id in the URL path; a
		// percent-encoded asterisk fails on the real device even though r.URL.Path
		// would decode it back to '*'. Assert the raw request target here.
		if !strings.HasPrefix(r.RequestURI, "/rest/ip/route/*") {
			http.Error(w, "missing or invalid resource identifier", http.StatusBadRequest)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/rest/ip/route/")
		f.deleteIDs = append(f.deleteIDs, id)
		for i, rt := range f.routes {
			if rt.ID == id {
				f.routes = append(f.routes[:i], f.routes[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func managerFor(t *testing.T, f *fakeRouter, rate float64) (*Manager, *httptest.Server) {
	t.Helper()
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	cl, err := routeros.NewClient(routeros.Options{
		BaseURL: ts.URL, Username: "rosflowd", Password: "secret", RequestTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{Client: cl, Comment: testComment, FastGateway: "pppoe-outF", MaxOpsPerSec: rate})
	if err != nil {
		t.Fatal(err)
	}
	return m, ts
}

func TestOwnedUsesFilteredProplistQueryAndExactTag(t *testing.T) {
	owned := Route{ID: "*1", DstAddress: "203.0.113.10/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment}
	other := Route{ID: "*2", DstAddress: "203.0.113.11/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: "someone-else"}
	f := newFakeRouter(owned, other)
	f.ignoreFilter = true // even if a RouterOS build ignores comment query, client filters exact tag
	m, _ := managerFor(t, f, 100)
	got, err := m.Owned(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "*1" {
		t.Fatalf("Owned returned %+v", got)
	}
	if len(f.queries) != 1 || f.queries[0].Get(".proplist") == "" || f.queries[0].Get("comment") != testComment {
		t.Fatalf("Owned query not trimmed: %+v", f.queries)
	}
	if f.queries[0].Get("dst-address") != "" {
		t.Fatalf("Owned should not filter dst-address: %+v", f.queries[0])
	}
}

func TestOwnedErrorPropagates(t *testing.T) {
	f := newFakeRouter()
	f.failGET = true
	m, _ := managerFor(t, f, 100)
	if _, err := m.Owned(context.Background()); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected server error, got %v", err)
	}
}

func TestClassifyOwnedRejectsAnomalies(t *testing.T) {
	valid := Route{ID: "*1", DstAddress: "203.0.113.10/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment}
	routes := []Route{
		valid,
		{ID: "*2", DstAddress: "203.0.113.10", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment}, // duplicate host form
		{ID: "*3", DstAddress: "203.0.113.11/32", Gateway: "otherGW", RoutingTable: "main", Comment: testComment},
		{ID: "*4", DstAddress: "203.0.113.12/32", Gateway: "pppoe-outF", RoutingTable: "main", Dynamic: true, Comment: testComment},
		{ID: "*5", DstAddress: "203.0.113.13/32", Gateway: "pppoe-outF", RoutingTable: "main", Disabled: true, Comment: testComment},
		{ID: "*6", DstAddress: "203.0.113.14/32", Gateway: "pppoe-outF", RoutingTable: "other", Comment: testComment},
		{ID: "*7", DstAddress: "203.0.0.0/16", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment},
	}
	got, anomalies := ClassifyOwned(routes, "pppoe-outF", testComment)
	// The duplicate for .10 invalidates both routes for that destination.
	if len(got) != 0 {
		t.Fatalf("anomalies should not be valid: %+v", got)
	}
	if len(anomalies) < 6 {
		t.Fatalf("expected anomalies, got %v", anomalies)
	}
	single := []Route{valid}
	got, anomalies = ClassifyOwned(single, "pppoe-outF", testComment)
	ip := netip.MustParseAddr("203.0.113.10")
	if len(anomalies) != 0 || got[ip].ID != "*1" {
		t.Fatalf("valid route rejected: valid=%+v anomalies=%v", got, anomalies)
	}
}

func TestCheckAndAddOutcomesAndPayload(t *testing.T) {
	ctx := context.Background()
	ip := netip.MustParseAddr("203.0.113.10")
	cases := []struct {
		name       string
		existing   []Route
		want       AddOutcome
		wantRoutes int
	}{
		{"none", nil, Added, 1},
		{"already owned", []Route{{ID: "*9", DstAddress: ip.String() + "/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment}}, AlreadyOwned, 1},
		{"foreign satisfied", []Route{{ID: "*9", DstAddress: ip.String() + "/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: "manual"}}, AlreadySatisfied, 1},
		{"foreign other gateway", []Route{{ID: "*9", DstAddress: ip.String() + "/32", Gateway: "otherGW", RoutingTable: "main", Comment: "manual"}}, Conflict, 1},
		{"dynamic", []Route{{ID: "*9", DstAddress: ip.String() + "/32", Gateway: "pppoe-outF", RoutingTable: "main", Dynamic: true, Comment: "bgp"}}, Conflict, 1},
		{"tagged wrong gateway", []Route{{ID: "*9", DstAddress: ip.String() + "/32", Gateway: "wrong", RoutingTable: "main", Comment: testComment}}, Conflict, 1},
		{"disabled ignored", []Route{{ID: "*9", DstAddress: ip.String() + "/32", Gateway: "otherGW", RoutingTable: "main", Disabled: true, Comment: "manual"}}, Added, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeRouter(tc.existing...)
			m, _ := managerFor(t, f, 100)
			res, err := m.CheckAndAdd(ctx, ip)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != tc.want {
				t.Fatalf("outcome=%s detail=%q want=%s", res.Outcome, res.Detail, tc.want)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.routes) != tc.wantRoutes {
				t.Fatalf("route count=%d want=%d routes=%+v", len(f.routes), tc.wantRoutes, f.routes)
			}
			if tc.want != Added {
				if len(f.putBodies) != 0 {
					t.Fatalf("unexpected PUT for non-add: %v", f.putBodies)
				}
				// Existing routes must remain byte-for-byte unchanged (IDs/gateway/comment).
				for _, r := range tc.existing {
					found := false
					for _, got := range f.routes {
						if got.ID == r.ID && got.Gateway == r.Gateway && got.Comment == r.Comment && got.DstAddress == r.DstAddress {
							found = true
						}
					}
					if !found {
						t.Fatalf("foreign route %+v was modified: %+v", r, f.routes)
					}
				}
				return
			}
			if len(f.putBodies) != 1 {
				t.Fatalf("expected one PUT, got %v", f.putBodies)
			}
			body := f.putBodies[0]
			if body["dst-address"] != "203.0.113.10/32" || body["gateway"] != "pppoe-outF" ||
				body["routing-table"] != "main" || body["comment"] != testComment || body["distance"] != "10" {
				t.Fatalf("bad add payload: %+v", body)
			}
			var created *Route
			for i := range f.routes {
				if f.routes[i].Comment == testComment && f.routes[i].DstAddress == "203.0.113.10/32" {
					created = &f.routes[i]
				}
			}
			if created == nil || !strings.HasPrefix(created.ID, "*") {
				t.Fatalf("created route missing/wrong: %+v", f.routes)
			}
		})
	}
}

func TestCheckAndAddQueriesExactDstBeforePut(t *testing.T) {
	f := newFakeRouter()
	m, _ := managerFor(t, f, 100)
	if _, err := m.CheckAndAdd(context.Background(), netip.MustParseAddr("198.51.100.7")); err != nil {
		t.Fatal(err)
	}
	if len(f.queries) != 1 || f.queries[0].Get("dst-address") != "198.51.100.7/32" || f.queries[0].Get(".proplist") == "" {
		t.Fatalf("conflict query wrong: %+v", f.queries)
	}
}

func TestCheckAndAddErrorsDoNotWrite(t *testing.T) {
	f := newFakeRouter()
	f.failGET = true
	m, _ := managerFor(t, f, 100)
	if _, err := m.CheckAndAdd(context.Background(), netip.MustParseAddr("203.0.113.10")); err == nil {
		t.Fatal("expected query error")
	}
	if len(f.putBodies) != 0 {
		t.Fatal("PUT attempted after failed conflict query")
	}
	f = newFakeRouter()
	f.failPUT = true
	m, _ = managerFor(t, f, 100)
	if _, err := m.CheckAndAdd(context.Background(), netip.MustParseAddr("203.0.113.10")); err == nil || !strings.Contains(err.Error(), "put failed") {
		t.Fatalf("expected PUT error, got %v", err)
	}
	if len(f.routes) != 0 {
		t.Fatalf("failed PUT mutated fake routes: %+v", f.routes)
	}
}

func TestDeleteUsesIDAndRefusesInvalid(t *testing.T) {
	f := newFakeRouter(
		Route{ID: "*7", DstAddress: "203.0.113.10/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment},
		Route{ID: "*8", DstAddress: "203.0.113.11/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment},
	)
	m, _ := managerFor(t, f, 100)
	if err := m.Delete(context.Background(), ""); err == nil {
		t.Fatal("empty id accepted")
	}
	if err := m.Delete(context.Background(), "/ip/route/x"); err == nil {
		t.Fatal("path-like id accepted")
	}
	if len(f.deleteIDs) != 0 {
		t.Fatal("invalid id reached server")
	}
	if err := m.Delete(context.Background(), "*7"); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 1 || f.routes[0].ID != "*8" {
		t.Fatalf("wrong route deleted: %+v", f.routes)
	}
	if len(f.deleteIDs) != 1 || f.deleteIDs[0] != "*7" {
		t.Fatalf("delete ids=%v", f.deleteIDs)
	}
	f.failDELETE = true
	if err := m.Delete(context.Background(), "*8"); err == nil {
		t.Fatal("expected delete error")
	}
}

func TestWriteRateLimiterUsesInjectedClock(t *testing.T) {
	f := newFakeRouter(
		Route{ID: "*1", DstAddress: "203.0.113.1/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment},
		Route{ID: "*2", DstAddress: "203.0.113.2/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment},
		Route{ID: "*3", DstAddress: "203.0.113.3/32", Gateway: "pppoe-outF", RoutingTable: "main", Comment: testComment},
	)
	now := time.Unix(1700000000, 0)
	sleeps := 0
	var slept time.Duration
	ts := httptest.NewServer(f)
	defer ts.Close()
	cl, err := routeros.NewClient(routeros.Options{BaseURL: ts.URL, Username: "rosflowd", Password: "secret", RequestTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{
		Client: cl, Comment: testComment, FastGateway: "pppoe-outF", MaxOpsPerSec: 1,
		Now:   func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error { sleeps++; slept += d; now = now.Add(d); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	// burst=2 for rate 1/s: first two immediate, third must wait ~1s, fourth ~2s.
	for _, id := range []string{"*1", "*2", "*3"} {
		if err := m.Delete(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	if sleeps != 1 || slept < 900*time.Millisecond || slept > 1100*time.Millisecond {
		t.Fatalf("limiter sleeps=%d slept=%v (want one ~1s wait)", sleeps, slept)
	}
}

func TestDefaultsReadsOnlyMainDefaults(t *testing.T) {
	f := newFakeRouter(
		Route{ID: "*1", DstAddress: "0.0.0.0/0", Gateway: "wanO", RoutingTable: "main"},
		Route{ID: "*2", DstAddress: "0.0.0.0/0", Gateway: "wanF", RoutingTable: "main"},
		Route{ID: "*3", DstAddress: "0.0.0.0/0", Gateway: "other", RoutingTable: "other"},
		Route{ID: "*4", DstAddress: "203.0.113.0/24", Gateway: "wanO", RoutingTable: "main"},
	)
	m, _ := managerFor(t, f, 100)
	got, err := m.Defaults(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || f.queries[0].Get("dst-address") != "0.0.0.0/0" || f.queries[0].Get(".proplist") == "" {
		t.Fatalf("defaults query wrong: got=%+v queries=%+v", got, f.queries)
	}
}
