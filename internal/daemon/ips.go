package daemon

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type IPPage struct {
	Items      []IPStatus `json:"items"`
	Total      int        `json:"total"`
	TotalIPs   int        `json:"total_ips"`
	Page       int        `json:"page"`
	PageSize   int        `json:"page_size"`
	TotalPages int        `json:"total_pages"`
	Sort       string     `json:"sort"`
	Order      string     `json:"order"`
	Filter     string     `json:"filter"`
	Search     string     `json:"search"`
}

type ipRef struct {
	idx  int
	addr netip.Addr
}

func statusRank(r IPStatus) int {
	switch {
	case r.EvictPending:
		return 0
	case r.Managed:
		return 5
	case r.ExtraOnF || r.Owned:
		return 4
	case r.Eligible:
		return 3
	case r.ActiveConnections > 0:
		return 2
	default:
		return 1
	}
}

func filterIP(r IPStatus, filter, search string) bool {
	ok := false
	switch filter {
	case "managed":
		ok = r.Managed || r.Owned
	case "eligible":
		ok = r.Eligible
	case "active":
		ok = r.ActiveConnections > 0
	case "pending":
		ok = r.EvictPending
	case "unmanaged":
		ok = !(r.Managed || r.Owned)
	default:
		ok = true
	}
	if !ok {
		return false
	}
	return search == "" || strings.Contains(r.IP, search)
}

func cmpFloat(a, b float64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareIPRefs(a, b IPStatus, key string) int {
	switch key {
	case "ip":
		return 0 // tie-break below uses numeric address
	case "status":
		if a, b := statusRank(a), statusRank(b); a < b {
			return -1
		} else if a > b {
			return 1
		}
	case "last_active_at":
		if a.LastActiveAt.Before(b.LastActiveAt) {
			return -1
		}
		if a.LastActiveAt.After(b.LastActiveAt) {
			return 1
		}
	case "window_bytes":
		if a.WindowBytes < b.WindowBytes {
			return -1
		}
		if a.WindowBytes > b.WindowBytes {
			return 1
		}
	case "active_connections":
		return cmpFloat(a.ActiveConnections, b.ActiveConnections)
	case "connection_seconds":
		return cmpFloat(a.ConnectionSeconds, b.ConnectionSeconds)
	case "throughput_bps":
		return cmpFloat(a.ThroughputBps, b.ThroughputBps)
	default: // efficiency_bytes_per_conn_sec
		return cmpFloat(a.Efficiency, b.Efficiency)
	}
	return 0
}

func intQuery(q map[string][]string, name string, def, lo, hi int) int {
	v := def
	if xs := q[name]; len(xs) > 0 {
		if n, err := strconv.Atoi(xs[0]); err == nil {
			v = n
		}
	}
	if v < lo {
		v = lo
	}
	if hi > 0 && v > hi {
		v = hi
	}
	return v
}

// handleIPs serves the dashboard table without ever serializing the complete
// IP list into SSE. Filtering, ordering and pagination happen on the daemon's
// in-memory immutable snapshot; only one small page crosses the network.
func (d *Daemon) handleIPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	filter := q.Get("filter")
	switch filter {
	case "managed", "eligible", "active", "pending", "unmanaged":
	default:
		filter = "all"
	}
	search := strings.TrimSpace(q.Get("search"))
	key := q.Get("sort")
	switch key {
	case "ip", "status", "last_active_at", "window_bytes", "active_connections", "connection_seconds", "throughput_bps", "efficiency_bytes_per_conn_sec":
	default:
		key = "efficiency_bytes_per_conn_sec"
	}
	order := strings.ToLower(q.Get("order"))
	if order != "asc" && order != "desc" {
		if key == "ip" {
			order = "asc"
		} else {
			order = "desc"
		}
	}
	page := intQuery(q, "page", 1, 1, 1_000_000)
	pageSize := intQuery(q, "page_size", 50, 1, 200)

	d.mu.RLock()
	src := d.status.IPs
	totalIPs := len(src)
	refs := make([]ipRef, 0)
	for i := range src {
		if filterIP(src[i], filter, search) {
			addr, _ := netip.ParseAddr(src[i].IP)
			refs = append(refs, ipRef{idx: i, addr: addr})
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		a, b := src[refs[i].idx], src[refs[j].idx]
		c := compareIPRefs(a, b, key)
		if c == 0 {
			c = refs[i].addr.Compare(refs[j].addr)
		}
		if order == "asc" {
			return c < 0
		}
		return c > 0
	})
	total := len(refs)
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	start := (page - 1) * pageSize
	end := start + pageSize
	if end > total {
		end = total
	}
	items := make([]IPStatus, 0, max(0, end-start))
	for _, ref := range refs[min(start, total):end] {
		items = append(items, src[ref.idx])
	}
	d.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(IPPage{Items: items, Total: total, TotalIPs: totalIPs, Page: page, PageSize: pageSize, TotalPages: totalPages, Sort: key, Order: order, Filter: filter, Search: search})
}
