// Package telemetry reconstructs per-destination download bytes and occupied
// connection-seconds from passively received IPFIX/NetFlow records.
package telemetry

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"

	"rosflowd/internal/netflow"
)

type Config struct {
	Window               time.Duration
	StaleAfter           time.Duration
	ActiveTimeout        time.Duration
	InactiveTimeout      time.Duration
	MinWindowBytes       uint64
	MinConnectionSeconds float64
	CandidatePrefixes    []netip.Prefix
	ExcludePrefixes      []netip.Prefix
}

type IPStats struct {
	WindowBytes       uint64  `json:"window_bytes"`
	ThroughputBps     float64 `json:"throughput_bps"`
	ConnectionSeconds float64 `json:"connection_seconds"`
	ActiveConnections float64 `json:"active_connections"`
	Efficiency        float64 `json:"efficiency_bytes_per_conn_sec"`
	Eligible          bool    `json:"eligible"`
}

type Diagnostics struct {
	DataRecords        uint64 `json:"data_records"`
	IPv4Records        uint64 `json:"ipv4_records"`
	CandidateRecords   uint64 `json:"candidate_records"`
	AcceptedReports    uint64 `json:"accepted_reports"`
	DuplicateReports   uint64 `json:"duplicate_reports"`
	OutOfOrderReports  uint64 `json:"out_of_order_reports"`
	RejectedTimestamps uint64 `json:"rejected_timestamp_records"`
	SequenceGaps       uint64 `json:"sequence_gaps"`
	DuplicateMessages  uint64 `json:"duplicate_messages"`
	DecodeErrors       uint64 `json:"decode_errors"`
}

type Snapshot struct {
	At           time.Time              `json:"at"`
	Healthy      bool                   `json:"healthy"`
	Reasons      []string               `json:"reasons,omitempty"`
	LastRecordAt time.Time              `json:"last_record_at,omitempty"`
	Stats        map[netip.Addr]IPStats `json:"-"`
	Diagnostics  Diagnostics            `json:"diagnostics"`
	ActiveFlows  int                    `json:"active_flows"`
}

type bucket struct {
	bytes map[netip.Addr]float64
	conn  map[netip.Addr]float64
}

type flowKey struct {
	exporter string
	domain   uint32
	src      netip.Addr
	dst      netip.Addr
	sport    uint16
	dport    uint16
	proto    uint8
	startMs  uint64
}

type flowState struct {
	lastEndMs uint64
	lastSeen  time.Time
	reports   int
}

type seqKey struct {
	exporter string
	domain   uint32
}

type seqState struct {
	lastSeq   uint32
	lastCount int
}

type Telemetry struct {
	mu              sync.Mutex
	cfg             Config
	buckets         map[int64]*bucket
	flows           map[flowKey]*flowState
	seqs            map[seqKey]seqState
	lastRecordAt    time.Time
	incompleteUntil time.Time
	startedAt       time.Time
	diag            Diagnostics
}

func ParsePrefixes(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, s := range values {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("prefix %q: %w", s, err)
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("prefix %q: only IPv4 is supported", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func New(cfg Config, started time.Time) (*Telemetry, error) {
	if cfg.Window <= 0 || cfg.ActiveTimeout <= 0 || cfg.StaleAfter <= 0 {
		return nil, fmt.Errorf("telemetry: window, active timeout and stale_after must be positive")
	}
	if len(cfg.CandidatePrefixes) == 0 {
		return nil, fmt.Errorf("telemetry: no candidate prefixes")
	}
	return &Telemetry{
		cfg: cfg, buckets: make(map[int64]*bucket), flows: make(map[flowKey]*flowState),
		seqs: make(map[seqKey]seqState), startedAt: started,
	}, nil
}

func wall(t time.Time) time.Time { return time.Unix(0, t.UnixNano()) }

func (t *Telemetry) isCandidate(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	ok := false
	for _, p := range t.cfg.CandidatePrefixes {
		if p.Contains(addr) {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	for _, p := range t.cfg.ExcludePrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func (t *Telemetry) markIncompleteLocked(now time.Time) {
	until := now.Add(t.cfg.Window)
	if until.After(t.incompleteUntil) {
		t.incompleteUntil = until
	}
}

// RecordDecodeError marks a malformed or truncated UDP datagram. It freezes
// control until a full clean window has been observed.
func (t *Telemetry) RecordDecodeError(now time.Time) {
	now = wall(now)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.diag.DecodeErrors++
	t.markIncompleteLocked(now)
}

// ObserveMessage consumes one decoded UDP datagram. Sequence numbers and flow
// reports are deduplicated so active-timeout re-exports do not double count.
func (t *Telemetry) ObserveMessage(exporter string, msg netflow.Message, now time.Time) {
	now = wall(now)
	t.mu.Lock()
	defer t.mu.Unlock()

	if msg.Version == netflow.VersionIPFIX && msg.DataRecords > 0 {
		key := seqKey{exporter: exporter, domain: msg.DomainID}
		if st, ok := t.seqs[key]; ok {
			if msg.Sequence == st.lastSeq && msg.DataRecords == st.lastCount {
				t.diag.DuplicateMessages++
				return
			}
			expected := st.lastSeq + uint32(st.lastCount)
			if msg.Sequence != expected {
				t.diag.SequenceGaps++
				t.markIncompleteLocked(now)
			}
		}
		t.seqs[key] = seqState{lastSeq: msg.Sequence, lastCount: msg.DataRecords}
	}
	if msg.DataRecords > 0 {
		t.lastRecordAt = now
		t.diag.DataRecords += uint64(msg.DataRecords)
	}
	t.diag.IPv4Records += uint64(len(msg.Records))
	for _, rec := range msg.Records {
		t.observeRecordLocked(exporter, rec, now)
	}
}

type flowReport struct {
	key     flowKey
	startMs uint64
	prevEnd uint64
	endMs   uint64
	isNew   bool
}

func (t *Telemetry) observeRecordLocked(exporter string, rec netflow.Record, now time.Time) {
	// Download direction is remote destination -> local side; the remote
	// destination is the flow's source address.
	if !t.isCandidate(rec.SrcAddress) {
		return
	}
	t.diag.CandidateRecords++
	if !rec.HasStart || !rec.HasEnd || rec.EndMillis < rec.StartMillis || rec.StartMillis == 0 {
		t.diag.RejectedTimestamps++
		t.markIncompleteLocked(now)
		return
	}
	key := flowKey{
		exporter: exporter, domain: rec.DomainID, src: rec.SrcAddress, dst: rec.DstAddress,
		sport: rec.SrcPort, dport: rec.DstPort, proto: rec.Protocol, startMs: rec.StartMillis,
	}
	st, exists := t.flows[key]
	segStart := rec.StartMillis
	if exists {
		if rec.EndMillis <= st.lastEndMs {
			if rec.EndMillis == st.lastEndMs {
				t.diag.DuplicateReports++
			} else {
				t.diag.OutOfOrderReports++
				t.markIncompleteLocked(now)
			}
			return
		}
		segStart = st.lastEndMs
		st.lastEndMs = rec.EndMillis
		st.lastSeen = now
		st.reports++
	} else {
		st = &flowState{lastEndMs: rec.EndMillis, lastSeen: now, reports: 1}
		t.flows[key] = st
	}
	t.diag.AcceptedReports++
	t.addIntervalLocked(rec.SrcAddress, segStart, rec.EndMillis, rec.Octets, now)
}

func (t *Telemetry) bucketLocked(sec int64) *bucket {
	b := t.buckets[sec]
	if b == nil {
		b = &bucket{bytes: make(map[netip.Addr]float64), conn: make(map[netip.Addr]float64)}
		t.buckets[sec] = b
	}
	return b
}

func (t *Telemetry) addIntervalLocked(ip netip.Addr, startMs, endMs, octets uint64, now time.Time) {
	start := time.UnixMilli(int64(startMs))
	end := time.UnixMilli(int64(endMs))
	if end.Before(start) {
		return
	}
	windowStart := now.Add(-t.cfg.Window)
	if end.Equal(start) {
		// Zero-duration flow: keep bytes if inside the window, no slot time.
		if octets > 0 && !end.Before(windowStart) && !end.After(now) {
			t.bucketLocked(end.Unix()).bytes[ip] += float64(octets)
		}
		return
	}
	total := end.Sub(start).Seconds()
	clipStart := start
	if clipStart.Before(windowStart) {
		clipStart = windowStart
	}
	clipEnd := end
	if clipEnd.After(now) {
		clipEnd = now
	}
	if !clipEnd.After(clipStart) {
		return
	}
	cur := clipStart
	for cur.Before(clipEnd) {
		sec := cur.Unix()
		bEnd := time.Unix(sec, 0).Add(time.Second)
		segEnd := clipEnd
		if bEnd.Before(segEnd) {
			segEnd = bEnd
		}
		if !segEnd.After(cur) { // cur exactly at the next second boundary
			cur = bEnd
			continue
		}
		dur := segEnd.Sub(cur).Seconds()
		b := t.bucketLocked(sec)
		if octets > 0 {
			b.bytes[ip] += float64(octets) * dur / total
		}
		b.conn[ip] += dur
		cur = segEnd
	}
}

// Snapshot returns the current rolling-window statistics and freshness. It
// also prunes expired buckets and flow-state entries.
func (t *Telemetry) Snapshot(now time.Time) Snapshot {
	now = wall(now)
	t.mu.Lock()
	defer t.mu.Unlock()

	windowStart := now.Add(-t.cfg.Window)
	type sum struct {
		bytes   float64
		connSec float64
		active  float64
	}
	sums := make(map[netip.Addr]*sum)
	get := func(ip netip.Addr) *sum {
		s := sums[ip]
		if s == nil {
			s = &sum{}
			sums[ip] = s
		}
		return s
	}
	for sec, b := range t.buckets {
		bStart := time.Unix(sec, 0)
		bEnd := bStart.Add(time.Second)
		if !bEnd.After(windowStart) {
			delete(t.buckets, sec)
			continue
		}
		if bStart.After(now) {
			continue
		}
		for ip, v := range b.bytes {
			get(ip).bytes += v
		}
		for ip, v := range b.conn {
			get(ip).connSec += v
		}
	}
	activeFlows := 0
	for key, st := range t.flows {
		end := time.UnixMilli(int64(st.lastEndMs))
		expire := end.Add(t.cfg.ActiveTimeout)
		if now.Before(expire) {
			get(key.src).active++
			activeFlows++
		}
		if now.After(end.Add(t.cfg.ActiveTimeout + t.cfg.Window + t.cfg.InactiveTimeout)) {
			delete(t.flows, key)
		}
	}
	stats := make(map[netip.Addr]IPStats, len(sums))
	for ip, s := range sums {
		ce := 0.0
		if s.connSec > 0 {
			ce = s.bytes / s.connSec
		}
		eligible := s.active > 0 && s.bytes >= float64(t.cfg.MinWindowBytes) &&
			s.connSec >= t.cfg.MinConnectionSeconds && ce > 0
		stats[ip] = IPStats{
			WindowBytes:       uint64(math.Round(s.bytes)),
			ThroughputBps:     s.bytes / t.cfg.Window.Seconds(),
			ConnectionSeconds: s.connSec,
			ActiveConnections: s.active,
			Efficiency:        ce,
			Eligible:          eligible,
		}
	}
	var reasons []string
	if t.lastRecordAt.IsZero() {
		reasons = append(reasons, "no flow records received yet")
	} else if now.Sub(t.lastRecordAt) > t.cfg.StaleAfter {
		reasons = append(reasons, fmt.Sprintf("no flow records for %s (stale_after %s)", now.Sub(t.lastRecordAt).Round(time.Millisecond), t.cfg.StaleAfter))
	}
	if now.Before(t.incompleteUntil) {
		reasons = append(reasons, fmt.Sprintf("telemetry incomplete until %s after sequence gap/invalid report", t.incompleteUntil.Format(time.RFC3339)))
	}
	return Snapshot{
		At: now, Healthy: len(reasons) == 0, Reasons: reasons,
		LastRecordAt: t.lastRecordAt, Stats: stats, Diagnostics: t.diag,
		ActiveFlows: activeFlows,
	}
}
