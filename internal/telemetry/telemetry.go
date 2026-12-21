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
	// Passive fast-WAN conntrack-slot estimator. FastInterfaceID is the
	// RouterOS interface index carried in IPFIX fields 10/14. Zero disables
	// the estimator; daemon live mode requires it.
	FastInterfaceID        uint32
	SlotUDPHold            time.Duration
	SlotTCPEstablishedHold time.Duration
	SlotTCPClosingHold     time.Duration
	SlotTCPHandshakeHold   time.Duration
	SlotICMPHold           time.Duration
	SlotOtherHold          time.Duration
	SlotSafetyFactor       float64
	SlotGuardMargin        int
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
	DataRecords         uint64 `json:"data_records"`
	IPv4Records         uint64 `json:"ipv4_records"`
	CandidateRecords    uint64 `json:"candidate_records"`
	AcceptedReports     uint64 `json:"accepted_reports"`
	DuplicateReports    uint64 `json:"duplicate_reports"`
	OutOfOrderReports   uint64 `json:"out_of_order_reports"`
	RejectedTimestamps  uint64 `json:"rejected_timestamp_records"`
	SequenceGaps        uint64 `json:"sequence_gaps"`
	DuplicateMessages   uint64 `json:"duplicate_messages"`
	DecodeErrors        uint64 `json:"decode_errors"`
	FSlotRecords        uint64 `json:"f_slot_records"`
	RejectedSlotRecords uint64 `json:"rejected_slot_records"`
	LastSequenceGap     string `json:"last_sequence_gap,omitempty"`
}

type Snapshot struct {
	At           time.Time              `json:"at"`
	Healthy      bool                   `json:"healthy"`
	Reasons      []string               `json:"reasons,omitempty"`
	LastRecordAt time.Time              `json:"last_record_at,omitempty"`
	Stats        map[netip.Addr]IPStats `json:"-"`
	// Delivered holds additive passive download bytes since telemetry start. The
	// monotonic per-IP counter is separate from the rolling window used for CE.
	// Epoch changes whenever an idle counter is pruned, so a later baseline is a
	// new contribution rather than negative/duplicate traffic.
	Delivered   map[netip.Addr]DeliveredBytes `json:"-"`
	Diagnostics Diagnostics                   `json:"diagnostics"`
	ActiveFlows int                           `json:"active_flows"`
	Slots       SlotStats                     `json:"slots"`
}

type DeliveredBytes struct {
	Total uint64 `json:"total"`
	Epoch uint64 `json:"epoch"`
}

type byteTotal struct {
	bytes    uint64
	epoch    uint64
	lastSeen time.Time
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
	nextSeq      uint32
	pending      map[uint32]int
	pendingSince map[uint32]time.Time
	recent       map[uint32]int
	recentOrder  []uint32
}

type Telemetry struct {
	mu              sync.Mutex
	cfg             Config
	buckets         map[int64]*bucket
	flows           map[flowKey]*flowState
	slots           map[slotKey]*slotEntry
	byteTotals      map[netip.Addr]*byteTotal
	nextByteEpoch   uint64
	seqs            map[seqKey]*seqState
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
		seqs: make(map[seqKey]*seqState), startedAt: started,
		slots: make(map[slotKey]*slotEntry), byteTotals: make(map[netip.Addr]*byteTotal),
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
		st, ok := t.seqs[key]
		if !ok {
			st = &seqState{
				nextSeq: msg.Sequence, pending: make(map[uint32]int),
				pendingSince: make(map[uint32]time.Time), recent: make(map[uint32]int),
			}
			t.seqs[key] = st
		}
		if t.trackSequenceLocked(st, msg, now) {
			return
		}
	}
	if msg.DataRecords > 0 {
		t.lastRecordAt = now
		t.diag.DataRecords += uint64(msg.DataRecords)
	}
	t.diag.IPv4Records += uint64(len(msg.Records))
	for _, rec := range msg.Records {
		t.observeSlotRecordLocked(exporter, rec, now)
		t.observeRecordLocked(exporter, rec, now)
	}
}

const (
	// RouterOS can reorder UDP export packets. Hold a hole briefly before
	// declaring a real sequence gap.
	sequenceReorderHold  = time.Second
	sequenceReorderLimit = 1 << 20
	sequencePendingMax   = 256
	sequenceRecentMax    = 512
)

func (st *seqState) rememberRecent(seq uint32, count int) {
	if _, exists := st.recent[seq]; exists {
		return
	}
	st.recent[seq] = count
	st.recentOrder = append(st.recentOrder, seq)
	for len(st.recentOrder) > sequenceRecentMax {
		oldest := st.recentOrder[0]
		st.recentOrder = st.recentOrder[1:]
		delete(st.recent, oldest)
	}
}

// acceptSequenceLocked consumes a contiguous message and drains any queued
// out-of-order messages that become contiguous behind it. Queued messages were
// already counted when received; this only advances sequence accounting.
func (t *Telemetry) acceptSequenceLocked(st *seqState, seq uint32, count int) {
	st.nextSeq = seq + uint32(count)
	st.rememberRecent(seq, count)
	for {
		next := st.nextSeq
		c, ok := st.pending[next]
		if !ok {
			return
		}
		delete(st.pending, next)
		delete(st.pendingSince, next)
		st.nextSeq = next + uint32(c)
		st.rememberRecent(next, c)
	}
}

// trackSequenceLocked returns true when msg is an exact retransmission that
// must not be counted again. Out-of-order packets within the reorder window
// are accepted for record accounting immediately and queued for sequence
// accounting, so UDP reordering alone never marks telemetry incomplete.
func (t *Telemetry) trackSequenceLocked(st *seqState, msg netflow.Message, now time.Time) bool {
	seq, count := msg.Sequence, msg.DataRecords
	rel := int32(seq - st.nextSeq)
	switch {
	case rel == 0:
		t.acceptSequenceLocked(st, seq, count)
	case rel > 0 && rel <= sequenceReorderLimit:
		if _, exists := st.pending[seq]; exists {
			t.diag.DuplicateMessages++
			return true
		}
		st.pending[seq] = count
		st.pendingSince[seq] = now
	case rel < 0:
		if c, ok := st.recent[seq]; ok && c == count {
			t.diag.DuplicateMessages++
			return true
		}
		if rel < -sequenceReorderLimit {
			// Exporter restart/reset: re-baseline and flag the discontinuity.
			t.recordSequenceGapLocked(st, msg, rel, now)
			st.pending = make(map[uint32]int)
			st.pendingSince = make(map[uint32]time.Time)
			st.recent = make(map[uint32]int)
			st.recentOrder = nil
			st.nextSeq = seq
			t.acceptSequenceLocked(st, seq, count)
		}
		// Otherwise this is a late packet arriving after its hole was
		// already declared: count its flow records, leave sequence state.
	default:
		// Very large forward jump: dispose queued holes as a gap and rebaseline.
		t.recordSequenceGapLocked(st, msg, rel, now)
		st.pending = make(map[uint32]int)
		st.pendingSince = make(map[uint32]time.Time)
		st.nextSeq = seq
		t.acceptSequenceLocked(st, seq, count)
	}
	t.expirePendingSequencesLocked(st, now, len(st.pending) > sequencePendingMax)
	return false
}

func (t *Telemetry) recordSequenceGapLocked(st *seqState, msg netflow.Message, rel int32, now time.Time) {
	t.diag.SequenceGaps++
	t.diag.LastSequenceGap = fmt.Sprintf("got=%d next_expected=%d relative_records=%d current_records=%d", msg.Sequence, st.nextSeq, rel, msg.DataRecords)
	t.markIncompleteLocked(now)
}

func (t *Telemetry) expirePendingSequencesLocked(st *seqState, now time.Time, force bool) {
	for len(st.pending) > 0 {
		var minSeq uint32
		minDist := ^uint32(0)
		var oldest time.Time
		for seq := range st.pending {
			if d := uint32(seq - st.nextSeq); d < minDist {
				minDist = d
				minSeq = seq
			}
			if since := st.pendingSince[seq]; oldest.IsZero() || since.Before(oldest) {
				oldest = since
			}
		}
		if !force && now.Sub(oldest) < sequenceReorderHold {
			return
		}
		t.diag.SequenceGaps++
		t.diag.LastSequenceGap = fmt.Sprintf("missing_records=%d next_expected=%d next_received=%d window_held=%s forced=%t", minDist, st.nextSeq, minSeq, now.Sub(oldest).Round(time.Millisecond), force)
		t.markIncompleteLocked(now)
		count := st.pending[minSeq]
		delete(st.pending, minSeq)
		delete(st.pendingSince, minSeq)
		st.nextSeq = minSeq
		t.acceptSequenceLocked(st, minSeq, count)
		force = len(st.pending) > sequencePendingMax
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
	t.addDeliveredLocked(rec.SrcAddress, rec.Octets, now)
	t.addIntervalLocked(rec.SrcAddress, segStart, rec.EndMillis, rec.Octets, now)
}

// addDeliveredLocked accounts each accepted flow report exactly once. It is
// intentionally independent of the clipping in the rolling CE window.
func (t *Telemetry) addDeliveredLocked(ip netip.Addr, octets uint64, now time.Time) {
	if octets == 0 {
		return
	}
	bt := t.byteTotals[ip]
	if bt == nil {
		t.nextByteEpoch++
		if t.nextByteEpoch == 0 {
			t.nextByteEpoch++
		}
		bt = &byteTotal{epoch: t.nextByteEpoch}
		t.byteTotals[ip] = bt
	}
	bt.lastSeen = now
	if ^uint64(0)-bt.bytes < octets {
		bt.bytes = ^uint64(0)
	} else {
		bt.bytes += octets
	}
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
	for _, st := range t.seqs {
		t.expirePendingSequencesLocked(st, now, false)
	}

	// Additive byte counters are needed across several control cycles, but an
	// IP that has been silent for a full flow-retention interval must not leave
	// unbounded state. Re-observation creates a new epoch starting at zero.
	byteRetention := t.cfg.Window + t.cfg.ActiveTimeout + t.cfg.InactiveTimeout
	for ip, bt := range t.byteTotals {
		if now.Sub(bt.lastSeen) > byteRetention {
			delete(t.byteTotals, ip)
		}
	}
	delivered := make(map[netip.Addr]DeliveredBytes, len(t.byteTotals))
	for ip, bt := range t.byteTotals {
		delivered[ip] = DeliveredBytes{Total: bt.bytes, Epoch: bt.epoch}
	}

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
		// Eligibility describes the observed per-slot efficiency, not whether a
		// connection happens to be open at the control tick. Short bursts have
		// normally already ended when the tick fires; they still carry bytes and
		// connection-slot time in the rolling window and are useful evidence for
		// a persistent destination route. ActiveConnections remains an explicit
		// independent estimate used for capacity and safe route removal.
		eligible := s.bytes >= float64(t.cfg.MinWindowBytes) &&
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
		LastRecordAt: t.lastRecordAt, Stats: stats, Delivered: delivered, Diagnostics: t.diag,
		ActiveFlows: activeFlows, Slots: t.slotStatsLocked(now),
	}
}
