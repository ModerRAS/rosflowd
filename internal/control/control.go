// Package control implements the low-frequency efficiency threshold selector
// and the slow PID loop that keeps the fast WAN's estimated connections in
// check. All decisions are deliberately slow and hysteretic.
package control

import (
	"math"
	"net/netip"
	"sort"
	"time"

	"rosflowd/internal/config"
	"rosflowd/internal/telemetry"
)

type memberState struct {
	managed       bool
	addedAt       time.Time
	lastActiveAt  time.Time
	lastSeen      time.Time
	lastCE        float64
	promoteStreak int
	evictStreak   int
	evictPending  bool
}

type Decision struct {
	At            time.Time
	Fresh         bool
	CFEst         float64
	Target        float64
	HardLimit     float64
	Error         float64
	Integral      float64
	Derivative    float64
	U             float64
	Cutoff        float64
	Emergency     bool
	EmergencyShed bool
	Add           []netip.Addr
	Remove        []netip.Addr
}

type MemberStatus struct {
	IP            netip.Addr `json:"ip"`
	Managed       bool       `json:"managed"`
	AddedAt       time.Time  `json:"added_at,omitempty"`
	LastActiveAt  time.Time  `json:"last_active_at,omitempty"`
	LastSeen      time.Time  `json:"last_seen,omitempty"`
	LastCE        float64    `json:"last_ce"`
	PromoteStreak int        `json:"promote_streak"`
	EvictStreak   int        `json:"evict_streak"`
	EvictPending  bool       `json:"evict_pending"`
}

type Controller struct {
	cfg config.ControlConfig
	pid config.PIDConfig

	states map[netip.Addr]*memberState

	hasPID       bool
	frozen       bool
	prevCF       float64
	prevPIDTime  time.Time
	integral     float64
	derivative   float64
	u            float64
	cutoff       float64
	lastDecision Decision
}

func New(cfg config.ControlConfig, pid config.PIDConfig) *Controller {
	return &Controller{
		cfg: cfg, pid: pid, states: make(map[netip.Addr]*memberState),
		u: 0, cutoff: cfg.BaseCutoffBytesPerConnSec,
	}
}

func wall(t time.Time) time.Time { return time.Unix(0, t.UnixNano()) }

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func addrLess(a, b netip.Addr) bool { return a.Compare(b) < 0 }

// Evaluate runs one low-frequency control cycle. owned is the verified set of
// managed /32 routes currently installed toward the fast WAN; extra is the set
// of untagged routes found already pointing there (counted conservatively in
// C_F_est but never modified).
func (c *Controller) Evaluate(now time.Time, snap telemetry.Snapshot, owned, extra []netip.Addr) Decision {
	now = wall(now)
	ownedSet := make(map[netip.Addr]bool, len(owned))
	for _, ip := range owned {
		ownedSet[ip] = true
	}
	extraSet := make(map[netip.Addr]bool, len(extra))
	for _, ip := range extra {
		extraSet[ip] = true
	}

	// Routes that disappeared outside rosflowd stop being managed here.
	for ip, s := range c.states {
		if s.managed && !ownedSet[ip] {
			delete(c.states, ip)
		}
	}
	for ip := range ownedSet {
		s := c.states[ip]
		if s == nil {
			s = &memberState{}
			c.states[ip] = s
		}
		if !s.managed {
			s.managed = true
			s.addedAt = now
			s.lastActiveAt = now
			s.promoteStreak = 0
			s.evictStreak = 0
			s.evictPending = false
		}
	}

	cf := 0.0
	if snap.Slots.Configured {
		// F-slot occupancy includes original policy-routed traffic and idle
		// conntrack-resident flows that short-term IPFIX activity misses.
		// Never add owned/extras on top: they are already represented.
		cf = float64(snap.Slots.Guarded)
	} else {
		// Legacy estimate for dry-run diagnostics only. Live mode refuses to
		// start without a configured fast interface index.
		for ip := range ownedSet {
			if obs, ok := snap.Stats[ip]; ok {
				cf += obs.ActiveConnections
			}
		}
		for ip := range extraSet {
			if ownedSet[ip] {
				continue
			}
			if obs, ok := snap.Stats[ip]; ok {
				cf += obs.ActiveConnections
			}
		}
	}

	dec := Decision{
		At: now, Fresh: snap.Healthy, CFEst: cf,
		Target: c.cfg.TargetConnections, HardLimit: c.cfg.HardLimitEsts,
		Error:    (c.cfg.TargetConnections - cf) / c.cfg.TargetConnections,
		Integral: c.integral, Derivative: c.derivative, U: c.u, Cutoff: c.cutoff,
		EmergencyShed: c.cfg.EmergencyShed,
		Emergency:     cf >= c.cfg.HardLimitEsts,
	}

	if !snap.Healthy {
		c.frozen = true
		for _, s := range c.states {
			s.promoteStreak = 0
			s.evictStreak = 0
		}
		c.lastDecision = cloneDecision(dec)
		return dec
	}

	c.updatePID(now, cf, &dec)
	cutoff := dec.Cutoff

	// Candidate confirmation counters require consecutive fresh cycles.
	seenThisCycle := make(map[netip.Addr]bool, len(snap.Stats))
	for ip, obs := range snap.Stats {
		seenThisCycle[ip] = true
		s := c.states[ip]
		if s == nil {
			s = &memberState{}
			c.states[ip] = s
		}
		s.lastSeen = now
		if obs.ActiveConnections > 0 {
			s.lastActiveAt = now
		}
		if s.managed {
			if obs.ActiveConnections > 0 {
				s.lastCE = obs.Efficiency
				if obs.Eligible {
					if obs.Efficiency >= cutoff*c.cfg.KeepFactor {
						s.evictStreak = 0
						s.evictPending = false
					} else if now.Sub(s.addedAt) >= c.cfg.MinDwell.Duration {
						s.evictStreak++
						if s.evictStreak >= c.cfg.EvictTicks {
							s.evictPending = true
						}
					} else {
						s.evictStreak = 0
					}
				} else {
					s.evictStreak = 0
				}
			}
		} else if !extraSet[ip] && obs.Eligible && obs.Efficiency >= cutoff {
			// Route selection is predictive: a completed short burst with high
			// slot efficiency can be promoted before its next connection arrives.
			// ActiveConnections is not an admission prerequisite; it is used to
			// estimate capacity and to avoid removing a route while in use.
			s.promoteStreak++
		} else {
			s.promoteStreak = 0
		}
	}
	for ip, s := range c.states {
		if !s.managed && !seenThisCycle[ip] {
			s.promoteStreak = 0
		}
	}
	for ip, s := range c.states {
		if !s.managed {
			continue
		}
		obs, ok := snap.Stats[ip]
		if !ok || obs.ActiveConnections <= 0 {
			s.evictStreak = 0
		} else if !obs.Eligible && !s.evictPending {
			s.evictStreak = 0
		}
	}

	// Normal idle removals: pending active-time eviction or expired idle history.
	type remCand struct {
		ip      netip.Addr
		pending bool
		lastAt  time.Time
		lastCE  float64
	}
	var normal []remCand
	for ip := range ownedSet {
		s := c.states[ip]
		obs, ok := snap.Stats[ip]
		if ok && obs.ActiveConnections > 0 {
			continue // never remove an active managed route outside emergency
		}
		if s.evictPending || now.Sub(s.lastActiveAt) >= c.cfg.IdleRetention.Duration {
			normal = append(normal, remCand{ip: ip, pending: s.evictPending, lastAt: s.lastActiveAt, lastCE: s.lastCE})
		}
	}
	sort.Slice(normal, func(i, j int) bool {
		if normal[i].pending != normal[j].pending {
			return normal[i].pending
		}
		if !normal[i].lastAt.Equal(normal[j].lastAt) {
			return normal[i].lastAt.Before(normal[j].lastAt)
		}
		if normal[i].lastCE != normal[j].lastCE {
			return normal[i].lastCE < normal[j].lastCE
		}
		return addrLess(normal[i].ip, normal[j].ip)
	})

	if dec.Emergency {
		// Stop admissions. Optionally shed active owned routes, lowest efficiency first.
		if c.cfg.EmergencyShed {
			type activeCand struct {
				ip    netip.Addr
				score float64
				conns float64
			}
			var active []activeCand
			for ip := range ownedSet {
				obs, ok := snap.Stats[ip]
				if !ok || obs.ActiveConnections <= 0 {
					continue
				}
				score := obs.Efficiency
				if !obs.Eligible {
					score = 0
				}
				active = append(active, activeCand{ip: ip, score: score, conns: obs.ActiveConnections})
			}
			sort.Slice(active, func(i, j int) bool {
				if active[i].score != active[j].score {
					return active[i].score < active[j].score
				}
				return addrLess(active[i].ip, active[j].ip)
			})
			remaining := cf
			var victims []netip.Addr
			for _, v := range active {
				if remaining <= c.cfg.TargetConnections {
					break
				}
				victims = append(victims, v.ip)
				remaining -= v.conns
			}
			if len(victims) > c.cfg.MaxRemovesPerCycle {
				victims = victims[:c.cfg.MaxRemovesPerCycle]
			}
			dec.Remove = victims
		}
		c.lastDecision = cloneDecision(dec)
		return dec
	}

	// Normal removals, capped per cycle.
	removed := make(map[netip.Addr]bool)
	for _, rc := range normal {
		if len(dec.Remove) >= c.cfg.MaxRemovesPerCycle {
			break
		}
		dec.Remove = append(dec.Remove, rc.ip)
		removed[rc.ip] = true
	}

	// Ready promotions by efficiency, capped by per-cycle limit and free route slots.
	type addCand struct {
		ip netip.Addr
		ce float64
	}
	var ready []addCand
	for ip, obs := range snap.Stats {
		if ownedSet[ip] || extraSet[ip] || !obs.Eligible {
			continue
		}
		s := c.states[ip]
		if s != nil && s.promoteStreak >= c.cfg.PromoteTicks {
			ready = append(ready, addCand{ip: ip, ce: obs.Efficiency})
		}
	}
	sort.Slice(ready, func(i, j int) bool {
		if ready[i].ce != ready[j].ce {
			return ready[i].ce > ready[j].ce
		}
		return addrLess(ready[i].ip, ready[j].ip)
	})

	capLeft := c.cfg.MaxRoutes - len(ownedSet)
	if len(ready) > 0 && len(ownedSet) >= c.cfg.MaxRoutes {
		// Route pool full: make room only by removing idle historical routes
		// (oldest inactive first, then lowest historical CE).
		type capCand struct {
			ip     netip.Addr
			lastAt time.Time
			lastCE float64
		}
		var idle []capCand
		for ip := range ownedSet {
			if removed[ip] {
				continue
			}
			obs, ok := snap.Stats[ip]
			if ok && obs.ActiveConnections > 0 {
				continue
			}
			s := c.states[ip]
			idle = append(idle, capCand{ip: ip, lastAt: s.lastActiveAt, lastCE: s.lastCE})
		}
		sort.Slice(idle, func(i, j int) bool {
			if !idle[i].lastAt.Equal(idle[j].lastAt) {
				return idle[i].lastAt.Before(idle[j].lastAt)
			}
			if idle[i].lastCE != idle[j].lastCE {
				return idle[i].lastCE < idle[j].lastCE
			}
			return addrLess(idle[i].ip, idle[j].ip)
		})
		for _, cc := range idle {
			if len(dec.Remove) >= c.cfg.MaxRemovesPerCycle {
				break
			}
			dec.Remove = append(dec.Remove, cc.ip)
			removed[cc.ip] = true
		}
	} else if capLeft > 0 {
		limit := c.cfg.MaxAddsPerCycle
		if capLeft < limit {
			limit = capLeft
		}
		for _, rc := range ready {
			if len(dec.Add) >= limit {
				break
			}
			dec.Add = append(dec.Add, rc.ip)
			c.states[rc.ip].promoteStreak = 0
		}
	}

	// Prune non-managed candidate states with no recent observation.
	for ip, s := range c.states {
		if !s.managed && s.promoteStreak == 0 && now.Sub(s.lastSeen) > c.cfg.IdleRetention.Duration {
			delete(c.states, ip)
		}
	}
	c.lastDecision = cloneDecision(dec)
	return dec
}

func (c *Controller) updatePID(now time.Time, cf float64, dec *Decision) {
	target := c.cfg.TargetConnections
	intervalSec := c.cfg.Interval.Duration.Seconds()
	if intervalSec <= 0 {
		intervalSec = 1
	}
	dt := intervalSec
	deriv := 0.0
	resume := !c.hasPID || c.frozen
	if !resume {
		dt = now.Sub(c.prevPIDTime).Seconds()
		if dt <= 0 || dt > 4*intervalSec {
			resume = true
		} else {
			deriv = -(cf - c.prevCF) / dt / target
		}
	}
	if resume {
		dt = intervalSec
		deriv = 0
	}
	c.prevCF = cf
	c.prevPIDTime = now
	c.hasPID = true
	c.frozen = false

	e := dec.Error
	if math.Abs(e) < c.pid.Deadband {
		c.derivative = 0
		dec.Integral = c.integral
		dec.Derivative = 0
		dec.U = c.u
		dec.Cutoff = c.cutoff
		return
	}
	newI := clamp(c.integral+e*dt, -c.pid.IntegralLimit, c.pid.IntegralLimit)
	raw := c.pid.KP*e + c.pid.KI*newI + c.pid.KD*deriv
	if math.Abs(raw) > c.pid.OutputLimit && e*raw > 0 {
		// Anti-windup: do not integrate further into saturation.
		newI = c.integral
		raw = c.pid.KP*e + c.pid.KI*newI + c.pid.KD*deriv
	}
	c.integral = newI
	step := clamp(raw-c.u, -c.pid.MaxOutputStep, c.pid.MaxOutputStep)
	u := clamp(c.u+step, -c.pid.OutputLimit, c.pid.OutputLimit)
	c.u = u
	c.derivative = deriv
	c.cutoff = c.cfg.BaseCutoffBytesPerConnSec * math.Exp(-c.pid.CutoffScale*u)
	dec.Integral = c.integral
	dec.Derivative = deriv
	dec.U = c.u
	dec.Cutoff = c.cutoff
}

func cloneDecision(d Decision) Decision {
	d.Add = append([]netip.Addr(nil), d.Add...)
	d.Remove = append([]netip.Addr(nil), d.Remove...)
	return d
}

func (c *Controller) LastDecision() Decision { return cloneDecision(c.lastDecision) }

// Members returns a deterministic snapshot of tracked candidates and managed
// routes for /status.
func (c *Controller) Members() []MemberStatus {
	out := make([]MemberStatus, 0, len(c.states))
	for ip, s := range c.states {
		out = append(out, MemberStatus{
			IP: ip, Managed: s.managed, AddedAt: s.addedAt, LastActiveAt: s.lastActiveAt,
			LastSeen: s.lastSeen, LastCE: s.lastCE, PromoteStreak: s.promoteStreak,
			EvictStreak: s.evictStreak, EvictPending: s.evictPending,
		})
	}
	sort.Slice(out, func(i, j int) bool { return addrLess(out[i].IP, out[j].IP) })
	return out
}
