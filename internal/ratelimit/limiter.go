package ratelimit

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type bucket struct {
	tokens   float64
	lastSeen time.Time
	blocked  time.Time
	failures int
}

// Limiter is a bounded-memory per-IP token bucket with auth-failure lockout.
type Limiter struct {
	mu         sync.Mutex
	rate       float64 // tokens per second
	burst      float64
	maxEntries int
	ttl        time.Duration
	entries    map[string]*bucket
	lastSweep  time.Time
}

func New(ratePerMin float64, burst int, maxEntries int) *Limiter {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &Limiter{
		rate:       ratePerMin / 60.0,
		burst:      float64(burst),
		maxEntries: maxEntries,
		ttl:        15 * time.Minute,
		entries:    make(map[string]*bucket),
		lastSweep:  time.Now(),
	}
}

func (l *Limiter) Allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweepLocked(now)

	b, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= l.maxEntries {
			l.evictOldestLocked()
		}
		b = &bucket{tokens: l.burst, lastSeen: now}
		l.entries[ip] = b
	}

	if !b.blocked.IsZero() && now.Before(b.blocked) {
		b.lastSeen = now
		return false
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.tokens += elapsed * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.lastSeen = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// RecordAuthFailure applies exponential-style lockout after repeated bad credentials.
func (l *Limiter) RecordAuthFailure(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweepLocked(now)
	b, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= l.maxEntries {
			l.evictOldestLocked()
		}
		b = &bucket{tokens: l.burst, lastSeen: now}
		l.entries[ip] = b
	}
	b.lastSeen = now
	b.failures++
	if b.failures >= 5 {
		shift := b.failures - 5
		if shift > 6 {
			shift = 6
		}
		lockout := time.Duration(30<<shift) * time.Second // 30s -> 60s -> ... -> 32m max
		b.blocked = now.Add(lockout)
	}
}

// RecordAuthSuccess clears the failure counter for an IP.
func (l *Limiter) RecordAuthSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.entries[ip]; ok {
		b.failures = 0
		b.blocked = time.Time{}
	}
}

func (l *Limiter) maybeSweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < 2*time.Minute {
		return
	}
	for k, b := range l.entries {
		if now.Sub(b.lastSeen) > l.ttl && now.After(b.blocked) {
			delete(l.entries, k)
		}
	}
	l.lastSweep = now
}

func (l *Limiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range l.entries {
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
	}
	if oldestKey != "" {
		delete(l.entries, oldestKey)
	}
}

// ClientIP extracts the client IP safely, trusting proxy headers ONLY when the
// direct peer is loopback or matches one of trustedProxies.
func ClientIP(r *http.Request, trustedProxies ...*net.IPNet) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	trusted := ip != nil && ip.IsLoopback()
	if !trusted && ip != nil {
		for _, cidr := range trustedProxies {
			if cidr != nil && cidr.Contains(ip) {
				trusted = true
				break
			}
		}
	}
	if trusted {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if parsed := net.ParseIP(cf); parsed != nil {
				return parsed.String()
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed.String()
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			// Use the rightmost valid non-loopback IP appended by our trusted reverse proxy.
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if parsed := net.ParseIP(cand); parsed != nil && !parsed.IsLoopback() {
					return parsed.String()
				}
			}
		}
	}
	return host
}

// ParseCIDRs parses a comma-separated list of CIDR blocks (e.g. "172.16.0.0/12,10.0.0.0/8").
func ParseCIDRs(raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, cidr, err := net.ParseCIDR(part)
		if err != nil {
			return nil, err
		}
		out = append(out, cidr)
	}
	return out, nil
}
