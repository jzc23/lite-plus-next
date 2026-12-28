package auth

import (
	"sort"
	"sync"
	"time"
)

const (
	loginWindow        = 3 * time.Minute
	loginMaxFailures   = 5
	loginIPMaxFailures = 20
	reauthMaxFailures  = 5
	passkeyOptMax      = 20
	passkeyFinishMax   = 5
	maxLimiterEntries  = 10000
)

// RateLimiter implements sliding-window brute-force protection in memory:
//   - (IP, username) login failures: 5 failures within 3 minutes => locked
//   - IP-wide login failures: 20 failures within 3 minutes => locked (not reset per user)
//   - (IP, adminID) reauth failures: 5 failures within 3 minutes => locked
//   - Passkey options: 20 requests within 3 minutes per IP
//   - Passkey finish: 5 requests within 3 minutes per IP
type RateLimiter struct {
	mu           sync.Mutex
	nowFn        func() time.Time
	loginFails   map[string][]time.Time
	loginIPFails map[string][]time.Time
	reauthFails  map[string][]time.Time
	passkeyOpts  map[string][]time.Time
	passkeyFin   map[string][]time.Time
}

// NewRateLimiter constructs a RateLimiter using time.Now().UTC().
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		nowFn:        func() time.Time { return time.Now().UTC() },
		loginFails:   make(map[string][]time.Time),
		loginIPFails: make(map[string][]time.Time),
		reauthFails:  make(map[string][]time.Time),
		passkeyOpts:  make(map[string][]time.Time),
		passkeyFin:   make(map[string][]time.Time),
	}
}

func loginKey(ip, username string) string {
	return ip + "\x00" + username
}

func reauthKey(ip, adminID string) string {
	return ip + "\x00" + adminID
}

func calcRetryAfter(earliest, now time.Time) time.Duration {
	retryAfter := loginWindow - now.Sub(earliest)
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return retryAfter
}

func (rl *RateLimiter) checkBucket(bucket map[string][]time.Time, key string, max int) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFn()
	events := pruneWindow(bucket[key], now, loginWindow)
	if len(events) == 0 {
		delete(bucket, key)
		return true, 0
	}
	bucket[key] = events
	if len(events) >= max {
		return false, calcRetryAfter(events[0], now)
	}
	return true, 0
}

func (rl *RateLimiter) recordBucket(bucket map[string][]time.Time, key string, max int) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFn()
	events := pruneWindow(bucket[key], now, loginWindow)
	events = append(events, now)
	bucket[key] = events
	rl.enforceCap(bucket, now)
	return len(events) >= max
}

// CheckLoginAllowed returns whether (ip, username) is currently allowed to attempt login
// and the retry-after duration if locked.
func (rl *RateLimiter) CheckLoginAllowed(ip, username string) (bool, time.Duration) {
	return rl.checkBucket(rl.loginFails, loginKey(ip, username), loginMaxFailures)
}

// RecordLoginFailure records a failed authentication attempt for (ip, username).
// Returns true if this failure just reached or exceeded the lockout threshold.
func (rl *RateLimiter) RecordLoginFailure(ip, username string) bool {
	return rl.recordBucket(rl.loginFails, loginKey(ip, username), loginMaxFailures)
}

// ResetLoginFailures clears failure history for (ip, username) after successful login.
func (rl *RateLimiter) ResetLoginFailures(ip, username string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.loginFails, loginKey(ip, username))
}

// CheckLoginIPAllowed enforces the IP-wide limit of 20 login failures per 3-minute window.
func (rl *RateLimiter) CheckLoginIPAllowed(ip string) (bool, time.Duration) {
	return rl.checkBucket(rl.loginIPFails, ip, loginIPMaxFailures)
}

// RecordLoginIPFailure records an IP-wide failed login attempt (never reset on single-user success).
func (rl *RateLimiter) RecordLoginIPFailure(ip string) bool {
	return rl.recordBucket(rl.loginIPFails, ip, loginIPMaxFailures)
}

// CheckReauthAllowed enforces 5 reauth failures per 3-minute window per (ip, adminID).
func (rl *RateLimiter) CheckReauthAllowed(ip, adminID string) (bool, time.Duration) {
	return rl.checkBucket(rl.reauthFails, reauthKey(ip, adminID), reauthMaxFailures)
}

// RecordReauthFailure records a failed reauth attempt for (ip, adminID).
func (rl *RateLimiter) RecordReauthFailure(ip, adminID string) bool {
	return rl.recordBucket(rl.reauthFails, reauthKey(ip, adminID), reauthMaxFailures)
}

// ResetReauthFailures clears failure history for (ip, adminID) after successful reauth.
func (rl *RateLimiter) ResetReauthFailures(ip, adminID string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.reauthFails, reauthKey(ip, adminID))
}

// AllowPasskeyOptions enforces 20 requests / 3 minutes per IP.
func (rl *RateLimiter) AllowPasskeyOptions(ip string) (bool, time.Duration) {
	return rl.allowBucket(rl.passkeyOpts, ip, passkeyOptMax)
}

// AllowPasskeyFinish enforces 5 requests / 3 minutes per IP.
func (rl *RateLimiter) AllowPasskeyFinish(ip string) (bool, time.Duration) {
	return rl.allowBucket(rl.passkeyFin, ip, passkeyFinishMax)
}

func (rl *RateLimiter) allowBucket(bucket map[string][]time.Time, ip string, max int) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFn()
	events := pruneWindow(bucket[ip], now, loginWindow)
	if len(events) >= max {
		bucket[ip] = events
		return false, calcRetryAfter(events[0], now)
	}
	events = append(events, now)
	bucket[ip] = events
	rl.enforceCap(bucket, now)
	return true, 0
}

// enforceCap bounds bucket memory to maxLimiterEntries by pruning expired entries first
// and then evicting entries with the earliest recorded event timestamp.
// Caller must hold rl.mu.
func (rl *RateLimiter) enforceCap(bucket map[string][]time.Time, now time.Time) {
	if len(bucket) <= maxLimiterEntries {
		return
	}
	for k, events := range bucket {
		pruned := pruneWindow(events, now, loginWindow)
		if len(pruned) == 0 {
			delete(bucket, k)
		} else {
			bucket[k] = pruned
		}
	}
	if len(bucket) <= maxLimiterEntries {
		return
	}
	type entryAge struct {
		key      string
		earliest time.Time
	}
	ages := make([]entryAge, 0, len(bucket))
	for k, events := range bucket {
		ages = append(ages, entryAge{key: k, earliest: events[0]})
	}
	sort.Slice(ages, func(i, j int) bool {
		return ages[i].earliest.Before(ages[j].earliest)
	})
	evictCount := len(bucket) - maxLimiterEntries
	for i := 0; i < evictCount; i++ {
		delete(bucket, ages[i].key)
	}
}

func pruneWindow(events []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	idx := 0
	for idx < len(events) && !events[idx].After(cutoff) {
		idx++
	}
	if idx == 0 {
		return events
	}
	if idx >= len(events) {
		return nil
	}
	return append([]time.Time(nil), events[idx:]...)
}
