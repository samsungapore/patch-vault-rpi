package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthFailureLockoutAndReset(t *testing.T) {
	lim := New(600, 100, 16)
	ip := "203.0.113.10"

	for i := 0; i < 4; i++ {
		lim.RecordAuthFailure(ip)
		if !lim.Allow(ip) {
			t.Fatalf("unexpected lockout after %d failures", i+1)
		}
	}
	lim.RecordAuthFailure(ip) // 5th failure triggers lockout
	if lim.Allow(ip) {
		t.Fatalf("expected lockout after 5 auth failures")
	}

	lim.RecordAuthSuccess(ip)
	if !lim.Allow(ip) {
		t.Fatalf("expected allow after auth success reset")
	}
}

func TestClientIPTrustsForwardedOnlyFromLoopback(t *testing.T) {
	r1 := httptest.NewRequest(http.MethodGet, "/", nil)
	r1.RemoteAddr = "127.0.0.1:55555"
	r1.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.42")
	if got := ClientIP(r1); got != "203.0.113.42" {
		t.Fatalf("loopback proxy XFF: got %q want 203.0.113.42", got)
	}

	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.RemoteAddr = "198.51.100.9:44444"
	r2.Header.Set("X-Forwarded-For", "1.2.3.4")
	r2.Header.Set("X-Real-IP", "5.6.7.8")
	r2.Header.Set("CF-Connecting-IP", "9.9.9.9")
	if got := ClientIP(r2); got != "198.51.100.9" {
		t.Fatalf("non-loopback spoofed header must be ignored: got %q want 198.51.100.9", got)
	}

	cidrs, err := ParseCIDRs("172.16.0.0/12")
	if err != nil {
		t.Fatalf("ParseCIDRs: %v", err)
	}
	r3 := httptest.NewRequest(http.MethodGet, "/", nil)
	r3.RemoteAddr = "172.18.0.3:54321"
	r3.Header.Set("CF-Connecting-IP", "203.0.113.77")
	if got := ClientIP(r3, cidrs...); got != "203.0.113.77" {
		t.Fatalf("trusted docker bridge proxy CF-Connecting-IP: got %q want 203.0.113.77", got)
	}
}
