package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

const testToken = "0123456789abcdef0123456789abcdef"

func newTestGate(t *testing.T) *gate {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "daemon")
	}))
	t.Cleanup(upstream.Close)
	prefixes, err := parsePrefixes("100.64.0.0/10, 10.23.200.0/28")
	if err != nil {
		t.Fatal(err)
	}
	g, err := newGate(strings.TrimPrefix(upstream.URL, "http://"), prefixes, testToken,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func do(g *gate, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func req(method, remote, auth, origin string) *http.Request {
	r := httptest.NewRequest(method, "http://100.123.231.118:2124/api/doctor", nil)
	r.RemoteAddr = remote
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	return r
}

func TestGate(t *testing.T) {
	g := newTestGate(t)
	cases := []struct {
		name   string
		r      *http.Request
		status int
	}{
		{"public peer denied even with token", req("GET", "72.61.28.1:5000", testToken, ""), 403},
		{"mesh peer without token", req("GET", "100.66.148.71:5000", "", ""), 401},
		{"mesh peer wrong token", req("GET", "100.66.148.71:5000", strings.Repeat("x", 32), ""), 401},
		{"mesh peer with token", req("GET", "100.66.148.71:5000", testToken, ""), 200},
		{"vpn peer with token", req("GET", "10.23.200.2:5000", testToken, ""), 200},
		{"vpn peer outside /28", req("GET", "10.23.200.20:5000", testToken, ""), 403},
		{"cross-origin denied", req("POST", "100.66.148.71:5000", testToken, "http://evil.example"), 403},
		{"same-origin allowed", req("POST", "100.66.148.71:5000", testToken, "http://100.123.231.118:2124"), 200},
	}
	for _, c := range cases {
		if got := do(g, c.r).Code; got != c.status {
			t.Errorf("%s: got %d want %d", c.name, got, c.status)
		}
	}
}

func TestRewriteHidesGateCredentials(t *testing.T) {
	var seen http.Header
	var seenHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, seenHost = r.Header.Clone(), r.Host
	}))
	defer upstream.Close()
	prefixes, _ := parsePrefixes("100.64.0.0/10")
	g, err := newGate(strings.TrimPrefix(upstream.URL, "http://"), prefixes, testToken,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r := req("POST", "100.66.148.71:5000", "", "http://100.123.231.118:2124")
	r.AddCookie(&http.Cookie{Name: cookieName, Value: testToken})
	r.AddCookie(&http.Cookie{Name: "other", Value: "kept"})
	r.Header.Set("X-Forwarded-Proto", "https")
	if code := do(g, r).Code; code != 200 {
		t.Fatalf("status %d", code)
	}
	port := g.upstream.Port()
	if seenHost != "localhost:"+port || seen.Get("Origin") != "http://localhost:"+port {
		t.Errorf("host/origin not rewritten: %q %q", seenHost, seen.Get("Origin"))
	}
	if strings.Contains(seen.Get("Cookie"), testToken) || !strings.Contains(seen.Get("Cookie"), "other=kept") {
		t.Errorf("cookie not filtered: %q", seen.Get("Cookie"))
	}
	if seen.Get("X-Forwarded-Proto") == "https" {
		t.Error("client X-Forwarded-Proto leaked to daemon")
	}
}

func TestLoginSetsStrictCookie(t *testing.T) {
	g := newTestGate(t)
	r := httptest.NewRequest("POST", "http://100.123.231.118:2124"+loginPath,
		strings.NewReader(url.Values{"token": {testToken}}.Encode()))
	r.RemoteAddr = "100.66.148.71:5000"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := do(g, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d", w.Code)
	}
	set := w.Header().Get("Set-Cookie")
	if !strings.Contains(set, "HttpOnly") || !strings.Contains(set, "SameSite=Strict") {
		t.Errorf("cookie flags: %q", set)
	}
}

func TestConfigValidation(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ok := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	if _, err := newGate("127.0.0.1:2123", ok, "short", log); err == nil {
		t.Error("short token accepted")
	}
	if _, err := newGate("10.0.0.1:2123", ok, testToken, log); err == nil {
		t.Error("non-loopback upstream accepted")
	}
	if _, err := newGate("127.0.0.1:2123", nil, testToken, log); err == nil {
		t.Error("empty allowlist accepted")
	}
}
