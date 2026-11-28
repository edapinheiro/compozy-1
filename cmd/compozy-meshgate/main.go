// Command compozy-meshgate exposes a loopback-only Compozy daemon to a private
// network (VPN, Tailscale) without changing the daemon's trust model.
//
// The daemon treats every loopback request as the local operator and has no
// operator authentication of its own. This gate therefore enforces, before any
// byte reaches the daemon: the peer IP must be inside an allowed CIDR, the
// caller must present a shared token (Bearer header or an HttpOnly,
// SameSite=Strict cookie set by a POST form), and a browser Origin, when sent,
// must match the Host the browser used. Only then is the request rewritten to
// the daemon's loopback Host/Origin and proxied.
package main

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	cookieName = "compozy_meshgate"
	loginPath  = "/__meshgate/login"
	cookieTTL  = 30 * 24 * time.Hour
)

type gate struct {
	allowed  []netip.Prefix
	token    []byte
	upstream *url.URL
	proxy    *httputil.ReverseProxy
	log      *slog.Logger
}

func newGate(upstream string, allowed []netip.Prefix, token string, log *slog.Logger) (*gate, error) {
	if len(token) < 32 {
		return nil, errors.New("meshgate: token must have at least 32 characters")
	}
	if len(allowed) == 0 {
		return nil, errors.New("meshgate: at least one allowed CIDR is required")
	}
	target, err := url.Parse("http://" + upstream)
	if err != nil {
		return nil, fmt.Errorf("meshgate: upstream: %w", err)
	}
	if ip, perr := netip.ParseAddr(target.Hostname()); perr != nil || !ip.IsLoopback() {
		return nil, errors.New("meshgate: upstream must be a loopback IP:port")
	}
	g := &gate{allowed: allowed, token: []byte(token), upstream: target, log: log}
	// Rewrite (not Director) drops client-supplied X-Forwarded-* headers.
	g.proxy = &httputil.ReverseProxy{
		Rewrite:       g.rewrite,
		FlushInterval: -1, // SSE streams
	}
	return g, nil
}

func (g *gate) rewrite(pr *httputil.ProxyRequest) {
	pr.SetURL(g.upstream)
	local := "localhost:" + g.upstream.Port()
	pr.Out.Host = local
	if pr.Out.Header.Get("Origin") != "" {
		pr.Out.Header.Set("Origin", "http://"+local)
	}
	pr.Out.Header.Del("Referer")
	if g.bearerIsGateToken(pr.Out) {
		pr.Out.Header.Del("Authorization")
	}
	stripGateCookie(pr.Out)
}

func (g *gate) peerAllowed(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range g.allowed {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (g *gate) tokenOK(candidate string) bool {
	return candidate != "" && subtle.ConstantTimeCompare([]byte(candidate), g.token) == 1
}

func (g *gate) bearerIsGateToken(r *http.Request) bool {
	parts := strings.Fields(r.Header.Get("Authorization"))
	return len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && g.tokenOK(parts[1])
}

func (g *gate) authenticated(r *http.Request) bool {
	if g.bearerIsGateToken(r) {
		return true
	}
	c, err := r.Cookie(cookieName)
	return err == nil && g.tokenOK(c.Value)
}

// sameOrigin rejects cross-site browser requests before the Origin is
// rewritten to loopback, which would otherwise hide them from the daemon.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") &&
		strings.EqualFold(parsed.Host, r.Host)
}

func stripGateCookie(r *http.Request) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if c.Name != cookieName {
			r.AddCookie(c)
		}
	}
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.peerAllowed(r) {
		g.log.Warn("meshgate: peer denied", "remote", r.RemoteAddr)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !sameOrigin(r) {
		g.log.Warn("meshgate: cross-origin denied", "remote", r.RemoteAddr, "origin", r.Header.Get("Origin"))
		http.Error(w, "cross-origin request not allowed", http.StatusForbidden)
		return
	}
	if r.URL.Path == loginPath {
		g.login(w, r)
		return
	}
	if !g.authenticated(r) {
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Redirect(w, r, loginPath, http.StatusSeeOther)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	g.proxy.ServeHTTP(w, r)
}

func (g *gate) login(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>Compozy</title>
<form method="post" action="%s" style="font:16px sans-serif;margin:4em auto;max-width:24em">
<p>Compozy meshgate token</p><input type="password" name="token" autofocus style="width:100%%">
<p><button type="submit">Entrar</button></p></form>`, html.EscapeString(loginPath))
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil || !g.tokenOK(r.PostForm.Get("token")) {
			g.log.Warn("meshgate: login failed", "remote", r.RemoteAddr)
			time.Sleep(time.Second)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: string(g.token), Path: "/",
			HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(cookieTTL.Seconds()),
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func parsePrefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("meshgate: allowed CIDR %q: %w", item, err)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func main() {
	listen := flag.String("listen", "", "comma-separated IP:port list to bind (never 0.0.0.0)")
	upstream := flag.String("upstream", "127.0.0.1:2123", "loopback address of the Compozy daemon")
	allow := flag.String("allow", "", "comma-separated CIDRs allowed to connect")
	tokenFile := flag.String("token-file", "", "file holding the shared access token")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*listen, *upstream, *allow, *tokenFile, log); err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func run(listen, upstream, allow, tokenFile string, log *slog.Logger) error {
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return fmt.Errorf("meshgate: token file: %w", err)
	}
	prefixes, err := parsePrefixes(allow)
	if err != nil {
		return err
	}
	g, err := newGate(upstream, prefixes, strings.TrimSpace(string(raw)), log)
	if err != nil {
		return err
	}
	errs := make(chan error)
	for _, address := range strings.Split(listen, ",") {
		address = strings.TrimSpace(address)
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("meshgate: listen %q: %w", address, err)
		}
		if ip, err := netip.ParseAddr(host); err != nil || ip.IsUnspecified() {
			return fmt.Errorf("meshgate: listen %q must be a concrete IP", address)
		}
		server := &http.Server{Addr: address, Handler: g, ReadHeaderTimeout: 10 * time.Second}
		log.Info("meshgate: listening", "address", address, "upstream", upstream)
		go func() { errs <- server.ListenAndServe() }()
	}
	return <-errs
}
