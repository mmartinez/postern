// Package proxy is the HTTPS forward-proxy front end. It builds an
// elazarl/goproxy server pre-wired for MITM against a postern-issued CA
// and exposes the resulting http.Handler: the trust chain (CONNECT +
// per-host leaf via ca.Minter), the request-rewriting handler with
// streaming and panic recovery, and the broker resolve+inject step that
// plugs into the same handler chain.
package proxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/elazarl/goproxy"

	"github.com/mmartinez/postern/internal/ca"
	"github.com/mmartinez/postern/internal/identity"
)

// Config bundles the dependencies New needs to construct a Proxy. Plumbing
// these as an explicit struct (rather than positional args) keeps cmd/postern
// wiring stable as later slices add fields.
type Config struct {
	Authenticator Authenticator
	// CA is the local certificate authority used to sign per-host leaf
	// certificates during MITM. Required.
	CA *ca.CA

	// Minter issues TLS leaves on demand and caches them by SNI. Required.
	Minter *ca.Minter

	// Logger receives request/response trace events. A nil logger is
	// replaced with a no-op slog handler so callers can omit it during
	// tests without a panic.
	Logger *slog.Logger

	// UpstreamTLS configures the proxy's outbound TLS transport. A nil
	// value uses the Go default (system trust). Tests pass a custom
	// RootCAs that trusts httptest.NewTLSServer.
	UpstreamTLS *tls.Config

	// PreUpstreamHandler, when non-nil, runs after MITM decrypt and before
	// the proxy forwards the request upstream. Returning a non-nil
	// *http.Response short-circuits the proxy: the response is returned
	// to the client and the upstream is not contacted. A panic in this
	// hook is caught and converted to 502 to preserve the fail-closed
	// invariant.
	//
	// The broker plugs into this slot to perform match → resolve → inject.
	PreUpstreamHandler func(req *http.Request) *http.Response

	// ShouldIntercept reports whether a host (port already stripped) is
	// brokered and therefore must be MITM'd. Hosts it declines are tunneled
	// (raw CONNECT relay, no TLS termination) or, when BlockNonBrokered is
	// set, rejected at connect time. A nil func intercepts every host,
	// preserving the original always-MITM behavior for callers that construct
	// a Config directly (notably tests).
	ShouldIntercept func(host string) bool

	// BlockNonBrokered rejects the CONNECT for hosts ShouldIntercept declines
	// instead of tunneling them — the connect-time form of on_no_match: block.
	// It is ignored when ShouldIntercept is nil (every host is intercepted).
	BlockNonBrokered bool

	// ScrubResponses controls whether the response path removes the credential
	// the broker injected before the response reaches the agent. Nil (the
	// default) enables the scrub; a pointer to false disables it. The pointer
	// shape is what lets "unset" and "explicitly off" differ, which a plain
	// bool cannot express while still defaulting to on.
	//
	// Disabling it re-opens the one remaining escape route around the broker:
	// an upstream that reflects the injected credential back would hand it to
	// the agent. Only set it for an upstream whose response provably cannot
	// carry the credential.
	ScrubResponses *bool

	// TestDialTimeout overrides the outbound dialer's 10s connect timeout
	// for tests that cannot wait out the production default. Zero keeps
	// the default. Test-only: production wiring never sets it and it is
	// deliberately not exposed through YAML configuration.
	TestDialTimeout time.Duration

	// TestResponseHeaderTimeout overrides the outbound transport's 30s
	// response-header timeout for the same reason. Zero keeps the default.
	// Test-only, like TestDialTimeout.
	TestResponseHeaderTimeout time.Duration
}

// Proxy is the postern HTTPS proxy. Construct one with New; expose its
// http.Handler to an http.Server (or httptest server in tests).
type Proxy struct {
	throttle *failureThrottle
	cfg      Config
	server   *goproxy.ProxyHttpServer
}

// New validates cfg and returns a ready-to-serve Proxy. Required fields
// (CA, Minter) error fast so misconfiguration surfaces at startup rather
// than the first CONNECT.
func New(cfg Config) (*Proxy, error) {
	if cfg.CA == nil {
		return nil, errors.New("ca is required")
	}
	if cfg.Minter == nil {
		return nil, errors.New("minter is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	gp := goproxy.NewProxyHttpServer()
	gp.Verbose = false
	gp.AllowHTTP2 = false
	// goproxy's default logger writes to stderr; mute it — we log via slog.
	gp.Logger = mutedLogger{}

	tr := newUpstreamTransport(cfg)
	if cfg.UpstreamTLS != nil {
		// Cloning preserves any other defaults (proxy chain, MaxIdleConns)
		// the caller set on its config.
		tr.TLSClientConfig = cfg.UpstreamTLS.Clone()
	} else {
		// Production path: dial upstreams with system trust. Set the verifying
		// config explicitly rather than inheriting goproxy's transport default
		// — this proxy injects a real credential before forwarding, so upstream
		// certificate verification is a load-bearing security invariant and
		// must not silently depend on a library default that a future version
		// could flip. InsecureSkipVerify stays false (the zero value).
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	gp.Tr = tr

	tlsConfig := mitmTLSConfig(cfg.Minter)
	gp.OnRequest().HandleConnect(goproxy.FuncHttpsHandler(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		// Returning host (not "") preserves the destination so goproxy's
		// downstream dial uses the correct target — the second return is
		// the upstream connect address, not a label.
		switch decideConnect(host, cfg.ShouldIntercept, cfg.BlockNonBrokered) {
		case modeReject:
			// Refuse the tunnel at connect time: no leaf minted, no upstream
			// contact. Hand the agent a 502 so the block is legible rather
			// than a bare socket close.
			ctx.Resp = goproxy.NewResponse(ctx.Req, goproxy.ContentTypeText, http.StatusBadGateway, "blocked by postern: host not brokered\n") //nolint:bodyclose // synthetic 502; goproxy owns and writes this response, there is no body to close
			return goproxy.RejectConnect, host
		case modeTunnel:
			// Non-brokered host: relay the encrypted bytes untouched so the
			// client reaches the real upstream with its real certificate and
			// TLS fingerprint. postern never decrypts what it does not broker.
			return goproxy.OkConnect, host
		default:
			// Bind every inner request on this tunnel to the full CONNECT
			// authority (host AND port): goproxy copies ctx.UserData onto
			// each MITM'd request's fresh ProxyCtx, where the inner-request
			// guard compares it against req.URL.Host. The port must be kept,
			// or an inner request for api.example:8443 inside an
			// api.example:443 tunnel would pass the guard and receive the
			// brokered credential. The tunnel also carries the client conn's
			// hangup watch to the pre-upstream hook.
			markTunnelStarted(ctx.Req)
			t := &tunnel{authority: strings.ToLower(host), principal: identity.FromContext(ctx.Req.Context()), ctx: ctx.Req.Context()}
			if encrypted, _ := ctx.Req.Context().Value(tlsKey{}).(bool); !encrypted {
				t.hangup, _ = ctx.Req.Context().Value(connKey{}).(hangupWatcher)
			}
			ctx.UserData = t
			return &goproxy.ConnectAction{
				Action:    goproxy.ConnectMitm,
				TLSConfig: tlsConfig,
			}, host
		}
	}))

	// Registered before the logging/pre-upstream handlers so a malformed
	// or non-brokered inner request is rejected before anything
	// dereferences req.URL.
	installIdentityGuard(gp, cfg.Authenticator)
	installInnerGuard(gp, cfg.Logger)
	// Registered before the logging handler so the "proxy response" line
	// describes what the agent actually receives, not what upstream sent.
	// This is the response-path half of the broker's containment: the request
	// hook records the credential it injected, and this filter removes that
	// credential from anything the upstream sends back.
	installResponseScrubber(gp, cfg.Logger, scrubEnabled(cfg.ScrubResponses))
	installHandlers(gp, cfg.Logger)
	// After the logging handler, so the log keeps the headers the agent sent,
	// and before the hook, so the agent cannot name an injected header.
	installConnectionGuard(gp)
	installPreUpstream(gp, cfg.Logger, cfg.PreUpstreamHandler)
	installIdentityGuard(gp, cfg.Authenticator)
	installAdmission(gp, cfg.Authenticator)
	installConnectionErrHandler(gp, cfg.Logger)

	throttle := newFailureThrottle(time.Now)
	throttle.onTransition = func(source string, exhausted bool) {
		cfg.Logger.Info("proxy authentication throttle transition", slog.String("source", source), slog.Bool("exhausted", exhausted))
	}
	return &Proxy{cfg: cfg, server: gp, throttle: throttle}, nil
}

// Outbound timeout budget. goproxy's default transport sets zero timeouts,
// so an upstream that accepts TCP but never responds would pin a goroutine
// and a file descriptor forever. These constants bound each phase of the
// upstream exchange; they are deliberately not configurable via YAML — a
// knob can be added later if an operator ever needs one.
const (
	// upstreamDialTimeout bounds the TCP connect for upstream requests and
	// CONNECT tunnels alike: goproxy dials tunnels through Tr.DialContext.
	upstreamDialTimeout = 10 * time.Second

	// upstreamKeepAlive is the TCP keep-alive period for upstream conns.
	upstreamKeepAlive = 30 * time.Second

	// upstreamTLSHandshakeTimeout bounds the upstream TLS handshake.
	upstreamTLSHandshakeTimeout = 10 * time.Second

	// upstreamResponseHeaderTimeout bounds how long postern waits for an
	// upstream to start responding. It does not bound the body: streaming
	// (SSE) responses may legitimately run for minutes.
	upstreamResponseHeaderTimeout = 30 * time.Second

	// upstreamIdleConnTimeout reaps pooled-but-silent upstream conns.
	upstreamIdleConnTimeout = 90 * time.Second

	// upstreamExpectContinueTimeout bounds the wait for an upstream's
	// 100-continue reply.
	upstreamExpectContinueTimeout = 1 * time.Second
)

// newUpstreamTransport builds the transport goproxy uses for ALL upstream
// traffic: plain proxied requests, MITM'd inner requests (ctx.RoundTrip),
// and CONNECT tunnel dials (goproxy prefers Tr.DialContext when set).
func newUpstreamTransport(cfg Config) *http.Transport {
	dialTimeout := upstreamDialTimeout
	if cfg.TestDialTimeout > 0 {
		dialTimeout = cfg.TestDialTimeout
	}
	headerTimeout := upstreamResponseHeaderTimeout
	if cfg.TestResponseHeaderTimeout > 0 {
		headerTimeout = cfg.TestResponseHeaderTimeout
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: upstreamKeepAlive,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   upstreamTLSHandshakeTimeout,
		ResponseHeaderTimeout: headerTimeout,
		IdleConnTimeout:       upstreamIdleConnTimeout,
		ExpectContinueTimeout: upstreamExpectContinueTimeout,
	}
}

// Handler returns the proxy's net/http handler. Mount it on any http.Server
// (postern uses a 127.0.0.1-bound server in production; tests use httptest).
func (p *Proxy) Handler() http.Handler { return http.HandlerFunc(p.serveHTTP) }

// mitmTLSConfig builds the per-CONNECT TLS config factory that goproxy hands
// the client. Each invocation mints (or cache-hits) a leaf for the requested
// host via the postern Minter — goproxy's own TLSConfigFromCA is bypassed so
// we keep a single source of truth for leaf shape. The SNI is canonicalized
// before Mint: crypto/x509 does not tolerate a trailing-dot SAN, so a leaf
// minted under the dotted spelling would fail exactly the Go clients whose
// dotted CONNECT it was minted for.
func mitmTLSConfig(minter *ca.Minter) func(host string, ctx *goproxy.ProxyCtx) (*tls.Config, error) {
	return func(host string, _ *goproxy.ProxyCtx) (*tls.Config, error) {
		sni := canonicalHost(stripPort(host))
		leaf, err := minter.Mint(sni)
		if err != nil {
			return nil, fmt.Errorf("mint leaf for %s: %w", sni, err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{*leaf},
			NextProtos:   []string{"http/1.1"},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}
}

// stripPort drops the :port suffix from a CONNECT target, leaving just the
// host. CONNECT targets are always host:port per RFC 7230, so a missing
// colon means the upstream is misbehaving — return the input unchanged and
// let TLS surface the real error.
func stripPort(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return host
}

// canonicalHost normalizes a hostname for comparison by stripping exactly one
// trailing dot — the RFC 3986 §3.2.2 fully-qualified spelling of the same
// name. More than one trailing dot is left alone: that is a malformed name,
// not an FQDN.
//
// This helper is deliberately duplicated in internal/broker and internal/ca:
// the packages are decoupled by design (see the comment in handler.go), and
// a one-line string op is not worth a new coupling point.
func canonicalHost(host string) string {
	return strings.TrimSuffix(host, ".")
}

// mutedLogger silences goproxy's internal stderr chatter. Its log lines
// duplicate what we surface via slog in the handler chain and would otherwise
// double-print every request during tests.
type mutedLogger struct{}

func (mutedLogger) Printf(string, ...any) {}
